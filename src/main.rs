use core::panic;
use std::error::Error;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::process::exit;
use std::sync::Arc;
use std::time::Duration;
use std::{env, io};

use bytes::Bytes;
use http::header::{CONNECTION, HOST, HeaderMap, HeaderName, UPGRADE};
use http::uri::Authority;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, combinators::UnsyncBoxBody};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioTimer;
use proxy::support::TokioIo;
use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::Acceptor;
use tcp_migration::{
    LibCommand, LibSignal, SignalT, Snapshot, Store, StoreT, StreamPair, migrate, wait_signal,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, split};

use tokio::net::{TcpListener, TcpStream};
use tokio::time::{Instant, timeout, timeout_at};
use tokio_rustls::LazyConfigAcceptor;

type ProxyError = Box<dyn Error + Send + Sync>;
type HttpBody = UnsyncBoxBody<Bytes, hyper::Error>;

const SHARED_IP: Ipv4Addr = Ipv4Addr::LOCALHOST;
const HTTP_PORT: u16 = 3080;
const HTTPS_PORT: u16 = 3443;
const RAW_TLS_PORT: u16 = 6697;
const IO_TIMEOUT: Duration = Duration::from_secs(10);

struct Route {
    destination: SocketAddr,
    handler: Handler,
    upstream: SocketAddr,
}

enum Handler {
    Https { sni: &'static str },        // http + tls handle
    Http { host: &'static str },        // http handle
    TerminateTls { sni: &'static str }, // tls handle
    RelayTcp,                           // no specifier
}

struct TlsConfigs {
    https: Arc<ServerConfig>,
    relay: Arc<ServerConfig>,
}

pub const SAMPLE_CERTIFICATE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../sample.pem");
pub const SAMPLE_PRIVATE_KEY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../sample.rsa");

fn configured_routes() -> Vec<Route> {
    vec![
        Route {
            // terminate https
            // upstream does http termination
            destination: (SHARED_IP, HTTPS_PORT).into(),
            handler: Handler::Https {
                sni: "secureweb.com",
            },
            upstream: ([127, 0, 0, 1], 8000).into(),
        },
        Route {
            // terminate http
            // upstream does http termination
            destination: (SHARED_IP, HTTP_PORT).into(),
            handler: Handler::Http { host: "web.com" },
            upstream: ([127, 0, 0, 1], 8000).into(),
        },
        Route {
            // terminate nothing (raw tls)
            // upstream does http + tls termination
            destination: ([127, 0, 0, 4], RAW_TLS_PORT).into(),
            handler: Handler::RelayTcp,
            upstream: ([127, 0, 0, 1], 8443).into(),
        },
        Route {
            // terminate nothing (raw tcp)
            // upstream does http termination
            destination: ([127, 0, 0, 5], HTTP_PORT).into(),
            handler: Handler::RelayTcp,
            upstream: ([127, 0, 0, 1], 8000).into(),
        },
        Route {
            // terminate tls with sni
            // upstream is tcp
            destination: (SHARED_IP, HTTPS_PORT).into(),
            handler: Handler::TerminateTls { sni: "tcp.com" },
            upstream: ([127, 0, 0, 1], 8001).into(),
        },
        Route {
            // tls traffic (no termination) with/without SNI
            // upstream is tls
            destination: ([127, 0, 0, 2], RAW_TLS_PORT).into(),
            handler: Handler::RelayTcp,
            upstream: ([127, 0, 0, 1], 8002).into(),
        },
        Route {
            // tcp traffic (no termination)
            // upstream is tcp
            destination: ([127, 0, 0, 3], HTTP_PORT).into(),
            handler: Handler::RelayTcp,
            upstream: ([127, 0, 0, 1], 8001).into(),
        },
    ]
}

#[tokio::main]
async fn main() -> Result<(), ProxyError> {
    let mut args = env::args().skip(1);
    let migration = args.next().unwrap_or(String::from("NONE")).eq("--migrate");

    if migration {
        println!("[TCP_MIGRATION] Running a migration!");
        migrate().await;
        let snapshots = Store::get_snapshots();
        for snapshot in snapshots.iter() {
            let snapshot = snapshot.to_owned();
            tokio::spawn(async move {
                println!("This one is being finished");
                let _res = finish_tcp(snapshot).await;
            });
        }
    }

    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let certs =
        CertificateDer::pem_file_iter(SAMPLE_CERTIFICATE)?.collect::<Result<Vec<_>, _>>()?;
    let private_key = PrivateKeyDer::from_pem_file(SAMPLE_PRIVATE_KEY)?;
    let relay_tls = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, private_key)?;
    let mut https_tls = relay_tls.clone();
    https_tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tls = Arc::new(TlsConfigs {
        https: Arc::new(https_tls),
        relay: Arc::new(relay_tls),
    });

    let routes = Arc::new(configured_routes());
    let http = TcpListener::bind((Ipv4Addr::UNSPECIFIED, HTTP_PORT)).await?;
    let https = TcpListener::bind((Ipv4Addr::UNSPECIFIED, HTTPS_PORT)).await?;
    let raw_tls = TcpListener::bind((Ipv4Addr::UNSPECIFIED, RAW_TLS_PORT)).await?;

    let _res = tokio::spawn(async move {
        let _ = wait_signal().await;
        exit(0);
    });

    tokio::try_join!(
        listen(http, Arc::clone(&routes), Arc::clone(&tls)),
        listen(https, Arc::clone(&routes), Arc::clone(&tls)),
        listen(raw_tls, routes, tls),
    )?;

    Ok(())
}

async fn listen(
    listener: TcpListener,
    routes: Arc<Vec<Route>>,
    tls: Arc<TlsConfigs>,
) -> Result<(), ProxyError> {
    println!("Listening on {}", listener.local_addr()?);

    let mut rx = LibSignal::sub();

    loop {
        match rx.try_recv() {
            Ok(val) => {
                if val == LibCommand::StopListen {
                    println!("Finally we can stop listening");
                    return Ok(());
                }
            }
            _ => {}
        };

        let (stream, peer) = listener.accept().await?;
        let routes = Arc::clone(&routes);
        let tls = Arc::clone(&tls);
        tokio::spawn(async move {
            let now = Instant::now();
            println!("{:?} a request was proxied", now);
            if let Err(err) = route_connection(stream, &routes, &tls).await {
                eprintln!("Connection from {peer}: {err}");
            }
        });
    }
}

async fn route_connection(
    stream: TcpStream,
    routes: &[Route],
    tls: &TlsConfigs,
) -> Result<(), ProxyError> {
    let destination = stream.local_addr()?;
    let first = routes
        .iter()
        .find(|route| route.destination == destination)
        .ok_or_else(|| format!("no route for {destination}"))?;

    match first.handler {
        Handler::RelayTcp => relay(stream.as_raw_fd(), stream, first.upstream).await,
        Handler::Http { .. } => {
            serve_http(stream, |host| {
                routes.iter().find_map(|route| match route.handler {
                    Handler::Http { host: configured }
                        if route.destination == destination
                            && configured.eq_ignore_ascii_case(host) =>
                    {
                        Some(route.upstream)
                    }
                    _ => None,
                })
            })
            .await
        }
        Handler::Https { .. } | Handler::TerminateTls { .. } => {
            serve_tls(stream, destination, routes, tls).await
        }
    }
}

async fn serve_tls(
    stream: TcpStream,
    destination: SocketAddr,
    routes: &[Route],
    tls: &TlsConfigs,
) -> Result<(), ProxyError> {
    let deadline = Instant::now() + IO_TIMEOUT;
    let handshake = timeout_at(
        deadline,
        LazyConfigAcceptor::new(Acceptor::default(), stream),
    )
    .await??;
    let name = handshake
        .client_hello()
        .server_name()
        .ok_or("TLS route requires SNI")?
        .to_owned();
    let route = routes
        .iter()
        .filter(|route| route.destination == destination)
        .find(|route| match route.handler {
            Handler::Https { sni } | Handler::TerminateTls { sni } => {
                sni.eq_ignore_ascii_case(&name)
            }
            _ => false,
        })
        .ok_or_else(|| format!("no SNI route for {name} at {destination}"))?;

    let stream = timeout_at(deadline, handshake.into_stream(Arc::clone(&tls.https))).await??;
    if matches!(route.handler, Handler::Https { .. }) {
        serve_http(stream, |host| {
            host.eq_ignore_ascii_case(&name).then_some(route.upstream)
        })
        .await
    } else {
        relay(stream.as_raw_fd(), stream, route.upstream).await
    }
}

async fn finish_tcp(snapshot: Snapshot) {
    let downstream = snapshot.stream_pair.downstream;
    let upstream = snapshot.stream_pair.upstream;
    let upstream_tcp: std::net::TcpStream;
    let downstream_tcp: std::net::TcpStream;

    unsafe {
        downstream_tcp = std::net::TcpStream::from_raw_fd(downstream);
        upstream_tcp = std::net::TcpStream::from_raw_fd(upstream);
    }

    let downstream_tcp = TcpStream::from_std(downstream_tcp).unwrap();
    let upstream_tcp = TcpStream::from_std(upstream_tcp).unwrap();
    let (client_read, client_write) = split(downstream_tcp);
    let (server_read, server_write) = split(upstream_tcp);

    let data = snapshot.data;
    let mut client_buf = [0_u8; 4096];
    let mut server_buf = [0_u8; 4096];

    let _res = tokio::try_join!(
        forward(&mut client_buf, client_read, server_write),
        forward(&mut server_buf, server_read, client_write),
    );
}

async fn relay(
    stream_fd: RawFd,
    stream: impl AsyncRead + AsyncWrite + Unpin,
    upstream: SocketAddr,
) -> Result<(), ProxyError> {
    let backend = timeout(IO_TIMEOUT, TcpStream::connect(upstream)).await??;

    let stream_pair = StreamPair::new(stream_fd, backend.as_raw_fd());
    let snapshot = Snapshot::new(1, stream_pair, [0_u8].to_vec());
    let snapshot_id = snapshot.id;

    let _ = Store::add(snapshot);

    let (client_read, client_write) = split(stream);
    let (server_read, server_write) = split(backend);

    let mut client_buf = [0_u8; 4096];
    let mut server_buf = [0_u8; 4096];

    let res = tokio::try_join!(
        forward(&mut client_buf, client_read, server_write),
        forward(&mut server_buf, server_read, client_write),
    )?;

    if res.0 == ForwardResult::Migrate && res.1 == ForwardResult::Migrate {
        let mut data: Vec<u8> = vec![];
        data.extend_from_slice(&client_buf);
        data.extend_from_slice(&server_buf);
        Store::modify(snapshot_id, |snapshot| {
            snapshot.data = data;
        });

        let mut rx = LibSignal::sub();
        match rx.try_recv() {
            Ok(LibCommand::StopConnections) => {
                return Ok(());
            }
            _ => eprintln!("error"),
        };
    } else if res.0 == ForwardResult::Close && res.1 == ForwardResult::Close {
        println!("The connection was closed. Bye!");
        match Store::remove(snapshot_id) {
            Some(_) => println!("Sucessfully removed"),
            None => panic!("This should not happen"),
        };
    } else {
        panic!("This should not happen");
    }

    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum ForwardResult {
    Close = 0,
    Migrate = 1,
}

async fn forward<R, W>(
    buf: &mut [u8; 4096],
    mut reader: R,
    mut writer: W,
) -> io::Result<ForwardResult>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut rx = LibSignal::sub();
    loop {
        match rx.try_recv() {
            Ok(val) => {
                if val == LibCommand::StopListen {
                    return Ok(ForwardResult::Migrate);
                }
            }
            _ => {}
        }

        let n = reader.read(buf).await?;

        if n == 0 {
            return writer.shutdown().await.map(|()| ForwardResult::Close);
        }

        let chunk = &mut buf[..n];
        let data = String::from_utf8(chunk.to_vec()).unwrap();
        print!("The following data passed through the proxy: {}", data);
        writer.write_all(chunk).await?;
        writer.flush().await?;
    }
}

async fn serve_http(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    lookup: impl Fn(&str) -> Option<SocketAddr>,
) -> Result<(), ProxyError> {
    let service = service_fn(|request| async {
        Ok::<_, std::convert::Infallible>(handle_http(request, &lookup).await)
    });
    http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(IO_TIMEOUT)
        .serve_connection(TokioIo::new(stream), service)
        .await?;
    Ok(())
}

async fn handle_http(
    request: Request<Incoming>,
    lookup: impl FnOnce(&str) -> Option<SocketAddr>,
) -> Response<HttpBody> {
    if request.method() == Method::CONNECT || request.headers().contains_key(UPGRADE) {
        return http_error(
            StatusCode::NOT_IMPLEMENTED,
            "HTTP tunnels and upgrades are unsupported",
        );
    }
    let mut hosts = request.headers().get_all(HOST).iter();
    let authority = hosts
        .next()
        .and_then(|host| host.to_str().ok())
        .and_then(|host| host.parse::<Authority>().ok());
    let Some(authority) = authority.filter(|_| hosts.next().is_none()) else {
        return http_error(StatusCode::BAD_REQUEST, "Expected one valid Host header");
    };
    if request.uri().authority().is_some() {
        return http_error(
            StatusCode::BAD_REQUEST,
            "Expected an origin-form request target",
        );
    }
    let Some(upstream) = lookup(authority.host()) else {
        return http_error(
            StatusCode::MISDIRECTED_REQUEST,
            "No HTTP route for this host",
        );
    };

    match forward_http(request, upstream).await {
        Ok(response) => response,
        Err(err) => {
            eprintln!("HTTP upstream {upstream}: {err}");
            http_error(StatusCode::BAD_GATEWAY, "HTTP upstream unavailable")
        }
    }
}

async fn forward_http(
    mut request: Request<Incoming>,
    upstream: SocketAddr,
) -> Result<Response<HttpBody>, ProxyError> {
    let host = request.headers()[HOST].clone();
    strip_hop_headers(request.headers_mut());
    request.headers_mut().insert(HOST, host);

    let stream = timeout(IO_TIMEOUT, TcpStream::connect(upstream)).await??;
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    tokio::spawn(async move {
        if let Err(err) = connection.await {
            eprintln!("HTTP upstream {upstream}: {err}");
        }
    });

    let mut response = sender.send_request(request).await?;
    strip_hop_headers(response.headers_mut());
    Ok(response.map(BodyExt::boxed_unsync))
}

fn strip_hop_headers(headers: &mut HeaderMap) {
    let named_headers: Vec<_> = headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| name.trim().parse::<HeaderName>().ok())
        .collect();
    for header in named_headers {
        headers.remove(header);
    }
    for header in [
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(header);
    }
}

fn http_error(status: StatusCode, message: &'static str) -> Response<HttpBody> {
    let mut response = Response::new(
        Full::new(Bytes::from_static(message.as_bytes()))
            .map_err(|never| match never {})
            .boxed_unsync(),
    );
    *response.status_mut() = status;
    response
}
