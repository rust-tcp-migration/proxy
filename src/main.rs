use std::error::Error;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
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
    LibCommand, SnapshotStore, StreamPair, StreamPairStore, create_stream_store, migrate, new_snapshot_store, wait_signal,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, split};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast::Receiver;
use tokio::sync::{broadcast, oneshot};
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
    let fds: Vec<RawFd>;

    if migration {
        println!("[TCP_MIGRATION] Running a migration!");
        fds = migrate().await;
        println!("{:?}", fds);

        let stream: std::net::TcpStream;
        unsafe {
            stream = std::net::TcpStream::from_raw_fd(fds[0]);
        }
        let stream = tokio::net::TcpStream::from_std(stream);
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

    let stream_store: StreamPairStore = create_stream_store();
    let snapshot_store: SnapshotStore = new_snapshot_store();
    let store_one = Arc::clone(&stream_store);
    let store_two = Arc::clone(&stream_store);
    let store_three = Arc::clone(&stream_store);

    let (tx, mut rx) = broadcast::channel(1);
    let mut rx1 = tx.subscribe();
    let mut rx2 = tx.subscribe();
    let mut rx3 = tx.subscribe();

    tokio::spawn(async move {
        let _ = wait_signal(tx, stream_store).await;
    });

    tokio::try_join!(
        listen(rx1, http, Arc::clone(&routes), Arc::clone(&tls), store_one),
        listen(rx2, https, Arc::clone(&routes), Arc::clone(&tls), store_two),
        listen(rx3, raw_tls, routes, tls, store_three),
    )?;

    Ok(())
}

async fn listen(
    mut rx: Receiver<LibCommand>,
    listener: TcpListener,
    routes: Arc<Vec<Route>>,
    tls: Arc<TlsConfigs>,
    stream_store: StreamPairStore,
) -> Result<(), ProxyError> {
    println!("Listening on {}", listener.local_addr()?);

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
        let store = Arc::clone(&stream_store);
        let rx_copy = rx.resubscribe();
        tokio::spawn(async move {
            let now = Instant::now();
            println!("{:?} a request was proxied", now);
            if let Err(err) = route_connection(rx_copy, stream, &routes, &tls, store).await {
                eprintln!("Connection from {peer}: {err}");
            }
        });
    }
}

async fn route_connection(
    mut rx: Receiver<LibCommand>,
    stream: TcpStream,
    routes: &[Route],
    tls: &TlsConfigs,
    stream_store: StreamPairStore,
) -> Result<(), ProxyError> {
    let destination = stream.local_addr()?;
    let first = routes
        .iter()
        .find(|route| route.destination == destination)
        .ok_or_else(|| format!("no route for {destination}"))?;

    match first.handler {
        Handler::RelayTcp => {
            relay(rx, stream.as_raw_fd(), stream, first.upstream, stream_store).await
        }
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
            serve_tls(rx, stream, destination, routes, tls, stream_store).await
        }
    }
}

async fn serve_tls(
    mut rx: Receiver<LibCommand>,
    stream: TcpStream,
    destination: SocketAddr,
    routes: &[Route],
    tls: &TlsConfigs,
    stream_store: StreamPairStore,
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
        relay(rx, stream.as_raw_fd(), stream, route.upstream, stream_store).await
    }
}

async fn relay(
    rx: Receiver<LibCommand>,
    stream_fd: RawFd,
    stream: impl AsyncRead + AsyncWrite + Unpin,
    upstream: SocketAddr,
    stream_store: StreamPairStore,
) -> Result<(), ProxyError> {
    let backend = timeout(IO_TIMEOUT, TcpStream::connect(upstream)).await??;
    {
        let mut store = stream_store.lock().unwrap();
        let stream_pair = StreamPair {
            upstream: backend.as_raw_fd(),
            downstream: stream_fd,
        };
        store.push(stream_pair);
    }

    let (client_read, client_write) = split(stream);
    let (server_read, server_write) = split(backend);

    let mut client_buf = [0_u8; 4096];
    let mut server_buf = [0_u8; 4096];

    let res = tokio::try_join!(
        forward(rx.resubscribe(), &mut client_buf, client_read, server_write),
        forward(rx.resubscribe(), &mut server_buf, server_read, client_write),
    )?;

    if res.0 == 1 && res.1 == 1 {
    } else if res.0 == 0 && res.1 == 0 {
    } else {
        panic!("This should not happen");
    }

    Ok(())
}

async fn forward<R, W>(
    mut rx: Receiver<LibCommand>,
    buf: &mut [u8; 4096],
    mut reader: R,
    mut writer: W,
) -> io::Result<u8>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    loop {
        match rx.try_recv() {
            Ok(val) => {
                if val == LibCommand::StopListen {
                    return Ok(1);
                }
            }
            _ => {}
        }

        let n = reader.read(buf).await?;

        if n == 0 {
            return writer.shutdown().await.map(|()| 0);
        }

        let chunk = &mut buf[..n];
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
