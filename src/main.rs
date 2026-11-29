use std::env;
use std::net::SocketAddr;
use std::sync::Arc;

use proxy::support::TokioIo;

use hyper::server::conn::http1;
use hyper::service::service_fn;
use rustls::ServerConfig;
use tcp_migration::{migrate, wait_signal};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args();
    args.next();
    let cert_file = args.next().expect("missing certificate file argument");
    let private_key_file = args.next().expect("missing private key file argument");

    let migration = args.next();
    migrate(migration).await;

    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let certs = CertificateDer::pem_file_iter(cert_file)
        .unwrap()
        .map(|cert| cert.unwrap())
        .collect();
    let private_key = PrivateKeyDer::from_pem_file(private_key_file).unwrap();

    let mut config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, private_key)?;
    config.alpn_protocols = vec![b"http/1.1".to_vec(), b"http/1.0".to_vec()];

    let config_2 = config.clone();

    tokio::task::spawn(async { wait_signal().await });

    tokio::task::spawn(async { proxy_fn(3001, 8001, config_2).await });
    proxy_fn(3000, 8000, config).await;

    Ok(())
}

async fn proxy_fn(listen_port: u16, upstream_port: u16, config: ServerConfig) {
    let listener_addr: SocketAddr = ([127, 0, 0, 1], listen_port).into();
    let listener = TcpListener::bind(listener_addr).await.unwrap();
    let tls_acceptor = TlsAcceptor::from(Arc::new(config));
    let out_addr: SocketAddr = ([127, 0, 0, 1], upstream_port).into();
    let out_addr_clone = out_addr;

    println!("Listening on http://{}", listener_addr);
    println!("Proxying on http://{}", out_addr);
    loop {
        // This is the `Service` that will handle the connection.
        // `service_fn` is a helper to convert a function that
        // returns a Response into a `Service`.
        let service = service_fn(move |mut req| {
            let uri_string = format!(
                "http://{}{}",
                out_addr_clone,
                req.uri()
                    .path_and_query()
                    .map(|x| x.as_str())
                    .unwrap_or("/")
            );
            let uri = uri_string.parse().unwrap();
            *req.uri_mut() = uri;

            let host = req.uri().host().expect("uri has no host");
            let port = req.uri().port_u16().unwrap_or(80);
            let addr = format!("{}:{}", host, port);

            async move {
                let client_stream = TcpStream::connect(addr).await.unwrap();
                let io = TokioIo::new(client_stream);

                let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
                tokio::task::spawn(async move {
                    conn.await
                        .unwrap_or_else(|err| println!("Connection failed: {:?}", err))
                });

                sender.send_request(req).await
            }
        });

        let (tcp_stream, _) = listener.accept().await.unwrap();
        let tls_acceptor = tls_acceptor.clone();

        tokio::task::spawn(async move {
            let tls_stream = tls_acceptor
                .accept(tcp_stream)
                .await
                .unwrap_or_else(|err| panic!("Failed to perform handshake: {err:#}"));
            http1::Builder::new()
                .serve_connection(TokioIo::new(tls_stream), service)
                .await
                .unwrap_or_else(|err| eprintln!("Failed to serve the connection: {err:#}"));
        });
    }
}
