//! mTLS gRPC health server: `grpc <addr> <server-cert.pem> <server-key.pem> <client-ca.pem>`.

use mtls_core::{Identity, Policy, Server, Trust};
use mtls_grpc::{incoming, MtlsInterceptor, ALPN_H2};
use std::sync::Arc;
use tonic::service::interceptor::InterceptedService;

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 5 {
        eprintln!("usage: grpc <addr> <server-cert.pem> <server-key.pem> <client-ca.pem>");
        std::process::exit(2);
    }
    if let Err(e) = run(&args).await {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

async fn run(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let identity = Identity::from_pem_files(&args[2], &args[3])?;
    let trust = Trust::from_pem_file(&args[4])?;
    let policy = Policy {
        alpn: vec![ALPN_H2.to_vec()],
        ..Policy::default()
    };
    let server = Arc::new(Server::new(identity, trust, policy)?);
    let listener = tokio::net::TcpListener::bind(args[1].as_str()).await?;
    println!("listening on {}", listener.local_addr()?);
    let (_, health) = tonic_health::server::health_reporter();
    tonic::transport::Server::builder()
        .add_service(InterceptedService::new(
            health,
            // The server already enforced its policy; this requires a verified peer per request.
            MtlsInterceptor::new(Policy::default()),
        ))
        .serve_with_incoming(incoming(listener, server))
        .await?;
    Ok(())
}
