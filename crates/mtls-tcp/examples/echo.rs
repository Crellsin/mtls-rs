//! mTLS echo server: `echo <addr> <server-cert.pem> <server-key.pem> <client-ca.pem>`.

use mtls_core::{Identity, Policy, Server, Trust};
use mtls_tcp::TcpServer;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 5 {
        eprintln!("usage: echo <addr> <server-cert.pem> <server-key.pem> <client-ca.pem>");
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
    let server = Arc::new(Server::new(identity, trust, Policy::default())?);
    let mut tcp = TcpServer::bind(args[1].as_str(), server).await?;
    println!("listening on {}", tcp.local_addr()?);
    while let Some((peer, mut stream)) = tcp.accept().await {
        println!("connection from {}", peer.subject);
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok(n) = stream.read(&mut buf).await {
                if n == 0 || stream.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        });
    }
    Ok(())
}
