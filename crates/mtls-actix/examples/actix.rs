//! mTLS actix-web server on 127.0.0.1:8443: `actix <server-cert.pem> <server-key.pem> <client-ca.pem>`.

use actix_web::{web, App, HttpServer};
use mtls_actix::{on_connect, rustls_config, ClientCert, MtlsGuard};
use mtls_core::{Identity, Policy, Server, Trust};

const ADDR: &str = "127.0.0.1:8443";

#[actix_web::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 4 {
        eprintln!("usage: actix <server-cert.pem> <server-key.pem> <client-ca.pem>");
        std::process::exit(2);
    }
    if let Err(e) = run(&args).await {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

async fn run(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let identity = Identity::from_pem_files(&args[1], &args[2])?;
    let trust = Trust::from_pem_file(&args[3])?;
    let server = Server::new(identity, trust, Policy::default())?;
    let policy = server.policy().clone();
    let http = HttpServer::new(move || {
        App::new()
            .wrap(MtlsGuard::new(policy.clone()))
            .route("/", web::get().to(hello))
    })
    .on_connect(on_connect)
    .bind_rustls_0_23(ADDR, rustls_config(&server))?;
    println!("listening on https://{ADDR}");
    http.run().await?;
    Ok(())
}

async fn hello(ClientCert(peer): ClientCert) -> String {
    format!("hello, {}\n", peer.subject)
}
