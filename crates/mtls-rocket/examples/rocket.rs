//! mTLS Rocket server on 127.0.0.1:8443: `rocket <server-cert.pem> <server-key.pem> <client-ca.pem>`.

use mtls_core::Policy;
use mtls_rocket::MtlsPeer;
use rocket::{
    config::{CipherSuite, MutualTls, TlsConfig},
    get, routes, Config,
};

#[get("/")]
fn hello(peer: MtlsPeer<'_>) -> String {
    format!("hello, {}\n", peer.cert.subject())
}

#[rocket::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 4 {
        eprintln!("usage: rocket <server-cert.pem> <server-key.pem> <client-ca.pem>");
        std::process::exit(2);
    }
    let tls = TlsConfig::from_paths(&args[1], &args[2])
        .with_ciphers(CipherSuite::TLS_V13_SET)
        .with_mutual(MutualTls::from_path(&args[3]).mandatory(true));
    let figment = Config::figment()
        .merge(("address", "127.0.0.1"))
        .merge(("port", 8443))
        .merge(("tls", tls));
    let launched = rocket::custom(figment)
        .manage(Policy::default())
        .mount("/", routes![hello])
        .launch()
        .await;
    if let Err(e) = launched {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
