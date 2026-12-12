//! `MtlsPeer` outcomes through Rocket's local client: socket address and presented certificate only.
//!
//! `LocalRequest::identity` sets the request's client certificates directly, so no Rocket TLS
//! config is needed here; chain verification is Rocket's TLS layer and is not exercised.

use mtls_core::{
    rustls::pki_types::{pem::PemObject, CertificateDer},
    test_util::TestPki,
    PeerInfo, Policy,
};
use mtls_rocket::MtlsPeer;
use rocket::{
    get,
    http::{Header, Status},
    local::asynchronous::{Client, LocalResponse},
    routes,
};
use std::io::Cursor;

const REMOTE: &str = "127.0.0.1:9000";

#[get("/")]
fn who(p: MtlsPeer<'_>) -> String {
    format!("{} {}", p.remote, p.cert.subject())
}

/// Same path without the guard: reached only if `MtlsPeer` forwards instead of failing.
#[get("/", rank = 2)]
fn fallback() -> &'static str {
    "forwarded"
}

fn spki(cert_pem: &str) -> [u8; 32] {
    PeerInfo::spki_of(&CertificateDer::from_pem_slice(cert_pem.as_bytes()).unwrap()).unwrap()
}

fn allow(nets: &[&str]) -> Policy {
    Policy {
        allowed_networks: Some(nets.iter().map(|n| n.parse().unwrap()).collect()),
        ..Policy::default()
    }
}

async fn client(policy: Option<Policy>) -> Client {
    let mut rocket = rocket::build().mount("/", routes![who, fallback]);
    if let Some(p) = policy {
        rocket = rocket.manage(p);
    }
    Client::tracked(rocket).await.unwrap()
}

/// GET `/` with `cert` presented as the client identity and `remote` as the socket address.
async fn get<'c>(
    c: &'c Client,
    cert: Option<&str>,
    remote: Option<&str>,
    headers: &[(&'static str, &'static str)],
) -> LocalResponse<'c> {
    let mut req = c.get("/");
    if let Some(pem) = cert {
        req = req.identity(Cursor::new(pem.to_owned()));
    }
    if let Some(addr) = remote {
        req = req.remote(addr.parse().unwrap());
    }
    for (name, value) in headers {
        req = req.header(Header::new(*name, *value));
    }
    req.dispatch().await
}

#[rocket::async_test]
async fn no_cert_401() {
    let c = client(Some(Policy::default())).await;
    assert_eq!(
        get(&c, None, Some(REMOTE), &[]).await.status(),
        Status::Unauthorized
    );
}

#[rocket::async_test]
async fn cert_ok_200() {
    let pki = TestPki::new();
    let policy = Policy {
        spki_pins: Some(vec![spki(&pki.client.cert)]),
        ..allow(&["127.0.0.0/8"])
    };
    let c = client(Some(policy)).await;
    let res = get(&c, Some(&pki.client.cert), Some(REMOTE), &[]).await;
    assert_eq!(res.status(), Status::Ok);
    assert_eq!(
        res.into_string().await.unwrap(),
        "127.0.0.1:9000 CN=test-client"
    );
}

#[rocket::async_test]
async fn ip_denied_403() {
    let pki = TestPki::new();
    let c = client(Some(allow(&["10.0.0.0/8"]))).await;
    assert_eq!(
        get(&c, Some(&pki.client.cert), Some(REMOTE), &[])
            .await
            .status(),
        Status::Forbidden
    );
}

#[rocket::async_test]
async fn xri_header_ignored() {
    let pki = TestPki::new();
    let c = client(Some(allow(&["10.0.0.0/8"]))).await;
    let res = get(
        &c,
        Some(&pki.client.cert),
        Some(REMOTE),
        &[("X-Real-IP", "10.0.0.1")],
    )
    .await;
    assert_eq!(res.status(), Status::Forbidden);
}

#[rocket::async_test]
async fn no_remote_403() {
    let pki = TestPki::new();
    let c = client(Some(Policy::default())).await;
    assert_eq!(
        get(&c, Some(&pki.client.cert), None, &[]).await.status(),
        Status::Forbidden
    );
}

#[rocket::async_test]
async fn pin_mismatch_403() {
    let pki = TestPki::new();
    let policy = Policy {
        spki_pins: Some(vec![spki(&pki.other_ca_client.cert)]),
        ..Policy::default()
    };
    let c = client(Some(policy)).await;
    assert_eq!(
        get(&c, Some(&pki.client.cert), Some(REMOTE), &[])
            .await
            .status(),
        Status::Forbidden
    );
}

#[rocket::async_test]
async fn missing_policy_500() {
    let pki = TestPki::new();
    let c = client(None).await;
    assert_eq!(
        get(&c, Some(&pki.client.cert), Some(REMOTE), &[])
            .await
            .status(),
        Status::InternalServerError
    );
}
