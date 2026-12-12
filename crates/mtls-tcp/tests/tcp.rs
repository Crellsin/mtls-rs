//! `TcpServer` end to end over loopback.

use mtls_core::{test_util::TestPki, Client, Policy, Server};
use mtls_tcp::TcpServer;
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

async fn start() -> (Client, TcpServer) {
    let pki = TestPki::new();
    let server = Server::new(pki.server.identity(), pki.trust(), Policy::default()).unwrap();
    let client = Client::new(pki.client.identity(), pki.trust(), Policy::default()).unwrap();
    let tcp = TcpServer::bind("127.0.0.1:0", Arc::new(server))
        .await
        .unwrap();
    (client, tcp)
}

#[tokio::test]
async fn echo_roundtrip() {
    let (client, mut tcp) = start().await;
    let port = tcp.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (peer, mut s) = tcp.accept().await.unwrap();
        assert!(peer.subject.contains("test-client"), "{}", peer.subject);
        let mut buf = [0u8; 4];
        s.read_exact(&mut buf).await.unwrap();
        s.write_all(&buf).await.unwrap();
        s.flush().await.unwrap();
        // Keep the stream open until the client has read the echo.
        let _ = s.read(&mut buf).await;
    });
    let (_, mut c) = client.connect("127.0.0.1", port).await.unwrap();
    c.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    c.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ping");
    drop(c);
    server.await.unwrap();
}

#[tokio::test]
async fn silent_client_does_not_block_accept() {
    let (client, mut tcp) = start().await;
    let port = tcp.local_addr().unwrap().port();
    let _silent = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let _c = client.connect("127.0.0.1", port).await.unwrap();
    let (peer, _) = timeout(Duration::from_secs(1), tcp.accept())
        .await
        .expect("accept blocked behind a silent client")
        .unwrap();
    assert!(peer.subject.contains("test-client"), "{}", peer.subject);
}
