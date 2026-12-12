//! `Server::spawn_accept_loop`: concurrency, pending-handshake cap and shutdown.

use mtls_core::{test_util::TestPki, tokio_rustls::server, Client, PeerInfo, Policy, Server};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc::Receiver,
    time::timeout,
};

type Conns = Receiver<(PeerInfo, server::TlsStream<TcpStream>)>;

/// Start an accept loop on `127.0.0.1:0`; returns a matching client, the port and the receiver.
async fn start(policy: Policy) -> (Client, u16, Conns) {
    let pki = TestPki::new();
    let server = Server::new(pki.server.identity(), pki.trust(), policy).unwrap();
    let client = Client::new(pki.client.identity(), pki.trust(), Policy::default()).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    (client, port, Arc::new(server).spawn_accept_loop(l))
}

/// A real client connects and its verified connection arrives on `rx`.
async fn real_client(client: &Client, port: u16, rx: &mut Conns) {
    let _c = client.connect("127.0.0.1", port).await.unwrap();
    let (peer, _) = rx.recv().await.unwrap();
    assert!(peer.subject.contains("test-client"), "{}", peer.subject);
}

async fn silent(port: u16) -> TcpStream {
    TcpStream::connect(("127.0.0.1", port)).await.unwrap()
}

#[tokio::test]
async fn accept_loop_does_not_serialize() {
    let (client, port, mut rx) = start(Policy::default()).await;
    let _silent = silent(port).await;
    timeout(Duration::from_secs(1), real_client(&client, port, &mut rx))
        .await
        .expect("real client blocked behind a silent one");
}

#[tokio::test]
async fn pending_cap_enforced() {
    let (client, port, mut rx) = start(Policy {
        max_pending_handshakes: 1,
        handshake_timeout: Duration::from_millis(500),
        ..Policy::default()
    })
    .await;
    let _silent = silent(port).await;
    let t = Instant::now();
    timeout(Duration::from_secs(5), real_client(&client, port, &mut rx))
        .await
        .expect("real client never got the freed slot");
    // The only slot is held by the silent client until its 500 ms handshake timeout.
    assert!(
        t.elapsed() >= Duration::from_millis(400),
        "{:?}",
        t.elapsed()
    );
}

#[tokio::test]
async fn garbage_client_does_not_stop_loop() {
    let (client, port, mut rx) = start(Policy::default()).await;
    let mut junk = silent(port).await;
    junk.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
    drop(junk);
    timeout(Duration::from_secs(5), real_client(&client, port, &mut rx))
        .await
        .expect("loop stopped after a garbage client");
}

#[tokio::test]
async fn loop_stops_when_receiver_dropped() {
    let (client, port, mut rx) = start(Policy::default()).await;
    real_client(&client, port, &mut rx).await; // the loop is running
    drop(rx);
    // A live loop would accept and wait 10 s for a ClientHello; a stopped one has dropped the
    // listener, so the connect is refused or the backlogged socket is reset.
    let closed = timeout(Duration::from_secs(2), async {
        match TcpStream::connect(("127.0.0.1", port)).await {
            Err(_) => true,
            Ok(mut s) => matches!(s.read(&mut [0u8; 1]).await, Ok(0) | Err(_)),
        }
    })
    .await
    .expect("connection still open after 2 s: the loop kept accepting");
    assert!(closed, "server sent bytes to a silent client");
}
