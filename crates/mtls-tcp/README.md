# mtls-tcp

Raw TCP convenience wrapper over the `mtls-core` bounded accept loop.

`TcpServer` binds a listener and hands out verified `(PeerInfo, TlsStream)` pairs. All
verification (IP check before TLS, TLS 1.3 handshake with client certificates, pins, CRLs)
happens in `mtls-core`; this crate adds none of its own. Clients use `Client` directly.

```no_run
use mtls_core::{Client, Identity, Policy, Server, Trust};
use mtls_tcp::TcpServer;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn serve() -> Result<(), Box<dyn std::error::Error>> {
    let identity = Identity::from_pem_files("server.pem", "server.key")?;
    let trust = Trust::from_pem_file("client-ca.pem")?;
    let server = Arc::new(Server::new(identity, trust, Policy::default())?);
    let mut tcp = TcpServer::bind("0.0.0.0:8443", server).await?;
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

async fn call() -> Result<(), Box<dyn std::error::Error>> {
    let identity = Identity::from_pem_files("client.pem", "client.key")?;
    let trust = Trust::from_pem_file("server-ca.pem")?;
    let client = Client::new(identity, trust, Policy::default())?;
    let (_peer, mut stream) = client.connect("server.example", 8443).await?;
    stream.write_all(b"hello").await?;
    Ok(())
}
```

A complete server is in `examples/echo.rs`. Handshake timeout (10 s) and the cap on concurrent
handshakes (256) come from `Policy` and are enforced by the core accept loop.
