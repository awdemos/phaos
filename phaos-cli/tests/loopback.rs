use phaos_cli::commands::{client_roundtrip, handle_once};
use std::time::Duration;
use tokio::net::UdpSocket;

#[tokio::test]
async fn test_loopback_roundtrip() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();

    let server = tokio::spawn(async move {
        loop {
            let _ = handle_once(&socket).await;
        }
    });

    let message = "hello phaos";
    let reply = tokio::time::timeout(Duration::from_secs(10), client_roundtrip(addr, message))
        .await
        .expect("roundtrip timed out")
        .expect("roundtrip failed");

    server.abort();
    assert_eq!(String::from_utf8(reply).unwrap(), message);
}
