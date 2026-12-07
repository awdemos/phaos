use phaos_crypto::ServerKeys;
use phaos_cli::commands::{client_roundtrip, handle_once};
use std::time::Duration;
use tokio::net::UdpSocket;

#[tokio::test]
async fn test_loopback_roundtrip() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();

    let server = ServerKeys::generate();
    let x_pub = server.x25519_public();
    let kem_ek = server.kem_ek_bytes();

    let server_task = tokio::spawn(async move {
        loop {
            let _ = handle_once(&socket, &server).await;
        }
    });

    let message = "hello phaos";
    let reply =
        tokio::time::timeout(Duration::from_secs(10), client_roundtrip(addr, message, &x_pub, &kem_ek))
            .await
            .expect("roundtrip timed out")
            .expect("roundtrip failed");

    server_task.abort();
    assert_eq!(String::from_utf8(reply).unwrap(), message);
}

/// Regression test for H2: a short/malformed reply must not panic the client.
#[tokio::test]
async fn test_client_roundtrip_rejects_short_reply() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();

    let server = ServerKeys::generate();
    let x_pub = server.x25519_public();
    let kem_ek = server.kem_ek_bytes();

    // Malicious/buggy listener: replies with a header whose payload_len is 3
    // (below the 12-byte nonce minimum) but which is consistent with the actual bytes.
    let rogue = tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        let (len, from) = socket.recv_from(&mut buf).await.unwrap();
        let _ = len;
        // 5-byte payload + 16-byte header = 21 bytes; payload_len = 5
        let mut reply = vec![0u8; 21];
        reply[0..2].copy_from_slice(b"PH");
        reply[2] = 1;
        reply[3] = 0x01;
        reply[14..16].copy_from_slice(&5u16.to_be_bytes());
        // payload: 5 arbitrary bytes (< 12-byte nonce + 16-byte tag)
        socket.send_to(&reply, from).await.unwrap();
    });

    // Must return Err, not panic.
    let res = tokio::time::timeout(
        Duration::from_secs(10),
        client_roundtrip(addr, "ping", &x_pub, &kem_ek),
    )
    .await
    .expect("roundtrip timed out");
    assert!(res.is_err(), "short reply must be rejected");
    rogue.abort();
}

/// Regression test: oversized message must be rejected by build_datagram.
#[test]
fn test_build_datagram_rejects_oversized_message() {
    use phaos_cli::commands::build_datagram;
    let server = ServerKeys::generate();
    let x_pub = server.x25519_public();
    let kem_ek = server.kem_ek_bytes();
    // 1400-byte message + 1148-byte overhead exceeds MAX_PAYLOAD(1400)
    let big = "x".repeat(1400);
    let res = build_datagram(&big, 1, 0, &x_pub, &kem_ek);
    assert!(res.is_err());
    // Sanity check: a 200-byte message is accepted
    let ok = build_datagram(&"y".repeat(200), 1, 0, &x_pub, &kem_ek);
    assert!(ok.is_ok());
}

/// Regression test: invalid KEM encapsulation key bytes must error, not panic.
#[test]
fn test_build_datagram_rejects_bad_kem_ek() {
    use phaos_cli::commands::build_datagram;
    let server = ServerKeys::generate();
    let x_pub = server.x25519_public();
    let res = build_datagram("hello", 1, 0, &x_pub, &[0u8; 7]);
    assert!(res.is_err());
}
