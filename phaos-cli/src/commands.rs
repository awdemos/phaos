//! CLI command logic for the phaos binary.
//!
//! v1: identity provisioning is deferred. There is NO static or embedded
//! secret material in this binary. Each invocation generates ephemeral key
//! material at startup; the listener prints its public material so the
//! sender (or the operator) can configure it. The transcript is a documented
//! v1 constant standing in for a real handshake (identity provisioning is out
//! of scope).

use phaos_crypto::{
    derive_traffic_keys, encapsulate_to, random_nonce, ClientKeys, ServerKeys, Encapsulated,
};
use phaos_core::frame::{MAGIC, VERSION, FRAME_HEADER_LEN, MAX_PAYLOAD, FrameHeader};
use sha2::{Digest, Sha256};
use std::net::SocketAddr;

/// Hex-encode bytes (lowercase).
pub fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Parse hex-encoded bytes. Returns error on non-hex or odd length.
pub fn hex_bytes(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) {
        return Err("odd-length hex string".into());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        let pair = &s[i..i + 2];
        let v = u8::from_str_radix(pair, 16).map_err(|_| "non-hex character")?;
        out.push(v);
    }
    Ok(out)
}

/// v1 static transcript (identity provisioning deferred — documented).
fn transcript() -> [u8; 32] {
    let h = Sha256::digest(b"phaos-v1-transcript");
    h.into()
}

/// Envelope layout (payload section of a datagram):
///   kem_ct (1088) || client_x25519_pub (32) || nonce (12) || ciphertext||tag
pub const SENDER_X_PUB_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;
const ML_KEM_CT_LEN: usize = 1088; // ML-KEM-768 serialized ciphertext

fn datagram_payload_len(kem_ct_len: usize, message_len: usize) -> usize {
    kem_ct_len + SENDER_X_PUB_LEN + NONCE_LEN + message_len + TAG_LEN
}

/// Shared encrypt step: build an encrypted datagram to the receiver's public material.
fn build_client_payload(
    message: &str,
    conn_id: u64,
    seq: u16,
    receiver_x_pub: &[u8; 32],
    receiver_kem_ek: &[u8],
) -> Result<(Vec<u8>, phaos_crypto::TrafficKeys), String> {
    let transcript = transcript();
    let client_keys = ClientKeys::generate();
    let (enc, shared) = encapsulate_to(
        receiver_x_pub,
        receiver_kem_ek,
        &client_keys,
        &transcript,
    )
    .map_err(|e| format!("encapsulation failed: {e}"))?;
    let keys = derive_traffic_keys(&shared.ss, &transcript);

    let nonce = random_nonce();
    let msg_bytes = message.as_bytes();
    let payload_len = datagram_payload_len(enc.kem_ct.len(), msg_bytes.len());
    let header = FrameHeader {
        magic: MAGIC,
        version: VERSION,
        flags: 0x01,
        conn_id,
        seq,
        payload_len: payload_len as u16,
    };
    let aad = phaos_core::frame::encode_header(&header);

    let mut payload = Vec::with_capacity(payload_len);
    payload.extend_from_slice(&enc.kem_ct);
    payload.extend_from_slice(&client_keys.x25519_public());
    payload.extend_from_slice(&nonce);
    let ct = keys.encrypt(&keys.send, nonce, msg_bytes, &aad);
    payload.extend_from_slice(&ct);

    let mut datagram = aad.to_vec();
    datagram.extend_from_slice(&payload);
    Ok((datagram, keys))
}

/// Build an encrypted phaos datagram (as the sender).
pub fn build_datagram(
    message: &str,
    conn_id: u64,
    seq: u16,
    receiver_x_pub: &[u8; 32],
    receiver_kem_ek: &[u8],
) -> Result<Vec<u8>, String> {
    if message.len() > MAX_PAYLOAD {
        return Err("message too large".into());
    }
    if message.len() > MAX_PAYLOAD {
        return Err("message too large (max payload bytes)".into());
    }
    let (datagram, _keys) = build_client_payload(message, conn_id, seq, receiver_x_pub, receiver_kem_ek)?;
    let payload_len = datagram.len() - FRAME_HEADER_LEN;
    if payload_len > MAX_PAYLOAD {
        return Err("frame too large for wire format".into());
    }
    Ok(datagram)
}

/// In-process client: send `message` to `to`, then wait for the echoed reply.
pub async fn client_roundtrip(
    to: SocketAddr,
    message: &str,
    receiver_x_pub: &[u8; 32],
    receiver_kem_ek: &[u8],
) -> std::io::Result<Vec<u8>> {
    use tokio::net::UdpSocket;
    let socket = UdpSocket::bind("127.0.0.1:0").await?;
    let (datagram, keys) = build_client_payload(message, 1, 0, receiver_x_pub, receiver_kem_ek)
        .map_err(std::io::Error::other)?;

    socket.send_to(&datagram, to).await?;

    let mut buf = vec![0u8; 65535];
    let (len, _from) = socket.recv_from(&mut buf).await?;
    let reply = &buf[..len];
    let header = phaos_core::frame::decode_header(reply)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
    let payload_len = header.payload_len as usize;
    if payload_len + FRAME_HEADER_LEN != len {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "bad reply length"));
    }
    if payload_len < NONCE_LEN + TAG_LEN {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "reply payload too small"));
    }
    let reply_payload = &reply[FRAME_HEADER_LEN..];
    let (r_nonce_bytes, r_ct) = reply_payload.split_at(NONCE_LEN);
    let r_nonce: [u8; 12] = r_nonce_bytes.try_into().unwrap();
    let aad2 = phaos_core::frame::encode_header(&header);
    let pt = keys
        .decrypt(&keys.recv, r_nonce, r_ct, &aad2)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
    Ok(pt)
}

/// Decode a server-side datagram into `(kem_ct, x_pub, nonce, ct)` — or
/// return `None` if the shape is invalid. No panics, no unwraps.
type ServerParsed<'a> = (Vec<u8>, [u8; 32], [u8; 12], &'a [u8]);
fn parse_server_payload(payload: &[u8]) -> Option<ServerParsed<'_>> {
    if payload.len() < ML_KEM_CT_LEN + SENDER_X_PUB_LEN + NONCE_LEN + TAG_LEN {
        return None;
    }
    let kem_ct = payload[..ML_KEM_CT_LEN].to_vec();
    let x_pub: [u8; 32] = payload[ML_KEM_CT_LEN..ML_KEM_CT_LEN + 32].try_into().ok()?;
    let nonce: [u8; 12] = payload[ML_KEM_CT_LEN + 32..ML_KEM_CT_LEN + 44].try_into().ok()?;
    let ct = &payload[ML_KEM_CT_LEN + 44..];
    Some((kem_ct, x_pub, nonce, ct))
}

/// One server-side handling step: decode an incoming datagram, decrypt the
/// message, echo the plaintext back encrypted (same structure, server send direction).
pub async fn handle_once(
    socket: &tokio::net::UdpSocket,
    server: &ServerKeys,
) -> std::io::Result<()> {
    let mut buf = vec![0u8; 65535];
    let (len, from) = socket.recv_from(&mut buf).await?;
    let datagram = &buf[..len];
    let header = match phaos_core::frame::decode_header(datagram) {
        Ok(h) => h,
        Err(_) => return Ok(()),
    };
    if header.payload_len as usize + FRAME_HEADER_LEN != len {
        return Ok(()); // declared payload_len disagrees with actual bytes
    }
    let payload = &datagram[FRAME_HEADER_LEN..];
    let Some((kem_ct, x_pub, nonce, ct)) = parse_server_payload(payload) else {
        return Ok(());
    };
    let enc = Encapsulated {
        kem_ct,
        x25519_pub: x_pub,
    };
    let transcript = transcript();
    let shared = match server.decrypt(&enc, &transcript) {
        Ok(s) => s,
        Err(_) => return Ok(()), // decapsulation failed: drop the datagram
    };
    let keys = derive_traffic_keys(&shared.ss, &transcript);

    let aad = phaos_core::frame::encode_header(&header);
    let pt = match keys.decrypt(&keys.send, nonce, ct, &aad) {
        Ok(p) => p,
        Err(_) => return Ok(()),
    };

    let send_nonce = random_nonce();
    let r_payload_len = NONCE_LEN + pt.len() + TAG_LEN;
    let header2 = FrameHeader {
        magic: MAGIC,
        version: VERSION,
        flags: 0x01,
        conn_id: header.conn_id,
        seq: header.seq,
        payload_len: r_payload_len as u16,
    };
    let aad2 = phaos_core::frame::encode_header(&header2);
    let ct2 = keys.encrypt(&keys.recv, send_nonce, &pt, &aad2);
    let mut r_payload = Vec::with_capacity(NONCE_LEN + ct2.len());
    r_payload.extend_from_slice(&send_nonce);
    r_payload.extend_from_slice(&ct2);
    let mut reply = aad2.to_vec();
    reply.extend_from_slice(&r_payload);
    socket.send_to(&reply, from).await?;
    Ok(())
}

/// Plain listener step: decode a datagram and return the decrypted plaintext.
pub async fn handle_once_unwrapped(
    socket: &tokio::net::UdpSocket,
    server: &ServerKeys,
) -> std::io::Result<Option<(String, SocketAddr)>> {
    let mut buf = vec![0u8; 65535];
    let (len, from) = socket.recv_from(&mut buf).await?;
    let datagram = &buf[..len];
    let header = match phaos_core::frame::decode_header(datagram) {
        Ok(h) => h,
        Err(_) => return Ok(None),
    };
    if header.payload_len as usize + FRAME_HEADER_LEN != len {
        return Ok(None);
    }
    let payload = &datagram[FRAME_HEADER_LEN..];
    let Some((kem_ct, x_pub, nonce, ct)) = parse_server_payload(payload) else {
        return Ok(None);
    };
    let enc = Encapsulated {
        kem_ct,
        x25519_pub: x_pub,
    };
    let transcript = transcript();
    let shared = match server.decrypt(&enc, &transcript) {
        Ok(s) => s,
        Err(_) => return Ok(None),
    };
    let keys = derive_traffic_keys(&shared.ss, &transcript);
    let aad = phaos_core::frame::encode_header(&header);
    match keys.decrypt(&keys.send, nonce, ct, &aad) {
        Ok(pt) => Ok(Some((String::from_utf8_lossy(&pt).into_owned(), from))),
        Err(_) => Ok(None),
    }
}
