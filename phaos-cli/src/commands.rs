//! CLI command logic for the phaos binary.
//!
//! v1 simulation: identity provisioning is deferred. The receiver's hybrid
//! public key material (X25519 + ML-KEM-768 encapsulation key) is a static
//! constant embedded below, standing in for a published identity. The send
//! path runs a real ephemeral exchange against that static keypair
//! (X25519 diffie-hellman + ML-KEM encapsulation) and then encrypts the
//! payload with ChaCha20-Poly1305 traffic keys.

use phaos_crypto::{
    derive_traffic_keys, encapsulate_to, random_nonce, ClientKeys, ServerKeys, Encapsulated,
};
use phaos_core::frame::{MAGIC, VERSION, FRAME_HEADER_LEN, MAX_PAYLOAD, FrameHeader};
use sha2::{Digest, Sha256};
use std::net::SocketAddr;

/// Static simulated receiver identity (see module docs). Secret key material
/// is embedded only so `listen`/`bench` can decrypt local traffic; it is not
/// transmitted and is not a real provisioned identity.
pub const RECEIVER_X_SK_HEX: &str = "4f6e4ebd1ab855377459a4f9ad240d2f8b4d94d48dcc61eee9b902c8023e6a50";
pub const RECEIVER_X_PUB_HEX: &str = "6abe902c599a0527ec652c3c23cdd54bc35032129c3c8c2bc2a9501d66e27465";
pub const RECEIVER_KEM_EK_HEX: &str = "12067564b067ab0544f14094f4b9a8504c89d3c7bf7f5a9b406c5eae4809f9820f7ffc3d0f8a00b3c354c57cb8e2d52c2674a7e4c274aaeb6a4540cd2b60536ca6b42c165dad2c96459344a0c48d797623301b5339698ff4d699e875874be268cc0a6bf1d329384843866a33086ac2b2f9324b35cfbefa8943d83a79770327cb3ee25b4985d62cabe484b5b571b103a263a99b1c7c11d1e0a79d5c7460c0a32c6534fc366653a36e074a3dee923d46f8cea7dc335a31c6807002d7e08aa503cc9593c75567542cd87b0be61c64523936d64420aacaf968b9ac32c2427093ce55154b7a77ea55a1a9aa3a01c386f2eb9b7645a12120c2ecf63917ec49405a3173c5906ac626ef65a4c530bc895b44fc24958e0c418bea827213662134876111b103d76089015601557cb75984e889cca008a54b0b1504002b3c7c8d9fd706a03a33f30a7d9b53740423c55ce99c39ab697cd07a2658bcba33cf6f34aa2ee022ea62312e1a06b6360d91b9456b62423d595b3eb763acc80da30030b9512a54a91bb33403dd167fee94b93b722b84f123e972b62713bcde8b56af00353d585b43680207375b70e70715d97e7a014e87faa145b554358c96def39898732d50ea8a4b4baacbe49c57e06dbed078f9b90b18508d570a6f7ae7af92caab0b7b858831a991248c136052c594966de642877c594b976c9f59b13b8a9dd9438aa2c4b60cc02ffe17b46b4b1f827a081b53a9235ac151633dc49292f90b0026803a1668206072c8e0744ece708577b586c7692be93c10f8b880e9863f6644cc485319e8eb6447d694b07571c892c01a7248b2331d186245092b3869605f38a49a209b1138051611b02062b8abe85b1d1fa1550cc0a907ab8a9a950a313933230501179c313fa4a1a833532de52ee7610ec9bc5e67225adaf3cfbc19c46c9c165b607040136db2333327619d19951b18462215178f3a9a5edf3a58f8708045a8523e2181efb7586da73680a790ec112d4c421ce3391b0d6ca521e99c6c83980b8a45e46c09f0323e905b5b95420f9bd8653740302540520589caeeb296be7846e8512ec9856c0bf909d420ab4f831d52a96b19687691a25c54d14eec315a3d218ab327c39be2cbcf9840006407c9f740ffb50b2e033339a21058b37604911ffb7b1e43ba2dcc312f13d5747e333debf4768a13bd0fc402d92876bd5b499dc037b21829b8e0956f413ed7db3a74870320d81ade196a882584cad834e3f80849d447fca2702cebb1fa892574a2430fa28182796f6ba47fc76b24606a4121093d4b7824da0b8dc2529abd708e88f30003814ff4646563485b2e1ac2f8422c2dd47155f88c01bc734ad96b41bb14f614bce1f0a154a2153e814262456c4038b79855171b791b38c0aab351c4befb747bf177960cc30ed93b577ca43383c688b522270857e3db771e5c8fa7c8729ec29de7537d945b26a64c85901b0581d2419c353973b9aa906c5695ec7ab7a4a2ada71d7a2341fb1aa7bd88460e13cf8edbca188c202a12becf19b955287785f9ba2c5a950f3c0fb414391c4bb65e3baf02c79ca0c70749c678a5e98a0427b054975df932b7eb4330e6c324e665104147519ccba9e3433bc68ab82f67f6a8d2954519707923e2208ff576a7feea8b7937c4c0a0d973fe22fd532f";
pub const RECEIVER_KEM_DK_HEX: &str = "7fae693b0ea10c415d1b642018bd18b0a254f2e739d87fd924b8e79d123740bfd8312a1b44e0a161fce2ffecec1c9193c3a5c54ea3e6e13784cce7f20bbf96b3";

fn hex_bytes(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn receiver_x_sk() -> [u8; 32] {
    hex_bytes(RECEIVER_X_SK_HEX).try_into().expect("32-byte X25519 secret")
}

fn receiver_x_pub() -> [u8; 32] {
    hex_bytes(RECEIVER_X_PUB_HEX).try_into().expect("32-byte X25519 public")
}

pub fn receiver_kem_ek() -> Vec<u8> {
    hex_bytes(RECEIVER_KEM_EK_HEX)
}

pub fn receiver_kem_dk() -> Vec<u8> {
    hex_bytes(RECEIVER_KEM_DK_HEX)
}

pub fn static_receiver() -> ServerKeys {
    ServerKeys::from_parts(receiver_x_sk(), &receiver_kem_dk())
}

/// v1 static transcript (identity provisioning deferred).
fn transcript() -> [u8; 32] {
    let h = Sha256::digest(b"phaos-v1-transcript");
    h.into()
}

/// Envelope layout (payload section of a datagram):
///   kem_ct (1088) || client_x25519_pub (32) || nonce (12) || ciphertext||tag
pub const KEM_CT_LEN: usize = 1088;
pub const SENDER_X_PUB_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;

fn kem_ct_len() -> usize {
    KEM_CT_LEN
}

/// Build an encrypted phaos datagram (as the sender).
pub fn build_datagram(message: &str, conn_id: u64, seq: u16) -> Result<Vec<u8>, String> {
    if message.len() > MAX_PAYLOAD {
        return Err("message too large".into());
    }
    let transcript = transcript();
    let client_keys = ClientKeys::generate();
    let (enc, shared) = encapsulate_to(&receiver_x_pub(), &receiver_kem_ek(), &client_keys, &transcript);
    let keys = derive_traffic_keys(&shared.ss, &transcript);

    let nonce = random_nonce();
    let kem_ct_len = enc.kem_ct.len();
    let payload_len = kem_ct_len + 32 + 12 + message.len() + 16;
    let frame_header = FrameHeader {
        magic: MAGIC, version: VERSION, flags: 0x01,
        conn_id, seq, payload_len: payload_len as u16,
    };
    let header_bytes = phaos_core::frame::encode_header(&frame_header);

    let mut payload = Vec::with_capacity(payload_len);
    payload.extend_from_slice(&enc.kem_ct);
    payload.extend_from_slice(&client_keys.x25519_public());
    payload.extend_from_slice(&nonce);
    let ct = keys.encrypt(&keys.send, nonce, message.as_bytes(), &header_bytes);
    payload.extend_from_slice(&ct);
    let mut datagram = header_bytes.to_vec();
    datagram.extend_from_slice(&payload);
    Ok(datagram)
}

/// In-process client: send `message` to `to`, then wait for the echoed reply
/// and return the decrypted payload.
pub async fn client_roundtrip(to: SocketAddr, message: &str) -> std::io::Result<Vec<u8>> {
    use tokio::net::UdpSocket;
    let socket = UdpSocket::bind("127.0.0.1:0").await?;
    let transcript = transcript();
    let client_keys = ClientKeys::generate();
    let (enc, shared) = encapsulate_to(&receiver_x_pub(), &receiver_kem_ek(), &client_keys, &transcript);
    let keys = derive_traffic_keys(&shared.ss, &transcript);

    let nonce = random_nonce();
    let msg_bytes = message.as_bytes();
    let kem_ct_len = enc.kem_ct.len();
    let payload_len = kem_ct_len + 32 + 12 + msg_bytes.len() + 16;
    let header = FrameHeader {
        magic: MAGIC, version: VERSION, flags: 0x01,
        conn_id: 1, seq: 0, payload_len: payload_len as u16,
    };
    let aad = phaos_core::frame::encode_header(&header);

    let mut payload = Vec::with_capacity(payload_len);
    payload.extend_from_slice(&enc.kem_ct);
    payload.extend_from_slice(&client_keys.x25519_public());
    payload.extend_from_slice(&nonce);
    let ct = keys.encrypt(&keys.send, nonce, msg_bytes, &aad);
    payload.extend_from_slice(&ct);
    let mut datagram = phaos_core::frame::encode_header(&header).to_vec();
    datagram.extend_from_slice(&payload);

    socket.send_to(&datagram, to).await?;

    let mut buf = vec![0u8; 65535];
    let (len, _from) = socket.recv_from(&mut buf).await?;
    let reply = &buf[..len];
    let header = phaos_core::frame::decode_header(reply)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
    if header.payload_len as usize + FRAME_HEADER_LEN != len {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "bad reply length"));
    }
    let reply_payload = &reply[FRAME_HEADER_LEN..];
    let r_nonce: [u8; 12] = reply_payload[..12].try_into().unwrap();
    let r_ct = &reply_payload[12..];
    let aad2 = phaos_core::frame::encode_header(&header);
    let pt = keys.decrypt(&keys.recv, r_nonce, r_ct, &aad2)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
    Ok(pt)
}

/// One server-side handling step: decode an incoming datagram, decrypt the
/// message, echo the plaintext back encrypted (same structure, server send direction).
pub async fn handle_once(socket: &tokio::net::UdpSocket) -> std::io::Result<()> {
    let mut buf = vec![0u8; 65535];
    let (len, from) = socket.recv_from(&mut buf).await?;
    let datagram = &buf[..len];
    let header = match phaos_core::frame::decode_header(datagram) {
        Ok(h) => h,
        Err(_) => return Ok(()),
    };
    let payload = &datagram[FRAME_HEADER_LEN..];
    if payload.len() < kem_ct_len() + 32 + 12 + 16 {
        return Ok(());
    }
    let kem_ct = payload[..kem_ct_len()].to_vec();
    let x_pub: [u8; 32] = payload[kem_ct_len()..kem_ct_len() + 32].try_into().unwrap();
    let nonce: [u8; 12] = payload[kem_ct_len() + 32..kem_ct_len() + 44].try_into().unwrap();
    let ct = &payload[kem_ct_len() + 44..];
    let server = static_receiver();
    let enc = Encapsulated { kem_ct, x25519_pub: x_pub };
    let transcript = transcript();
    let shared = server.decrypt(&enc, &transcript);
    let keys = derive_traffic_keys(&shared.ss, &transcript);

    let aad = phaos_core::frame::encode_header(&header);
    let pt = match keys.decrypt(&keys.send, nonce, ct, &aad) {
        Ok(p) => p,
        Err(_) => return Ok(()),
    };

    let send_nonce = random_nonce();
    let r_payload_len = 12 + pt.len() + 16;
    let header2 = FrameHeader {
        magic: MAGIC, version: VERSION, flags: 0x01,
        conn_id: header.conn_id, seq: header.seq, payload_len: r_payload_len as u16,
    };
    let aad2 = phaos_core::frame::encode_header(&header2);
    let ct2 = keys.encrypt(&keys.recv, send_nonce, &pt, &aad2);
    let mut r_payload = Vec::with_capacity(12 + ct2.len());
    r_payload.extend_from_slice(&send_nonce);
    r_payload.extend_from_slice(&ct2);
    let mut reply = phaos_core::frame::encode_header(&header2).to_vec();
    reply.extend_from_slice(&r_payload);
    socket.send_to(&reply, from).await?;
    Ok(())
}

/// Plain listener step: decode a datagram and return the decrypted plaintext.
pub async fn handle_once_unwrapped(socket: &tokio::net::UdpSocket) -> std::io::Result<Option<(String, SocketAddr)>> {
    let mut buf = vec![0u8; 65535];
    let (len, from) = socket.recv_from(&mut buf).await?;
    let datagram = &buf[..len];
    let header = match phaos_core::frame::decode_header(datagram) {
        Ok(h) => h,
        Err(_) => return Ok(None),
    };
    let payload = &datagram[FRAME_HEADER_LEN..];
    if payload.len() < kem_ct_len() + 32 + 12 + 16 {
        return Ok(None);
    }
    let kem_ct = payload[..kem_ct_len()].to_vec();
    let x_pub: [u8; 32] = payload[kem_ct_len()..kem_ct_len() + 32].try_into().unwrap();
    let nonce: [u8; 12] = payload[kem_ct_len() + 32..kem_ct_len() + 44].try_into().unwrap();
    let ct = &payload[kem_ct_len() + 44..];
    let server = static_receiver();
    let enc = Encapsulated { kem_ct, x25519_pub: x_pub };
    let transcript = transcript();
    let shared = server.decrypt(&enc, &transcript);
    let keys = derive_traffic_keys(&shared.ss, &transcript);
    let aad = phaos_core::frame::encode_header(&header);
    match keys.decrypt(&keys.send, nonce, ct, &aad) {
        Ok(pt) => Ok(Some((String::from_utf8_lossy(&pt).into_owned(), from))),
        Err(_) => Ok(None),
    }
}
