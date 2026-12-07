//! Hybrid X25519 + ML-KEM-768 key exchange.

use crate::aead::TrafficKeys;
use hkdf::Hkdf;
use ml_kem::{Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey, Kem, KeyExport, MlKem768};
use rand::rngs::OsRng;
use sha2::Sha256;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

/// Shared 32-byte secret produced by the hybrid exchange.
pub struct HybridKeyExchange {
    pub ss: [u8; 32],
}

impl HybridKeyExchange {
    /// Concatenate both underlying secrets, then HKDF-SHA256 it with the
    /// transcript so both sides derive the same `ss`.
    fn from_parts(x_ss: &[u8; 32], kem_ss: &[u8; 32], transcript: &[u8]) -> Self {
        let hk = Hkdf::<Sha256>::new(Some(transcript), &[x_ss.as_slice(), kem_ss.as_slice()].concat());
        let mut ss = [0u8; 32];
        hk.expand(b"phaos-hybrid-v1", &mut ss).expect("HKDF expand");
        HybridKeyExchange { ss }
    }
}

/// Server-side ephemeral state: X25519 ephemeral keypair + ML-KEM-768 keypair.
pub struct ServerKeys {
    x_sk: StaticSecret,
    kem_ek: EncapsulationKey<MlKem768>,
    kem_dk: DecapsulationKey<MlKem768>,
}

impl ServerKeys {
    /// Generate a fresh ephemeral server-side hybrid keypair.
    pub fn generate() -> Self {
        let mut x_bytes = [0u8; 32];
        rand::RngCore::fill_bytes(&mut OsRng, &mut x_bytes);
        let x_sk = StaticSecret::from(x_bytes);
        let (kem_dk, kem_ek) = MlKem768::generate_keypair();
        ServerKeys { x_sk, kem_ek, kem_dk }
    }

    /// Server ephemeral X25519 public key (32 bytes).
    pub fn x25519_public(&self) -> [u8; 32] {
        X25519PublicKey::from(&self.x_sk).to_bytes()
    }

    /// Serialized ML-KEM-768 encapsulation key.
    pub fn kem_ek_bytes(&self) -> Vec<u8> {
        self.kem_ek.to_bytes().to_vec()
    }

    /// Serialized ML-KEM-768 decapsulation key seed (64 bytes) — for v1
    /// static-key simulation; identity provisioning is deferred.
    pub fn kem_dk_bytes(&self) -> Vec<u8> {
        self.kem_dk.to_seed().expect("seeded decapsulation key").to_vec()
    }

    /// X25519 static secret (32 bytes) — for v1 static-key simulation.
    pub fn x_sk_bytes(&self) -> [u8; 32] {
        self.x_sk.to_bytes()
    }

    /// Reconstruct server-side ephemeral state from persisted key material.
    pub fn from_parts(x_sk: [u8; 32], kem_dk_bytes: &[u8]) -> Result<Self, crate::aead::CryptoError> {
        let seed: [u8; 64] = kem_dk_bytes.try_into()
            .map_err(|_| crate::aead::CryptoError::InvalidKeyLength)?;
        let kem_dk = DecapsulationKey::<MlKem768>::from_seed(seed.into());
        let kem_ek = kem_dk.encapsulation_key().clone();
        Ok(ServerKeys { x_sk: StaticSecret::from(x_sk), kem_ek, kem_dk })
    }

    /// Decapsulation side of the handshake. Given the payload produced by the
    /// client and the handshake transcript, derive the shared secret.
    pub fn decrypt(&self, enc: &Encapsulated, transcript: &[u8]) -> Result<HybridKeyExchange, crate::aead::CryptoError> {
        let x_pub = X25519PublicKey::from(enc.x25519_pub);
        let x_ss = self.x_sk.diffie_hellman(&x_pub);
        let kem_ss = self.kem_dk.decapsulate_slice(&enc.kem_ct)
            .map_err(|_| crate::aead::CryptoError::DecapsulationFailed)?;
        let kem_ss: [u8; 32] = kem_ss.as_slice().try_into()
            .map_err(|_| crate::aead::CryptoError::DecapsulationFailed)?;
        Ok(HybridKeyExchange::from_parts(x_ss.as_bytes(), &kem_ss, transcript))
    }
}

/// Client-side payload sent to the server.
pub struct Encapsulated {
    /// ML-KEM-768 ciphertext (serialized).
    pub kem_ct: Vec<u8>,
    /// Client ephemeral X25519 public key.
    pub x25519_pub: [u8; 32],
}

/// Client ephemeral state (secret part).
pub struct ClientKeys {
    x_sk: StaticSecret,
}

impl ClientKeys {
    pub fn generate() -> Self {
        let mut x_bytes = [0u8; 32];
        rand::RngCore::fill_bytes(&mut OsRng, &mut x_bytes);
        ClientKeys { x_sk: StaticSecret::from(x_bytes) }
    }

    pub fn x25519_public(&self) -> [u8; 32] {
        X25519PublicKey::from(&self.x_sk).to_bytes()
    }
}

/// Client encapsulates to the server's public material.
///
/// `server_x_pub`: server ephemeral X25519 public key (32 bytes).
/// `server_kem_ek_bytes`: serialized ML-KEM encapsulation key.
/// `transcript`: handshake transcript (client hello + server hello) as blake3.
pub fn encapsulate_to(
    server_x_pub: &[u8; 32],
    server_kem_ek_bytes: &[u8],
    client: &ClientKeys,
    transcript: &[u8],
) -> (Encapsulated, HybridKeyExchange) {
    let server_x = X25519PublicKey::from(*server_x_pub);
    let x_ss = client.x_sk.diffie_hellman(&server_x);

    let server_ek = EncapsulationKey::<MlKem768>::new_from_bytes(server_kem_ek_bytes)
        .expect("valid KEM encapsulation key");
    let (kem_ct, kem_ss_raw) = server_ek.encapsulate();
    let kem_ss: [u8; 32] = kem_ss_raw.as_slice().try_into().expect("32-byte KEM shared key");

    let enc = Encapsulated {
        kem_ct: kem_ct.to_vec(),
        x25519_pub: X25519PublicKey::from(&client.x_sk).to_bytes(),
    };
    let shared = HybridKeyExchange::from_parts(x_ss.as_bytes(), &kem_ss, transcript);
    (enc, shared)
}

/// Direction-aware HKDF-SHA256 traffic-key derivation.
///
/// `shared` is the IKM, `transcript` is the salt; two independent 32-byte keys
/// (send/recv directions) are derived via separate info labels.
pub fn derive_traffic_keys(shared: &[u8; 32], transcript: &[u8]) -> TrafficKeys {
    let hk = Hkdf::<Sha256>::new(Some(transcript), shared);
    let mut send = [0u8; 32];
    let mut recv = [0u8; 32];
    hk.expand(b"phaos-traffic-send", &mut send).expect("HKDF expand");
    hk.expand(b"phaos-traffic-recv", &mut recv).expect("HKDF expand");
    TrafficKeys { send, recv }
}

// Helper for parsing an encapsulation key from raw bytes.
trait EncapsKeyFromBytes {
    fn new_from_bytes(bytes: &[u8]) -> Result<EncapsulationKey<MlKem768>, ()>;
}

impl EncapsKeyFromBytes for EncapsulationKey<MlKem768> {
    fn new_from_bytes(bytes: &[u8]) -> Result<Self, ()> {
        use ml_kem::TryKeyInit;
        Self::new_from_slice(bytes).map_err(|_| ())
    }
}
