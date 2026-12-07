//! Hybrid X25519 + ML-KEM-768 key exchange, HKDF traffic-key derivation,
//! ChaCha20-Poly1305 AEAD, blake3 transcript hash, and identity signatures
//! (ML-DSA-87 + ECDSA P-384).

pub mod aead;
pub mod keys;
pub mod transcript;
pub mod identity;

pub use aead::{random_nonce, CryptoError, TrafficKeys};
pub use keys::{derive_traffic_keys, encapsulate_to, ClientKeys, Encapsulated, HybridKeyExchange, ServerKeys};
pub use transcript::Transcript;
pub use identity::Identity;
