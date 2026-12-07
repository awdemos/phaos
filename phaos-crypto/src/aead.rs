//! ChaCha20-Poly1305 AEAD for traffic frames.

use chacha20poly1305::aead::Aead;
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use std::fmt;

#[derive(Debug)]
pub enum CryptoError {
    DecryptionFailed,
    DecapsulationFailed,
    InvalidKeyLength,
    InvalidNonceLength,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CryptoError::DecryptionFailed => write!(f, "decryption failed (tag mismatch)"),
            CryptoError::DecapsulationFailed => write!(f, "KEM decapsulation failed"),
            CryptoError::InvalidKeyLength => write!(f, "invalid key length"),
            CryptoError::InvalidNonceLength => write!(f, "invalid nonce length"),
        }
    }
}

impl std::error::Error for CryptoError {}

/// Direction-aware traffic keys (send/recv).
pub struct TrafficKeys {
    pub send: [u8; 32],
    pub recv: [u8; 32],
}

impl TrafficKeys {
    /// Encrypt `plaintext` with `key` (one of send/recv). Returns ciphertext||tag.
    pub fn encrypt(
        &self,
        key: &[u8; 32],
        nonce: [u8; 12],
        plaintext: &[u8],
        aad: &[u8],
    ) -> Vec<u8> {
        let cipher = ChaCha20Poly1305::new_from_slice(key).expect("32-byte key");
        let nonce = Nonce::from_slice(&nonce);
        cipher.encrypt(nonce, chacha20poly1305::aead::Payload { msg: plaintext, aad }).expect("encryption")
    }

    /// Decrypt ciphertext||tag with `key`. Returns the plaintext or an error.
    pub fn decrypt(
        &self,
        key: &[u8; 32],
        nonce: [u8; 12],
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let cipher = ChaCha20Poly1305::new_from_slice(key).expect("32-byte key");
        let nonce = Nonce::from_slice(&nonce);
        cipher
            .decrypt(nonce, chacha20poly1305::aead::Payload { msg: ciphertext, aad })
            .map_err(|_| CryptoError::DecryptionFailed)
    }
}

/// Generate a random 12-byte nonce.
pub fn random_nonce() -> [u8; 12] {
    use rand::RngCore;
    let mut nonce = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    nonce
}
