//! Identity signatures: ML-DSA-87 (FIPS 204) + ECDSA P-384.

use ml_dsa::{
    Generate, KeyExport, Keypair, MlDsa87, Signature as MlDsaSignature,
    SigningKey as MlDsaSigningKey,
};
use ml_dsa::signature::{Signer as MlDsaSigner, Verifier as MlDsaVerifier};

/// Self-signed identity holding both schemes. No classical fallback.
pub struct Identity {
    ml_dsa_sk: MlDsaSigningKey<MlDsa87>,
    p384_sk: p384::ecdsa::SigningKey,
}

impl Identity {
    /// Generate a self-signed identity (fresh ML-DSA-87 + ECDSA P-384 keypairs).
    pub fn self_signed() -> Self {
        Identity {
            ml_dsa_sk: MlDsaSigningKey::<MlDsa87>::generate(),
            p384_sk: p384::ecdsa::SigningKey::generate(),
        }
    }

    /// Sign `msg` with both schemes. Returns `(ml_dsa_sig, p384_sig)` where
    /// `ml_dsa_sig` is the exact-size byte array per FIPS 204 (as encoded by
    /// the crate) and `p384_sig` is the 96-byte (r||s) encoding.
    pub fn sign(&self, msg: &[u8]) -> (Vec<u8>, [u8; 96]) {
        use ml_dsa::SignatureEncoding;
        let ml_sig = <MlDsaSigningKey<MlDsa87> as MlDsaSigner<MlDsaSignature<MlDsa87>>>::sign(&self.ml_dsa_sk, msg);
        let ml_bytes = ml_sig.to_bytes().to_vec();

        let p384_sig = <p384::ecdsa::SigningKey as p384::ecdsa::signature::Signer<p384::ecdsa::Signature>>::sign(&self.p384_sk, msg);
        let p384_bytes: [u8; 96] = p384_sig.to_bytes().as_slice().try_into().expect("96-byte ECDSA sig");

        (ml_bytes, p384_bytes)
    }

    /// Verify both signatures against `self`'s public keys.
    pub fn verify(&self, msg: &[u8], ml_sig: &[u8], p384_sig: &[u8]) -> bool {
        // ML-DSA-87
        let ml_ok = match MlDsaSignature::<MlDsa87>::try_from(ml_sig) {
            Ok(sig) => <MlDsaSigningKey<MlDsa87> as Keypair>::verifying_key(&self.ml_dsa_sk)
                .verify(msg, &sig)
                .is_ok(),
            Err(_) => false,
        };

        // ECDSA P-384
        let p384_ok = match p384::ecdsa::Signature::from_slice(p384_sig) {
            Ok(sig) => <p384::ecdsa::SigningKey as p384::ecdsa::signature::Keypair>::verifying_key(&self.p384_sk)
                .verify(msg, &sig)
                .is_ok(),
            Err(_) => false,
        };

        ml_ok && p384_ok
    }

    /// Public keys: ML-DSA-87 + ECDSA P-384 SEC1 encoding.
    pub fn public_bytes(&self) -> (Vec<u8>, Vec<u8>) {
        let ml_pk = <MlDsaSigningKey<MlDsa87> as Keypair>::verifying_key(&self.ml_dsa_sk).to_bytes().to_vec();
        let p384_pk = <p384::ecdsa::SigningKey as p384::ecdsa::signature::Keypair>::verifying_key(&self.p384_sk).to_sec1_point(false).as_bytes().to_vec();
        (ml_pk, p384_pk)
    }
}
