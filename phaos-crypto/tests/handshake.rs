use phaos_crypto::{
    derive_traffic_keys, encapsulate_to, ClientKeys, Identity, ServerKeys,
    Transcript,
};

fn transcript_pair(client_hello: &[u8], server_hello: &[u8]) -> Vec<u8> {
    let mut t = Transcript::new();
    t.add(client_hello);
    t.add(server_hello);
    t.finish().to_vec()
}

#[test]
fn test_hybrid_exchange_roundtrip() {
    let server = ServerKeys::generate();
    let client = ClientKeys::generate();

    let client_hello = client.x25519_public();
    let server_hello = server.x25519_public();
    let transcript = transcript_pair(&client_hello, &server_hello);

    let (enc, client_shared) = encapsulate_to(
        &server.x25519_public(),
        &server.kem_ek_bytes(),
        &client,
        &transcript,
    ).expect("encapsulate_to");
    let server_shared = server.decrypt(&enc, &transcript).expect("decrypt");

    assert_eq!(client_shared.ss, server_shared.ss);
}

#[test]
fn test_traffic_keys_are_distinct_per_direction() {
    let server = ServerKeys::generate();
    let client = ClientKeys::generate();

    let client_hello = client.x25519_public();
    let server_hello = server.x25519_public();
    let transcript = transcript_pair(&client_hello, &server_hello);

    let (enc, client_shared) = encapsulate_to(
        &server.x25519_public(),
        &server.kem_ek_bytes(),
        &client,
        &transcript,
    ).expect("encapsulate_to");
    let server_shared = server.decrypt(&enc, &transcript).expect("decrypt");

    let client_keys = derive_traffic_keys(&client_shared.ss, &transcript);
    let server_keys = derive_traffic_keys(&server_shared.ss, &transcript);

    // Keys are distinct per direction and match on both sides.
    assert_ne!(client_keys.send, client_keys.recv);
    assert_eq!(client_keys.send, server_keys.send);
    assert_eq!(client_keys.recv, server_keys.recv);
    // send key != recv key on both sides (no directional reuse)
    assert_ne!(server_keys.send, server_keys.recv);
}

#[test]
fn test_aead_roundtrip_and_tamper_detection() {
    use phaos_crypto::aead::random_nonce;
    let keys = derive_traffic_keys(&[7u8; 32], b"test-transcript");
    let nonce = random_nonce();
    let plaintext = b"low-latency frame payload";
    let aad = b"frame-header-bytes";

    let ct = keys.encrypt(&keys.send, nonce, plaintext, aad);
    assert_ne!(ct, plaintext);

    let pt = keys.decrypt(&keys.send, nonce, &ct, aad).expect("decrypt");
    assert_eq!(pt, plaintext);

    // Tamper: flip a byte in the ciphertext.
    let mut tampered = ct.clone();
    tampered[0] ^= 0x01;
    assert!(keys.decrypt(&keys.send, nonce, &tampered, aad).is_err());

    // Wrong AAD must fail.
    assert!(keys.decrypt(&keys.send, nonce, &ct, b"wrong-aad").is_err());
}

#[test]
fn test_transcript_commits_to_both_directions() {
    let mut t1 = Transcript::new();
    t1.add(b"client-hello");
    t1.add(b"server-hello");
    let h1 = t1.finish();

    let mut t2 = Transcript::new();
    t2.add(b"server-hello");
    t2.add(b"client-hello");
    let h2 = t2.finish();

    // Order matters: committing to both sides in the same order yields same hash.
    let mut t3 = Transcript::new();
    t3.add(b"client-hello");
    t3.add(b"server-hello");
    let h3 = t3.finish();

    assert_eq!(h1, h3);
    assert_ne!(h1, h2);
}

#[test]
fn test_identity_sign_verify() {
    let id = Identity::self_signed();
    let msg = b"phaos identity message";

    let (ml_sig, p384_sig) = id.sign(msg);

    // Exact sizes (not hard-coded 4864): ML-DSA-87 sig is 4627 bytes.
    assert_eq!(ml_sig.len(), 4627, "ML-DSA-87 signature length");
    assert_eq!(p384_sig.len(), 96, "ECDSA P-384 signature length");

    assert!(id.verify(msg, &ml_sig, &p384_sig));

    // Tampering must fail.
    let mut bad_ml = ml_sig.clone();
    bad_ml[0] ^= 0x01;
    assert!(!id.verify(msg, &bad_ml, &p384_sig));

    let mut bad_p384 = p384_sig;
    bad_p384[0] ^= 0x01;
    assert!(!id.verify(msg, &ml_sig, &bad_p384));

    // Wrong message must fail.
    assert!(!id.verify(b"different message", &ml_sig, &p384_sig));
}

#[test]
fn test_malformed_kem_ciphertext_returns_error_not_panic() {
    let server = ServerKeys::generate();
    let client = ClientKeys::generate();
    let transcript = transcript_pair(&client.x25519_public(), &server.x25519_public());

    let enc = phaos_crypto::Encapsulated {
        kem_ct: vec![0xAB; 1088], // garbage ciphertext
        x25519_pub: client.x25519_public(),
    };
    // ML-KEM decapsulation is implicitly-rejecting: a full-length but garbage
    // ciphertext does NOT error — it yields a pseudorandom key (FIPS 204).
    // What matters is it does NOT panic.
    let _ = server.decrypt(&enc, &transcript);

    // Short garbage KEM ciphertext (wrong length) must also return Err.
    let enc2 = phaos_crypto::Encapsulated {
        kem_ct: vec![0x00; 17],
        x25519_pub: client.x25519_public(),
    };
    assert!(server.decrypt(&enc2, &transcript).is_err());
}
