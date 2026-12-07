use phaos_core::{Frame, FrameError, FrameHeader, MAGIC, MAX_PAYLOAD, VERSION};

fn sample_header() -> FrameHeader {
    FrameHeader {
        magic: MAGIC,
        version: VERSION,
        flags: 0x01,
        conn_id: 0x0123_4567_89ab_cdef,
        seq: 0xBEEF,
        payload_len: 5,
    }
}

#[test]
fn test_encode_decode_roundtrip() {
    let hdr = sample_header();
    let bytes = phaos_core::encode_header(&hdr);
    assert_eq!(bytes.len(), 16);
    let back = phaos_core::decode_header(&bytes).expect("decode_header");
    assert_eq!(back.magic, hdr.magic);
    assert_eq!(back.version, hdr.version);
    assert_eq!(back.flags, hdr.flags);
    assert_eq!(back.conn_id, hdr.conn_id);
    assert_eq!(back.seq, hdr.seq);
    assert_eq!(back.payload_len, hdr.payload_len);

    let frame = Frame {
        header: hdr,
        payload: b"hello".to_vec(),
    };
    let encoded = phaos_core::encode_frame(&frame);
    assert_eq!(encoded.len(), 16 + 5 + 16);
    let decoded = phaos_core::decode_frame(&encoded).expect("decode_frame");
    assert_eq!(decoded.header.conn_id, frame.header.conn_id);
    assert_eq!(decoded.header.seq, frame.header.seq);
    assert_eq!(decoded.payload, frame.payload);
}

#[test]
fn test_rejects_bad_magic() {
    let mut hdr = sample_header();
    let mut bytes = phaos_core::encode_header(&hdr);
    bytes[0] = b'X';
    let err = phaos_core::decode_header(&bytes).unwrap_err();
    assert!(matches!(err, FrameError::BadMagic));

    hdr.magic = *b"XX";
    hdr.payload_len = 3;
    let frame = Frame { header: hdr, payload: vec![1, 2, 3] };
    let encoded = phaos_core::encode_frame(&frame);
    let err = phaos_core::decode_frame(&encoded).unwrap_err();
    assert!(matches!(err, FrameError::BadMagic));
}

#[test]
fn test_rejects_oversized_payload() {
    let mut hdr = sample_header();
    hdr.payload_len = (MAX_PAYLOAD + 1) as u16;
    let err = phaos_core::decode_header(&phaos_core::encode_header(&hdr)).unwrap_err();
    assert!(matches!(err, FrameError::PayloadTooLarge));

    let frame = Frame {
        header: FrameHeader {
            payload_len: (MAX_PAYLOAD + 1) as u16,
            ..sample_header()
        },
        payload: vec![0u8; MAX_PAYLOAD + 1],
    };
    let encoded = phaos_core::encode_frame(&frame);
    let err = phaos_core::decode_frame(&encoded).unwrap_err();
    assert!(matches!(err, FrameError::PayloadTooLarge));
}

#[test]
fn test_rejects_short_header() {
    let err = phaos_core::decode_header(&[0u8; 8]).unwrap_err();
    assert!(matches!(err, FrameError::ShortHeader));

    let err = phaos_core::decode_frame(&[0u8; 10]).unwrap_err();
    assert!(matches!(err, FrameError::ShortHeader));
}

/// Deterministic fuzz: 10000 pseudo-random inputs must never panic decode_frame.
#[test]
fn test_decode_frame_no_panic_on_garbage() {
    let mut state = 0x9E3779B97F4A7C15u64;
    let mut rand = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for i in 0..10000 {
        let len = (rand() % 2200) as usize;
        let mut bytes = vec![0u8; len];
        for (j, b) in bytes.iter_mut().enumerate() {
            *b = ((rand() >> (j % 8 * 5)) & 0xFF) as u8;
        }
        if len >= 2 && i % 3 == 0 {
            bytes[0] = b'P';
            bytes[1] = b'H';
        }
        // decode_header and decode_frame must return Ok/Err, never panic.
        let _ = phaos_core::frame::decode_header(&bytes);
        let _ = phaos_core::frame::decode_frame(&bytes);
    }
}
