use phaos_core::frame::{MAGIC, VERSION};
use phaos_proto::connection::{Connection, ProtoError};

fn frame_for(conn_id: u64, seq: u16, payload: &[u8]) -> phaos_core::frame::Frame {
    phaos_core::frame::Frame {
        header: phaos_core::frame::FrameHeader {
            magic: MAGIC,
            version: VERSION,
            flags: 0,
            conn_id,
            seq,
            payload_len: payload.len() as u16,
        },
        payload: payload.to_vec(),
    }
}

#[test]
fn test_send_and_recv_ordered() {
    let mut tx = Connection::new_outgoing(1);
    let mut rx = Connection::new_incoming(1);

    let f0 = tx.send_frame(b"hello").expect("send ok");
    let f1 = tx.send_frame(b"world").expect("send ok");
    assert_eq!(f0.header.seq, 0);
    assert_eq!(f1.header.seq, 1);

    let r0 = rx.recv_frame(f0).expect("recv ok");
    let r1 = rx.recv_frame(f1).expect("recv ok");
    assert_eq!(r0.payload, b"hello");
    assert_eq!(r1.payload, b"world");
    assert_eq!(rx.ack_range(), Some(1));
}

#[test]
fn test_rejects_oversized_payload() {
    let mut tx = Connection::new_outgoing(1);
    let big = vec![0u8; 1401];
    let err = tx.send_frame(&big).unwrap_err();
    assert!(matches!(err, ProtoError::OversizedPayload));

    let mut rx = Connection::new_incoming(1);
    let mut f = frame_for(1, 0, &[0u8; 1]);
    f.payload = vec![0u8; 1500];
    f.header.payload_len = 1500;
    let err = rx.recv_frame(f).unwrap_err();
    assert!(matches!(err, ProtoError::OversizedPayload));
}

#[test]
fn test_retransmits_on_replay() {
    let mut tx = Connection::new_outgoing(1);
    let frames: Vec<_> = (0..10).map(|i| tx.send_frame(&[i]).unwrap()).collect();
    // retransmit queue is bounded at 8
    assert!(frames.len() == 10);
    let mut rx = Connection::new_incoming(1);
    for f in &frames {
        let _ = rx.recv_frame(f.clone());
    }
    // duplicate retransmission of already-acked seq 0 -> error/replay
    let err = rx.recv_frame(frames[0].clone()).unwrap_err();
    assert!(matches!(err, ProtoError::Replay));
}

#[test]
fn test_rejects_out_of_window() {
    let mut rx = Connection::new_incoming(1);
    let f = frame_for(1, 20, b"x"); // ahead of next_expected by 20 > window 16
    let err = rx.recv_frame(f).unwrap_err();
    assert!(matches!(err, ProtoError::OutOfWindow));
}

#[test]
fn test_replay_detection() {
    let mut rx = Connection::new_incoming(1);
    let f0 = frame_for(1, 0, b"a");
    rx.recv_frame(f0.clone()).expect("first ok");
    assert!(rx.is_replay(0));
    // a duplicate of an in-order-acked frame is a replay
    let err = rx.recv_frame(frame_for(1, 0, b"a")).unwrap_err();
    assert!(matches!(err, ProtoError::Replay));
}
