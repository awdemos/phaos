use std::collections::{BTreeMap, BTreeSet, VecDeque};

use phaos_core::frame::{Frame, FrameHeader, MAGIC, VERSION, MAX_PAYLOAD};

#[derive(Debug, Clone)]
pub struct ConnectionConfig {
    pub max_payload: usize,
    pub batch_size: usize,
    pub retransmit_window: usize,
    pub replay_window: usize,
}

impl Default for ConnectionConfig {
    fn default() -> Self {
        Self {
            max_payload: MAX_PAYLOAD,
            batch_size: MAX_PAYLOAD,
            retransmit_window: 8,
            replay_window: 16,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtoError {
    OversizedPayload,
    OutOfWindow,
    Replay,
    Closed,
    InvalidFrame,
}

impl std::fmt::Display for ProtoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            ProtoError::OversizedPayload => "oversized payload",
            ProtoError::OutOfWindow => "out of window",
            ProtoError::Replay => "replay",
            ProtoError::Closed => "connection closed",
            ProtoError::InvalidFrame => "invalid frame",
        };
        f.write_str(s)
    }
}

impl std::error::Error for ProtoError {}

#[derive(Debug, Clone)]
pub struct Connection {
    conn_id: u64,
    config: ConnectionConfig,
    tx_seq: u16,
    rx_next: u16,                       // next seq expected in-order
    rx_buffer: VecDeque<Frame>,         // ordered delivery queue
    retransmit: BTreeMap<u16, Frame>,   // bounded retransmit queue (TX)
    out_of_order: BTreeMap<u16, Frame>, // buffered ahead-of-window frames
    received: BTreeSet<u16>,            // recent received seqs (replay detection)
    closed: bool,
}

impl Connection {
    pub fn new_outgoing(conn_id: u64) -> Self {
        Self {
            conn_id,
            config: ConnectionConfig::default(),
            tx_seq: 0,
            rx_next: 0,
            rx_buffer: VecDeque::new(),
            retransmit: BTreeMap::new(),
            out_of_order: BTreeMap::new(),
            received: BTreeSet::new(),
            closed: false,
        }
    }

    pub fn new_incoming(conn_id: u64) -> Self {
        Self::new_outgoing(conn_id)
    }

    pub fn send_frame(&mut self, payload: &[u8]) -> Result<Frame, ProtoError> {
        if self.closed {
            return Err(ProtoError::Closed);
        }
        if payload.len() > self.config.max_payload {
            return Err(ProtoError::OversizedPayload);
        }
        let seq = self.tx_seq;
        let frame = Frame {
            header: FrameHeader {
                magic: MAGIC,
                version: VERSION,
                flags: 0,
                conn_id: self.conn_id,
                seq,
                payload_len: payload.len() as u16,
            },
            payload: payload.to_vec(),
        };
        self.tx_seq = self.tx_seq.wrapping_add(1);
        // bounded retransmit queue: drop oldest when at cap
        if self.retransmit.len() >= self.config.retransmit_window {
            if let Some((&oldest, _)) = self.retransmit.iter().next() {
                self.retransmit.remove(&oldest);
            }
        }
        self.retransmit.insert(seq, frame.clone());
        Ok(frame)
    }

    pub fn recv_frame(&mut self, frame: Frame) -> Result<Frame, ProtoError> {
        if self.closed {
            return Err(ProtoError::Closed);
        }
        self.validate(&frame)?;
        let seq = frame.header.seq;

        let forward = seq.wrapping_sub(self.rx_next);
        let backward = self.rx_next.wrapping_sub(seq);

        // behind the expected point (and not a wrap-around artifact) -> replay
        if backward > 0 && backward < (1 << 15) {
            return Err(ProtoError::Replay);
        }
        // ahead of the window -> out of window
        if (forward as usize) >= self.config.replay_window {
            return Err(ProtoError::OutOfWindow);
        }
        if self.received.contains(&seq) {
            return Err(ProtoError::Replay);
        }

        self.received.insert(seq);

        if forward == 0 {
            self.rx_next = self.rx_next.wrapping_add(1);
            // purge received entries now behind (in-order acked)
            self.received.retain(|&s| {
                let fwd = s.wrapping_sub(self.rx_next);
                fwd > 0 && (fwd as usize) < self.config.replay_window
            });
            // drain contiguous buffered frames (their payloads are buffered for delivery)
            loop {
                let next = self.rx_next;
                if let Some(f) = self.out_of_order.remove(&next) {
                    self.rx_buffer.push_back(f);
                    self.rx_next = self.rx_next.wrapping_add(1);
                } else {
                    break;
                }
            }
            Ok(frame)
        } else {
            self.out_of_order.insert(seq, frame.clone());
            Ok(frame)
        }
    }

    /// High-water mark: last contiguous received seq. Returns `None` when no
    /// in-order frames have been received yet (rx_next == 0 and no buffer).
    pub fn ack_range(&mut self) -> Option<u16> {
        if self.rx_next == 0 && self.received.is_empty() {
            None
        } else {
            Some(self.rx_next.wrapping_sub(1))
        }
    }

    pub fn is_replay(&mut self, seq: u16) -> bool {
        if self.closed {
            return true;
        }
        let backward = self.rx_next.wrapping_sub(seq);
        if backward > 0 && backward < (1 << 15) {
            return true;
        }
        self.received.contains(&seq)
    }

    /// Drain in-order buffered frames (payloads buffered ahead of the window).
    pub fn drain_rx_buffer(&mut self) -> Vec<Frame> {
        self.rx_buffer.drain(..).collect()
    }

    pub fn close(mut self) -> Self {
        self.closed = true;
        self
    }

    fn validate(&self, frame: &Frame) -> Result<(), ProtoError> {
        if frame.payload.len() > self.config.max_payload {
            return Err(ProtoError::OversizedPayload);
        }
        if frame.header.magic != MAGIC || frame.header.version != VERSION {
            return Err(ProtoError::InvalidFrame);
        }
        if frame.header.conn_id != self.conn_id {
            return Err(ProtoError::InvalidFrame);
        }
        if frame.header.payload_len as usize != frame.payload.len() {
            return Err(ProtoError::InvalidFrame);
        }
        Ok(())
    }
}

impl Default for Connection {
    fn default() -> Self {
        Self::new_outgoing(0)
    }
}
