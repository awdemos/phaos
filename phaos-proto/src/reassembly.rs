//! Out-of-order reassembly buffer (bounded by replay window).

use std::collections::{BTreeMap, VecDeque};

use phaos_core::frame::Frame;

#[derive(Debug, Clone, Default)]
pub struct Reassembly {
    next_expected: u16,
    buffer: BTreeMap<u16, Frame>,
    delivered: VecDeque<Frame>,
}

impl Reassembly {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn next_expected(&self) -> u16 {
        self.next_expected
    }

    pub fn insert(&mut self, frame: Frame) -> bool {
        let seq = frame.header.seq;
        if seq == self.next_expected {
            self.next_expected = self.next_expected.wrapping_add(1);
            self.delivered.push_back(frame);
            self.drain_buffered();
            true
        } else {
            self.buffer.insert(seq, frame);
            false
        }
    }

    fn drain_buffered(&mut self) {
        loop {
            let next = self.next_expected;
            if let Some(f) = self.buffer.remove(&next) {
                self.next_expected = self.next_expected.wrapping_add(1);
                self.delivered.push_back(f);
            } else {
                break;
            }
        }
    }

    pub fn pop_delivered(&mut self) -> Option<Frame> {
        self.delivered.pop_front()
    }

    pub fn buffered_len(&self) -> usize {
        self.buffer.len()
    }
}
