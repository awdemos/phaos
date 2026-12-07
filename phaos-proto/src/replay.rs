//! Bounded replay-detection bitmap (v1: forward-distance check + received set).

#[derive(Debug, Clone)]
pub struct ReplayWindow {
    pub window: usize,
    pub high_water: u16, // next expected seq (contiguous ack high-water + 1)
    received: std::collections::BTreeSet<u16>,
}

impl ReplayWindow {
    pub fn new(window: usize) -> Self {
        Self { window, high_water: 0, received: std::collections::BTreeSet::new() }
    }

    /// true if `seq` is already known (replay)
    pub fn is_replay(&self, seq: u16) -> bool {
        let backward = self.high_water.wrapping_sub(seq);
        if backward > 0 && backward < (1 << 15) {
            return true;
        }
        self.received.contains(&seq)
    }

    /// true if out-of-window (too far ahead)
    pub fn is_out_of_window(&self, seq: u16) -> bool {
        (seq.wrapping_sub(self.high_water) as usize) >= self.window
    }

    /// mark seq seen; returns false if already present
    pub fn mark(&mut self, seq: u16) -> bool {
        if self.received.insert(seq) {
            true
        } else {
            false
        }
    }

    /// advance contiguous watermark past `seq` (caller ensures in-order)
    pub fn advance_past(&mut self, upto: u16) {
        self.high_water = upto.wrapping_add(1);
        self.received.retain(|&s| {
            let fwd = s.wrapping_sub(self.high_water) as u16;
            fwd > 0 && (fwd as usize) < self.window
        });
    }
}
