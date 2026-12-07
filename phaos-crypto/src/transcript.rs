//! Handshake transcript hash (blake3).

pub struct Transcript {
    state: blake3::Hasher,
}

impl Transcript {
    pub fn new() -> Self {
        Transcript { state: blake3::Hasher::new() }
    }

    /// Mix a message into the running hash.
    pub fn add(&mut self, msg: &[u8]) {
        self.state.update(msg);
    }

    /// Consume the transcript and return the 32-byte hash.
    pub fn finish(self) -> [u8; 32] {
        *self.state.finalize().as_bytes()
    }
}

impl Default for Transcript {
    fn default() -> Self {
        Self::new()
    }
}
