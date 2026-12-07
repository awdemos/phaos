pub const MAGIC: [u8; 2] = *b"PH";
pub const VERSION: u8 = 1;
pub const MAX_PAYLOAD: usize = 1400;
pub const FRAME_HEADER_LEN: usize = 16;
pub const TAG_LEN: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameHeader {
    pub magic: [u8; 2],
    pub version: u8,
    pub flags: u8,
    pub conn_id: u64,
    pub seq: u16,
    pub payload_len: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameError {
    ShortHeader,
    BadMagic,
    UnsupportedVersion,
    PayloadTooLarge,
    MalformedLength,
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            FrameError::ShortHeader => "short header",
            FrameError::BadMagic => "bad magic",
            FrameError::UnsupportedVersion => "unsupported version",
            FrameError::PayloadTooLarge => "payload too large",
            FrameError::MalformedLength => "malformed length",
        };
        f.write_str(s)
    }
}

impl std::error::Error for FrameError {}

pub fn encode_header(h: &FrameHeader) -> [u8; FRAME_HEADER_LEN] {
    let mut out = [0u8; FRAME_HEADER_LEN];
    out[0..2].copy_from_slice(&h.magic);
    out[2] = h.version;
    out[3] = h.flags;
    out[4..12].copy_from_slice(&h.conn_id.to_be_bytes());
    out[12..14].copy_from_slice(&h.seq.to_be_bytes());
    out[14..16].copy_from_slice(&h.payload_len.to_be_bytes());
    out
}

pub fn decode_header(bytes: &[u8]) -> Result<FrameHeader, FrameError> {
    if bytes.len() < FRAME_HEADER_LEN {
        return Err(FrameError::ShortHeader);
    }
    let magic = [bytes[0], bytes[1]];
    if magic != MAGIC {
        return Err(FrameError::BadMagic);
    }
    let version = bytes[2];
    if version != VERSION {
        return Err(FrameError::UnsupportedVersion);
    }
    let flags = bytes[3];
    let conn_id = u64::from_be_bytes(bytes[4..12].try_into().unwrap());
    let seq = u16::from_be_bytes(bytes[12..14].try_into().unwrap());
    let payload_len = u16::from_be_bytes(bytes[14..16].try_into().unwrap());
    if payload_len as usize > MAX_PAYLOAD {
        return Err(FrameError::PayloadTooLarge);
    }
    Ok(FrameHeader {
        magic,
        version,
        flags,
        conn_id,
        seq,
        payload_len,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub header: FrameHeader,
    pub payload: Vec<u8>,
}

pub fn encode_frame(f: &Frame) -> Vec<u8> {
    debug_assert_eq!(f.payload.len(), f.header.payload_len as usize);
    let mut out = Vec::with_capacity(FRAME_HEADER_LEN + f.payload.len() + TAG_LEN);
    out.extend_from_slice(&encode_header(&f.header));
    out.extend_from_slice(&f.payload);
    out.extend_from_slice(&[0u8; TAG_LEN]); // reserved tag placeholder; caller substitutes real tag
    out
}

pub fn decode_frame(bytes: &[u8]) -> Result<Frame, FrameError> {
    let header = decode_header(bytes)?;
    let rest = &bytes[FRAME_HEADER_LEN..];
    if rest.len() < TAG_LEN {
        return Err(FrameError::MalformedLength);
    }
    let payload_end = rest.len() - TAG_LEN;
    if payload_end != header.payload_len as usize {
        return Err(FrameError::MalformedLength);
    }
    if payload_end > MAX_PAYLOAD {
        return Err(FrameError::PayloadTooLarge);
    }
    let payload = rest[..payload_end].to_vec();
    Ok(Frame { header, payload })
}
