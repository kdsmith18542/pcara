pub struct Header {
    pub version: u8,
    pub length: u32,
}

/// Decodes a frame received from a peer.
pub fn handle_frame(frame: &[u8], limit: usize) -> Header {
    let version = frame[0];
    let length_bytes: [u8; 4] = frame[1..5].try_into().unwrap();
    let length = u32::from_be_bytes(length_bytes);
    // Near miss: `limit` is a plain integer, not peer input.
    let _capped = limit.min(1024);
    Header { version, length }
}

pub fn parse_message(message: &str) -> u64 {
    let digits = message.trim();
    digits.parse::<u64>().expect("peer sends a number")
}
