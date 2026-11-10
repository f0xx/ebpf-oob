//! Generated control-plane messages and the length-prefixed frame. SPEC-006.

#![deny(missing_docs)]

use prost::Message;

#[allow(missing_docs)]
pub mod oob {
    #[allow(missing_docs)]
    pub mod v1 {
        include!(concat!(env!("OUT_DIR"), "/oob.v1.rs"));
    }
}

/// Largest accepted payload, in bytes.
pub const MAX_FRAME: usize = 1_048_576;

/// Encode one envelope as a big-endian length prefix plus protobuf.
pub fn encode_frame(envelope: &oob::v1::Envelope) -> Result<Vec<u8>, std::io::Error> {
    let mut payload = Vec::new();
    envelope
        .encode(&mut payload)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
    if payload.is_empty() || payload.len() > MAX_FRAME {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "frame length out of range",
        ));
    }
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

/// Decode one seqpacket. The packet is the length prefix plus the payload.
pub fn decode_frame(packet: &[u8]) -> Result<oob::v1::Envelope, std::io::Error> {
    if packet.len() < 5 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "short frame",
        ));
    }
    let len = u32::from_be_bytes(packet[..4].try_into().expect("4")) as usize;
    if len == 0 || len > MAX_FRAME || packet.len() != 4 + len {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "frame length mismatch",
        ));
    }
    oob::v1::Envelope::decode(&packet[4..]).map_err(|error| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, error)
    })
}

/// Compare two tokens without stopping at the first difference.
pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}
