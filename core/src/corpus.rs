//! `OOBPAT01` pattern corpus. SPEC-019.
//!
//! Integers are little-endian. The matcher reads the content slices. It does
//! not parse the operator's JSON on the per-event path.

use crate::action::ActionKind;
use crate::event::EventKind;
use crate::finding::Severity;
use crate::pattern::Pattern;

const MAGIC: &[u8; 8] = b"OOBPAT01";
const HEADER_LEN: usize = 64;
const ENDIAN: u32 = 0x0102_0304;

/// Why a corpus file was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CorpusError {
    /// Operator-facing explanation. No file bytes.
    pub message: String,
}

impl std::fmt::Display for CorpusError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for CorpusError {}

/// IEEE CRC-32.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

/// Compile patterns into a corpus image.
pub fn compile(patterns: &[Pattern]) -> Vec<u8> {
    let mut contents: Vec<Vec<u8>> = Vec::with_capacity(patterns.len());
    for pattern in patterns {
        contents.push(encode_pattern(pattern));
    }
    let mut toc = Vec::new();
    let mut content = Vec::new();
    for (pattern, bytes) in patterns.iter().zip(contents.iter()) {
        let id = pattern.id.as_bytes();
        let offset = u32::try_from(content.len()).expect("corpus content fits u32");
        let length = u32::try_from(bytes.len()).expect("pattern content fits u32");
        toc.extend_from_slice(&(u16::try_from(id.len()).expect("id fits u16")).to_le_bytes());
        toc.extend_from_slice(id);
        toc.extend_from_slice(&offset.to_le_bytes());
        toc.extend_from_slice(&length.to_le_bytes());
        toc.extend_from_slice(&crc32(bytes).to_le_bytes());
        content.extend_from_slice(bytes);
    }
    let toc_offset = u32::try_from(HEADER_LEN).expect("header fits");
    let content_offset = toc_offset + u32::try_from(toc.len()).expect("toc fits");
    let mut header = vec![0u8; HEADER_LEN];
    header[..8].copy_from_slice(MAGIC);
    header[8..10].copy_from_slice(&1u16.to_le_bytes());
    header[12..16].copy_from_slice(&ENDIAN.to_le_bytes());
    header[20..24].copy_from_slice(&toc_offset.to_le_bytes());
    header[24..28].copy_from_slice(&u32::try_from(patterns.len()).expect("count").to_le_bytes());
    header[28..32].copy_from_slice(&content_offset.to_le_bytes());
    header[32..36].copy_from_slice(&u32::try_from(content.len()).expect("len").to_le_bytes());
    let sum = crc32(&header[..36]);
    header[36..40].copy_from_slice(&sum.to_le_bytes());
    let mut image = header;
    image.extend_from_slice(&toc);
    image.extend_from_slice(&content);
    image
}

/// Read patterns back from a corpus image.
pub fn parse(image: &[u8]) -> Result<Vec<Pattern>, CorpusError> {
    if image.len() < HEADER_LEN || &image[..8] != MAGIC {
        return Err(err("corpus magic is not OOBPAT01"));
    }
    if crc32(&image[..36]) != u32::from_le_bytes(image[36..40].try_into().expect("4")) {
        return Err(err("corpus header crc mismatch"));
    }
    let version = u16::from_le_bytes(image[8..10].try_into().expect("2"));
    if version != 1 {
        return Err(err("corpus version is not 1"));
    }
    if u32::from_le_bytes(image[12..16].try_into().expect("4")) != ENDIAN {
        return Err(err("corpus endian check failed"));
    }
    let feature_len = u32::from_le_bytes(image[16..20].try_into().expect("4")) as usize;
    let toc_offset = u32::from_le_bytes(image[20..24].try_into().expect("4")) as usize;
    let entries = u32::from_le_bytes(image[24..28].try_into().expect("4")) as usize;
    let content_offset = u32::from_le_bytes(image[28..32].try_into().expect("4")) as usize;
    let content_len = u32::from_le_bytes(image[32..36].try_into().expect("4")) as usize;
    if feature_len != 0 {
        return Err(err("phase 1a corpus has no feature section"));
    }
    if toc_offset != HEADER_LEN || content_offset + content_len != image.len() {
        return Err(err("corpus offsets do not cover the file"));
    }
    let mut cursor = toc_offset;
    let mut patterns = Vec::with_capacity(entries);
    for _ in 0..entries {
        if cursor + 2 > content_offset {
            return Err(err("truncated corpus toc"));
        }
        let id_len = u16::from_le_bytes(image[cursor..cursor + 2].try_into().expect("2")) as usize;
        cursor += 2;
        if cursor + id_len + 12 > content_offset {
            return Err(err("truncated corpus toc entry"));
        }
        let id = std::str::from_utf8(&image[cursor..cursor + id_len])
            .map_err(|_| err("pattern id is not utf-8"))?
            .to_string();
        cursor += id_len;
        let offset = u32::from_le_bytes(image[cursor..cursor + 4].try_into().expect("4")) as usize;
        let length = u32::from_le_bytes(image[cursor + 4..cursor + 8].try_into().expect("4")) as usize;
        let sum = u32::from_le_bytes(image[cursor + 8..cursor + 12].try_into().expect("4"));
        cursor += 12;
        let start = content_offset + offset;
        let end = start + length;
        if end > image.len() {
            return Err(err("pattern content is outside the corpus"));
        }
        let slice = &image[start..end];
        if crc32(slice) != sum {
            return Err(err("pattern content crc mismatch"));
        }
        patterns.push(decode_pattern(&id, slice)?);
    }
    if cursor != content_offset {
        return Err(err("corpus toc length mismatch"));
    }
    Ok(patterns)
}

fn encode_pattern(pattern: &Pattern) -> Vec<u8> {
    let app = pattern.app.as_deref().unwrap_or("").as_bytes();
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&1u16.to_le_bytes());
    let seq_len = u16::try_from(pattern.sequence.len()).expect("sequence fits u16");
    bytes.extend_from_slice(&seq_len.to_le_bytes());
    bytes.extend_from_slice(&u32::try_from(pattern.within_ms).unwrap_or(u32::MAX).to_le_bytes());
    bytes.push(pattern.severity as u8);
    bytes.push(pattern.recommend as u8);
    bytes.push(1);
    bytes.push(0);
    bytes.extend_from_slice(&pattern.reason_code.to_le_bytes());
    for kind in &pattern.sequence {
        bytes.extend_from_slice(&(*kind as u32).to_le_bytes());
    }
    let app_len = u16::try_from(app.len()).expect("app id fits u16");
    bytes.extend_from_slice(&app_len.to_le_bytes());
    bytes.extend_from_slice(app);
    bytes
}

fn decode_pattern(id: &str, bytes: &[u8]) -> Result<Pattern, CorpusError> {
    if bytes.len() < 16 {
        return Err(err("compiled pattern is truncated"));
    }
    let version = u16::from_le_bytes(bytes[0..2].try_into().expect("2"));
    if version != 1 {
        return Err(err("compiled pattern version is not 1"));
    }
    let seq_len = u16::from_le_bytes(bytes[2..4].try_into().expect("2")) as usize;
    let within_ms = u64::from(u32::from_le_bytes(bytes[4..8].try_into().expect("4")));
    let severity = Severity::from_u8(bytes[8]).ok_or_else(|| err("bad severity in corpus"))?;
    let recommend = ActionKind::from_u32(u32::from(bytes[9])).ok_or_else(|| err("bad action"))?;
    if bytes[10] != 1 {
        return Err(err("compiled pattern correlate is not pid"));
    }
    let reason_code = u32::from_le_bytes(bytes[12..16].try_into().expect("4"));
    let mut cursor = 16;
    let mut sequence = Vec::with_capacity(seq_len);
    for _ in 0..seq_len {
        if cursor + 4 > bytes.len() {
            return Err(err("compiled pattern sequence is truncated"));
        }
        let code = u32::from_le_bytes(bytes[cursor..cursor + 4].try_into().expect("4"));
        sequence.push(EventKind::from_u32(code).ok_or_else(|| err("bad event kind"))?);
        cursor += 4;
    }
    if cursor + 2 > bytes.len() {
        return Err(err("compiled pattern app id is truncated"));
    }
    let app_len = u16::from_le_bytes(bytes[cursor..cursor + 2].try_into().expect("2")) as usize;
    cursor += 2;
    if cursor + app_len != bytes.len() {
        return Err(err("compiled pattern app id length mismatch"));
    }
    let app = std::str::from_utf8(&bytes[cursor..]).map_err(|_| err("app id is not utf-8"))?;
    let app = if app.is_empty() {
        None
    } else {
        Some(app.to_string())
    };
    if sequence.is_empty() {
        return Err(err("compiled pattern has an empty sequence"));
    }
    Ok(Pattern {
        id: id.to_string(),
        sequence,
        within_ms,
        reason_code,
        severity,
        recommend,
        app,
    })
}

fn err(message: &str) -> CorpusError {
    CorpusError {
        message: message.to_string(),
    }
}
