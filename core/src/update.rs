//! Signed corpus updates. SPEC-019.
//!
//! A blob is `OOBUPD01`, a 64-byte ed25519 signature, then the payload.
//! The daemon verifies before it replaces a corpus. A bad signature keeps
//! the corpus already on disk.

use std::io::Read;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

const MAGIC: &[u8; 8] = b"OOBUPD01";

/// Why an update was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateError {
    /// Operator-facing explanation. Key bytes are not included.
    pub message: String,
}

impl std::fmt::Display for UpdateError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for UpdateError {}

/// Sign `payload` and wrap it. The secret is 32 bytes and stays with the publisher.
pub fn seal(secret: &[u8; 32], payload: &[u8]) -> Vec<u8> {
    let key = SigningKey::from_bytes(secret);
    let signature = key.sign(payload);
    let mut out = Vec::with_capacity(8 + 64 + payload.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&signature.to_bytes());
    out.extend_from_slice(payload);
    out
}

/// Verify and return the payload.
pub fn open(public: &[u8; 32], blob: &[u8]) -> Result<Vec<u8>, UpdateError> {
    if blob.len() < 8 + 64 || &blob[..8] != MAGIC {
        return Err(err("update magic is not OOBUPD01"));
    }
    let signature = Signature::from_bytes(blob[8..72].try_into().expect("64"));
    let payload = blob[72..].to_vec();
    let key = VerifyingKey::from_bytes(public).map_err(|_| err("update public key is invalid"))?;
    key.verify(&payload, &signature).map_err(|_| err("update signature mismatch"))?;
    Ok(payload)
}

/// Download one blob and verify it. The URL is the operator's configured endpoint.
pub fn fetch(url: &str, public: &[u8; 32], timeout: std::time::Duration) -> Result<Vec<u8>, UpdateError> {
    let agent = ureq::AgentBuilder::new().timeout(timeout).build();
    let response = agent.get(url).call().map_err(|error| err(format!("update fetch: {error}")))?;
    let mut bytes = Vec::new();
    response
        .into_reader()
        .read_to_end(&mut bytes)
        .map_err(|error| err(format!("update body: {error}")))?;
    open(public, &bytes)
}

/// Decode 64 hex characters into 32 bytes.
pub fn public_from_hex(text: &str) -> Result<[u8; 32], UpdateError> {
    if text.len() != 64 {
        return Err(err("update public key must be 64 hex characters"));
    }
    let mut out = [0u8; 32];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).map_err(|_| err("update public key is not hex"))?;
    }
    Ok(out)
}

fn err(message: impl Into<String>) -> UpdateError {
    UpdateError { message: message.into() }
}
