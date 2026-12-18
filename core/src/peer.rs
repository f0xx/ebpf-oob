//! Host-to-host exchange. SPEC-013.
//!
//! Identity is an Ed25519 key the operator generated. A session is an
//! ephemeral X25519 handshake signed by that key, then AES-256-GCM. A peer
//! whose key is not in the local pin set is dropped before the payload is read.

use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::time::Duration;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use curve25519_dalek::montgomery::MontgomeryPoint;
pub use ed25519_dalek::SigningKey;
use ed25519_dalek::{Signature, Signer, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};

const MAGIC: &[u8; 8] = b"OOBPEER1";

/// Write a new identity. Refuses to replace an existing file.
pub fn generate(path: &Path) -> Result<String, String> {
    if path.exists() {
        return Err("identity already exists".into());
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    }
    let key = SigningKey::generate(&mut OsRng);
    fs::write(path, key.to_bytes()).map_err(|error| error.to_string())?;
    let public = hex(&key.verifying_key().to_bytes());
    let _ = fs::write(path.with_extension("pub"), &public);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|error| error.to_string())?;
    }
    Ok(hex(&key.verifying_key().to_bytes()))
}

/// Load an identity written by [`generate`].
pub fn load(path: &Path) -> Result<SigningKey, String> {
    let bytes = fs::read(path).map_err(|error| error.to_string())?;
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "identity key must be 32 bytes".to_string())?;
    Ok(SigningKey::from_bytes(&bytes))
}

/// Hex of the public key a peer pins.
pub fn public_hex(key: &SigningKey) -> String {
    hex(&key.verifying_key().to_bytes())
}

/// Finish a handshake on an already accepted stream and return the payload.
pub fn answer(
    mut stream: TcpStream,
    pins: &HashSet<[u8; 32]>,
    identity: &SigningKey,
) -> Result<String, String> {
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|error| error.to_string())?;
    reply(&mut stream, pins, identity)
}

/// Accept one connection, check the pin, and return the caller's payload.
pub fn accept_one(listener: &TcpListener, pins: &HashSet<[u8; 32]>, identity: &SigningKey) -> Result<String, String> {
    let (mut stream, _) = listener.accept().map_err(|error| error.to_string())?;
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|error| error.to_string())?;
    reply(&mut stream, pins, identity)
}

fn reply(
    stream: &mut TcpStream,
    pins: &HashSet<[u8; 32]>,
    identity: &SigningKey,
) -> Result<String, String> {
    let key = handshake(stream, pins, identity, false)?;
    let body = read_secret(stream, &key)?;
    write_secret(stream, &key, b"ok")?;
    String::from_utf8(body).map_err(|_| "peer payload is not utf-8".into())
}

/// Dial `addr`, check the pin, send `payload`, and return the peer payload.
pub fn dial(addr: &str, pins: &HashSet<[u8; 32]>, identity: &SigningKey, payload: &str) -> Result<String, String> {
    let mut stream = TcpStream::connect(addr).map_err(|error| error.to_string())?;
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|error| error.to_string())?;
    let key = handshake(&mut stream, pins, identity, true)?;
    write_secret(&mut stream, &key, payload.as_bytes())?;
    let body = read_secret(&mut stream, &key)?;
    String::from_utf8(body).map_err(|_| "peer payload is not utf-8".into())
}

fn handshake(
    stream: &mut TcpStream,
    pins: &HashSet<[u8; 32]>,
    identity: &SigningKey,
    we_speak_first: bool,
) -> Result<[u8; 32], String> {
    let mine = hello(identity);
    let theirs = if we_speak_first {
        write_frame(stream, &mine)?;
        read_frame(stream)?
    } else {
        let incoming = read_frame(stream)?;
        write_frame(stream, &mine)?;
        incoming
    };
    let peer_public = verify_hello(&theirs)?;
    if !pins.contains(&peer_public) {
        return Err("peer key is not pinned".into());
    }
    let their_point = MontgomeryPoint(their_montgomery(&theirs)?);
    let shared = their_point.mul_clamped(identity.to_scalar_bytes());
    Ok(Sha256::digest(shared.to_bytes()).into())
}

fn hello(identity: &SigningKey) -> Vec<u8> {
    let ed = identity.verifying_key().to_bytes();
    let mont = identity.verifying_key().to_montgomery().to_bytes();
    let mut body = Vec::with_capacity(8 + 32 + 32);
    body.extend_from_slice(MAGIC);
    body.extend_from_slice(&ed);
    body.extend_from_slice(&mont);
    let signature = identity.sign(&body);
    body.extend_from_slice(&signature.to_bytes());
    body
}

fn verify_hello(body: &[u8]) -> Result<[u8; 32], String> {
    if body.len() != 8 + 32 + 32 + 64 || &body[..8] != MAGIC {
        return Err("bad peer hello".into());
    }
    let ed: [u8; 32] = body[8..40].try_into().unwrap();
    let signature = Signature::from_bytes(body[72..136].try_into().unwrap());
    let key = VerifyingKey::from_bytes(&ed).map_err(|error| error.to_string())?;
    key.verify(&body[..72], &signature).map_err(|_| "peer hello signature rejected".to_string())?;
    Ok(ed)
}

fn their_montgomery(body: &[u8]) -> Result<[u8; 32], String> {
    body[40..72].try_into().map_err(|_| "bad peer hello".to_string())
}

fn write_secret(stream: &mut TcpStream, key: &[u8; 32], plaintext: &[u8]) -> Result<(), String> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|error| error.to_string())?;
    let mut nonce_bytes = [0u8; 12];
    rand::RngCore::fill_bytes(&mut OsRng, &mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let cipher_text = cipher.encrypt(nonce, plaintext).map_err(|error| error.to_string())?;
    let mut frame = nonce_bytes.to_vec();
    frame.extend_from_slice(&cipher_text);
    write_frame(stream, &frame)
}

fn read_secret(stream: &mut TcpStream, key: &[u8; 32]) -> Result<Vec<u8>, String> {
    let frame = read_frame(stream)?;
    if frame.len() < 12 + 16 {
        return Err("short peer frame".into());
    }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|error| error.to_string())?;
    let nonce = Nonce::from_slice(&frame[..12]);
    cipher
        .decrypt(nonce, &frame[12..])
        .map_err(|_| "peer frame failed authentication".to_string())
}

fn write_frame(stream: &mut TcpStream, body: &[u8]) -> Result<(), String> {
    let len = u32::try_from(body.len()).map_err(|_| "frame too large".to_string())?;
    stream.write_all(&len.to_be_bytes()).map_err(|error| error.to_string())?;
    stream.write_all(body).map_err(|error| error.to_string())?;
    Ok(())
}

fn read_frame(stream: &mut TcpStream) -> Result<Vec<u8>, String> {
    let mut len_bytes = [0u8; 4];
    stream.read_exact(&mut len_bytes).map_err(|error| error.to_string())?;
    let len = u32::from_be_bytes(len_bytes) as usize;
    if len > 1024 * 1024 {
        return Err("peer frame is too large".into());
    }
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).map_err(|error| error.to_string())?;
    Ok(body)
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0xf) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener as StdListener;
    use std::thread;

    #[test]
    fn two_pinned_hosts_exchange_a_payload() {
        let server_key = SigningKey::generate(&mut OsRng);
        let client_key = SigningKey::generate(&mut OsRng);
        let mut server_pins = HashSet::new();
        server_pins.insert(client_key.verifying_key().to_bytes());
        let mut client_pins = HashSet::new();
        client_pins.insert(server_key.verifying_key().to_bytes());
        let listener = StdListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let key = handshake(&mut stream, &server_pins, &server_key, false).unwrap();
            let body = read_secret(&mut stream, &key).unwrap();
            write_secret(&mut stream, &key, b"pong").unwrap();
            String::from_utf8(body).unwrap()
        });
        let reply = dial(&addr.to_string(), &client_pins, &client_key, "ping").unwrap();
        assert_eq!(server.join().unwrap(), "ping");
        assert_eq!(reply, "pong");
    }

    #[test]
    fn answer_replies_ok() {
        let server_key = SigningKey::generate(&mut OsRng);
        let client_key = SigningKey::generate(&mut OsRng);
        let mut server_pins = HashSet::new();
        server_pins.insert(client_key.verifying_key().to_bytes());
        let mut client_pins = HashSet::new();
        client_pins.insert(server_key.verifying_key().to_bytes());
        let listener = StdListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            answer(stream, &server_pins, &server_key).unwrap()
        });
        let reply = dial(&addr.to_string(), &client_pins, &client_key, "ping").unwrap();
        assert_eq!(server.join().unwrap(), "ping");
        assert_eq!(reply, "ok");
    }

    #[test]
    fn an_unpinned_key_is_rejected() {
        let server_key = SigningKey::generate(&mut OsRng);
        let client_key = SigningKey::generate(&mut OsRng);
        let listener = StdListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            handshake(&mut stream, &HashSet::new(), &server_key, false)
        });
        let client = dial(&addr.to_string(), &HashSet::new(), &client_key, "ping");
        assert!(client.is_err());
        assert!(server.join().unwrap().is_err());
    }
}
