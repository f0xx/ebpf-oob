//! Encrypted SQLite lookup. SPEC-019.
//!
//! SQLCipher is not installed here, so page-level VFS encryption is not used.
//! Every payload column is AES-256-GCM. The database file is mode 0600.
//! A missing key does not open a plaintext payload store.

use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use rand::RngCore;
use rusqlite::{params, Connection};

/// Lookup handle. Payloads passed to [`Store::put_finding`] are plaintext and
/// are stored encrypted.
pub struct Store {
    conn: Connection,
    key: [u8; 32],
    path: PathBuf,
}

/// Why the lookup store refused an operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreError {
    /// Operator-facing explanation. The key is not included.
    pub message: String,
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for StoreError {}

impl Store {
    /// Open or create `path`, encrypting payloads with `key`.
    pub fn open(path: &Path, key: &[u8; 32]) -> Result<Self, StoreError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|error| err(format!("lookup dir: {error}")))?;
            set_mode(parent, 0o750)?;
        }
        let conn = Connection::open(path).map_err(|error| err(format!("lookup open: {error}")))?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY,
                pidns INTEGER NOT NULL,
                pid INTEGER NOT NULL,
                detector TEXT NOT NULL,
                observed_at INTEGER NOT NULL,
                payload BLOB NOT NULL
            );
            CREATE INDEX IF NOT EXISTS findings_lookup
                ON findings (pidns, pid, detector, observed_at);
            CREATE TABLE IF NOT EXISTS decisions (
                id INTEGER PRIMARY KEY,
                observed_at INTEGER NOT NULL,
                payload BLOB NOT NULL
            );
            CREATE INDEX IF NOT EXISTS decisions_time ON decisions (observed_at);
            CREATE TABLE IF NOT EXISTS identity (
                sha256 TEXT PRIMARY KEY,
                payload BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS feedback (
                id INTEGER PRIMARY KEY,
                observed_at INTEGER NOT NULL,
                payload BLOB NOT NULL
            );",
        )
        .map_err(|error| err(format!("lookup schema: {error}")))?;
        set_mode(path, 0o600)?;
        Ok(Self {
            conn,
            key: *key,
            path: path.to_path_buf(),
        })
    }

    /// Path of the database file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Insert one finding payload.
    pub fn put_finding(
        &self,
        pidns: u64,
        pid: i32,
        detector: &str,
        observed_at: u64,
        payload: &[u8],
    ) -> Result<(), StoreError> {
        let sealed = seal(&self.key, payload)?;
        self.conn
            .execute(
                "INSERT INTO findings (pidns, pid, detector, observed_at, payload)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![pidns, pid, detector, observed_at as i64, sealed],
            )
            .map_err(|error| err(format!("lookup insert: {error}")))?;
        Ok(())
    }

    /// Insert one decision payload.
    pub fn put_decision(&self, observed_at: u64, payload: &[u8]) -> Result<(), StoreError> {
        let sealed = seal(&self.key, payload)?;
        self.conn
            .execute(
                "INSERT INTO decisions (observed_at, payload) VALUES (?1, ?2)",
                params![observed_at as i64, sealed],
            )
            .map_err(|error| err(format!("lookup decision: {error}")))?;
        Ok(())
    }

    /// Decrypt finding payloads for one pid and detector.
    pub fn lookup_findings(
        &self,
        pidns: u64,
        pid: i32,
        detector: &str,
    ) -> Result<Vec<Vec<u8>>, StoreError> {
        let mut statement = self
            .conn
            .prepare(
                "SELECT payload FROM findings
                 WHERE pidns = ?1 AND pid = ?2 AND detector = ?3
                 ORDER BY observed_at",
            )
            .map_err(|error| err(format!("lookup query: {error}")))?;
        let rows = statement
            .query_map(params![pidns, pid, detector], |row| row.get::<_, Vec<u8>>(0))
            .map_err(|error| err(format!("lookup query: {error}")))?;
        let mut out = Vec::new();
        for row in rows {
            let sealed = row.map_err(|error| err(format!("lookup row: {error}")))?;
            out.push(open_seal(&self.key, &sealed)?);
        }
        Ok(out)
    }
}

/// Read a 32-byte key file, or derive one with Argon2id from `password`.
pub fn load_key(key_path: Option<&Path>, password: Option<&str>, state_dir: &Path) -> Result<[u8; 32], StoreError> {
    if let Some(path) = key_path {
        if path.as_os_str().is_empty() {
            return load_key(None, password, state_dir);
        }
        return read_key_file(path);
    }
    if let Some(password) = password {
        if !password.is_empty() {
            let salt_path = state_dir.join("lookup.salt");
            let salt = if salt_path.exists() {
                fs::read(&salt_path).map_err(|error| err(format!("salt read: {error}")))?
            } else {
                let mut salt = vec![0u8; 16];
                rand::rngs::OsRng.fill_bytes(&mut salt);
                write_secret(&salt_path, &salt)?;
                salt
            };
            if salt.len() < 16 {
                return Err(err("lookup salt is too short"));
            }
            return derive_key(password, &salt[..16]);
        }
    }
    let path = state_dir.join("lookup.key");
    if path.exists() {
        return read_key_file(&path);
    }
    let mut key = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut key);
    write_secret(&path, &key)?;
    Ok(key)
}

fn derive_key(password: &str, salt: &[u8]) -> Result<[u8; 32], StoreError> {
    let params = argon2::Params::new(19_456, 2, 1, Some(32)).map_err(|error| err(format!("argon2: {error}")))?;
    let argon = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut key = [0u8; 32];
    argon
        .hash_password_into(password.as_bytes(), salt, &mut key)
        .map_err(|error| err(format!("argon2: {error}")))?;
    Ok(key)
}

fn read_key_file(path: &Path) -> Result<[u8; 32], StoreError> {
    let bytes = fs::read(path).map_err(|error| err(format!("key read: {error}")))?;
    if bytes.len() != 32 {
        return Err(err("lookup key file must be 32 bytes"));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes);
    Ok(key)
}

fn write_secret(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|error| err(format!("key dir: {error}")))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|error| err(format!("key create: {error}")))?;
        use std::io::Write;
        file.write_all(bytes).map_err(|error| err(format!("key write: {error}")))?;
    }
    #[cfg(not(unix))]
    {
        fs::write(path, bytes).map_err(|error| err(format!("key write: {error}")))?;
    }
    Ok(())
}

fn set_mode(path: &Path, mode: u32) -> Result<(), StoreError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .map_err(|error| err(format!("chmod: {error}")))?;
    }
    let _ = mode;
    Ok(())
}

fn seal(key: &[u8; 32], plain: &[u8]) -> Result<Vec<u8>, StoreError> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|error| err(format!("cipher: {error}")))?;
    let mut nonce_bytes = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, plain)
        .map_err(|error| err(format!("encrypt: {error}")))?;
    let mut out = nonce_bytes.to_vec();
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

fn open_seal(key: &[u8; 32], sealed: &[u8]) -> Result<Vec<u8>, StoreError> {
    if sealed.len() < 13 {
        return Err(err("encrypted payload is truncated"));
    }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|error| err(format!("cipher: {error}")))?;
    let nonce = Nonce::from_slice(&sealed[..12]);
    cipher
        .decrypt(nonce, &sealed[12..])
        .map_err(|_| err("encrypted payload failed authentication"))
}

fn err(message: impl Into<String>) -> StoreError {
    StoreError {
        message: message.into(),
    }
}
