//! Encryption with a key of its own for every object (FR-32). The keys are stored in
//! the database, encrypted with a key that only the server has. Deleting an object's key
//! erases the object everywhere, including in backups of the storage.

use ordinatio_core::base64;
use ordinatio_store::{PostgresStore, StoreError, StoreResult};

/// Where the encrypted object keys are.
pub trait KeyTable: Send + Sync {
    fn get(&self, sha: &str) -> StoreResult<Option<String>>;
    /// Stores a key unless there is one, and returns the one that counts.
    fn add(&self, sha: &str, wrapped: &str) -> StoreResult<String>;
    fn remove(&self, sha: &str) -> StoreResult<()>;
}

impl KeyTable for PostgresStore {
    fn get(&self, sha: &str) -> StoreResult<Option<String>> {
        self.blob_key(sha)
    }
    fn add(&self, sha: &str, wrapped: &str) -> StoreResult<String> {
        self.set_blob_key(sha, wrapped)
    }
    fn remove(&self, sha: &str) -> StoreResult<()> {
        self.drop_blob_key(sha)
    }
}

/// The keys that protect object keys. The first one is used for new objects; older
/// ones stay until everything has been rewrapped.
pub struct InstanceKeys(Vec<(String, [u8; 32])>);

fn bad(what: impl std::fmt::Display) -> StoreError {
    StoreError::Corrupt(what.to_string())
}

impl InstanceKeys {
    /// One key per line: a name and 32 bytes in Base64.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut v: Vec<(String, [u8; 32])> = Vec::new();
        for (i, l) in text.lines().enumerate().filter(|(_, l)| !l.trim().is_empty() && !l.starts_with('#')) {
            let key = l.split_once(' ').and_then(|(n, k)| Some((n, <[u8; 32]>::try_from(base64::decode(k.trim())?).ok()?)));
            let Some((n, k)) = key.filter(|(n, _)| !n.is_empty() && !n.contains(':')) else {
                return Err(format!("line {} is not `<name> <32 bytes in Base64>`", i + 1));
            };
            if v.iter().any(|x| x.0 == n) {
                return Err(format!("the key name `{n}` is used twice"));
            }
            v.push((n.to_owned(), k));
        }
        if v.is_empty() { Err("there is no key".into()) } else { Ok(Self(v)) }
    }

    /// A new line for the key file.
    pub fn new_line(name: &str) -> Result<String, String> {
        Ok(format!("{name} {}\n", base64::encode(&ordinatio_crypto::random::<32>().map_err(|e| e.to_string())?)))
    }

    fn wrap(&self, sha: &str, key: &[u8; 32]) -> StoreResult<String> {
        let (name, k) = &self.0[0];
        Ok(format!("{name}:{}", base64::encode(&ordinatio_crypto::seal(k, sha.as_bytes(), key).map_err(bad)?)))
    }

    fn unwrap(&self, sha: &str, wrapped: &str) -> StoreResult<[u8; 32]> {
        let (name, body) = wrapped.split_once(':').ok_or_else(|| bad("an object key is damaged"))?;
        let (_, k) = self.0.iter().find(|x| x.0 == name).ok_or_else(|| bad(format!("the instance key `{name}` is missing from the key file")))?;
        let body = base64::decode(body).ok_or_else(|| bad("an object key is damaged"))?;
        ordinatio_crypto::open(k, sha.as_bytes(), &body).map_err(bad)?.try_into().map_err(|_| bad("an object key is damaged"))
    }

    pub(crate) fn key_for(&self, t: &dyn KeyTable, sha: &str) -> StoreResult<[u8; 32]> {
        if let Some(k) = self.stored_key(t, sha)? {
            return Ok(k);
        }
        let new = ordinatio_crypto::random().map_err(bad)?;
        // Another server may have stored the same text a moment ago.
        let counts = t.add(sha, &self.wrap(sha, &new)?)?;
        self.unwrap(sha, &counts)
    }

    pub(crate) fn stored_key(&self, t: &dyn KeyTable, sha: &str) -> StoreResult<Option<[u8; 32]>> {
        t.get(sha)?.map(|w| self.unwrap(sha, &w)).transpose()
    }

    /// The same object key under the newest instance key, or `None` if it is already.
    pub fn rewrap(&self, sha: &str, wrapped: &str) -> StoreResult<Option<String>> {
        if wrapped.split(':').next() == Some(&self.0[0].0) { Ok(None) } else { self.wrap(sha, &self.unwrap(sha, wrapped)?).map(Some) }
    }
}

pub(crate) fn encrypt(key: &[u8; 32], sha: &str, b: &[u8]) -> StoreResult<Vec<u8>> {
    ordinatio_crypto::seal(key, sha.as_bytes(), b).map_err(bad)
}
pub(crate) fn decrypt(key: &[u8; 32], sha: &str, b: &[u8]) -> StoreResult<Vec<u8>> {
    ordinatio_crypto::open(key, sha.as_bytes(), b).map_err(|e| bad(format!("object {sha}: {e}")))
}
