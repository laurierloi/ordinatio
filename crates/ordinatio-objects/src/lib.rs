//! Objects outside a synced folder. [`Objects`] gives any place that can hold named
//! bytes the behaviour of a [`BlobStore`], and optionally encrypts what it stores.

mod s3;
mod seal;

pub use s3::{S3, S3Config};
pub use seal::{InstanceKeys, KeyTable};

use ordinatio_core::sha256::{is_sha256_hex, sha256_hex};
use ordinatio_store::blob::write_atomic;
use ordinatio_store::{BlobStore, StoreError, StoreResult};
use std::fs;
use std::io::ErrorKind;
use std::path::PathBuf;

/// Somewhere that holds bytes under names such as `sha256/ab/<full>`.
pub trait Place: Send + Sync {
    fn put(&self, name: &str, bytes: &[u8]) -> StoreResult<()>;
    fn get(&self, name: &str) -> StoreResult<Option<Vec<u8>>>;
    fn has(&self, name: &str) -> StoreResult<bool>;
    fn delete(&self, name: &str) -> StoreResult<()>;
    /// Every name below `prefix`.
    fn list(&self, prefix: &str) -> StoreResult<Vec<String>>;
}

/// A folder on the server's own disk, for small installations.
pub struct Folder(pub PathBuf);

impl Place for Folder {
    fn put(&self, name: &str, bytes: &[u8]) -> StoreResult<()> {
        Ok(write_atomic(&self.0.join(name), bytes)?)
    }
    fn get(&self, name: &str) -> StoreResult<Option<Vec<u8>>> {
        match fs::read(self.0.join(name)) {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }
    fn has(&self, name: &str) -> StoreResult<bool> {
        Ok(self.0.join(name).is_file())
    }
    fn delete(&self, name: &str) -> StoreResult<()> {
        match fs::remove_file(self.0.join(name)) {
            Err(e) if e.kind() != ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }
    fn list(&self, prefix: &str) -> StoreResult<Vec<String>> {
        let mut out = Vec::new();
        let base = self.0.join(prefix);
        for d in fs::read_dir(&base).into_iter().flatten() {
            let d = d?;
            for f in fs::read_dir(d.path()).into_iter().flatten() {
                out.push(format!("{prefix}{}/{}", d.file_name().to_string_lossy(), f?.file_name().to_string_lossy()));
            }
        }
        Ok(out)
    }
}

pub struct Objects<P> {
    place: P,
    /// Set to encrypt: the instance's keys, and where each object's key is kept.
    sealed: Option<(InstanceKeys, Box<dyn KeyTable>)>,
}

const PREFIX: &str = "sha256/";

fn name(sha: &str) -> StoreResult<String> {
    if !is_sha256_hex(sha) {
        return Err(StoreError::Corrupt(format!("`{sha}` is not a SHA-256 value")));
    }
    Ok(format!("{PREFIX}{}/{sha}", &sha[..2]))
}

impl<P: Place> Objects<P> {
    pub fn plain(place: P) -> Self {
        Self { place, sealed: None }
    }
    pub fn sealed(place: P, keys: InstanceKeys, table: Box<dyn KeyTable>) -> Self {
        Self { place, sealed: Some((keys, table)) }
    }
}

impl<P: Place> BlobStore for Objects<P> {
    fn put(&self, bytes: &[u8]) -> StoreResult<String> {
        let sha = sha256_hex(bytes);
        let at = name(&sha)?;
        match &self.sealed {
            None => self.place.put(&at, bytes)?,
            Some((keys, table)) => {
                let key = keys.key_for(table.as_ref(), &sha)?;
                self.place.put(&at, &seal::encrypt(&key, &sha, bytes)?)?;
            }
        }
        Ok(sha)
    }

    fn get(&self, sha: &str) -> StoreResult<Option<Vec<u8>>> {
        let Some(stored) = self.place.get(&name(sha)?)? else { return Ok(None) };
        let bytes = match &self.sealed {
            None => stored,
            Some((keys, table)) => match keys.stored_key(table.as_ref(), sha)? {
                Some(key) => seal::decrypt(&key, sha, &stored)?,
                // Without its key, an object is as good as deleted.
                None => return Ok(None),
            },
        };
        if sha256_hex(&bytes) != sha {
            return Err(StoreError::Corrupt(format!("the content of object {sha} does not match its name")));
        }
        Ok(Some(bytes))
    }

    fn has(&self, sha: &str) -> StoreResult<bool> {
        let key = match &self.sealed {
            Some((_, table)) => table.get(sha)?.is_some(),
            None => true,
        };
        Ok(key && self.place.has(&name(sha)?)?)
    }

    /// The key goes first: copies in backups are unreadable from then on.
    fn delete(&self, sha: &str) -> StoreResult<()> {
        if let Some((_, table)) = &self.sealed {
            table.remove(sha)?;
        }
        self.place.delete(&name(sha)?)
    }

    fn list(&self) -> StoreResult<Vec<String>> {
        let mut v: Vec<String> = self.place.list(PREFIX)?.into_iter().filter_map(|n| n.rsplit('/').next().map(str::to_owned)).collect();
        v.retain(|n| is_sha256_hex(n));
        v.sort();
        v.dedup();
        Ok(v)
    }
}
