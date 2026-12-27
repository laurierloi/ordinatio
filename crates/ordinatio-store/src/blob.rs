//! Immutable content files under `objects/sha256/<ab>/<full>`.

use crate::traits::{BlobStore, StoreError, StoreResult};
use ordinatio_core::sha256::{is_sha256_hex, sha256_hex};
use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);

/// Writes a file so that readers see either the old or the new content, never a part.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    replace_atomic(path, bytes, || Ok(true)).map(|_| ())
}

/// Like [`write_atomic`], but asks `still` at the last moment, when the new content is on
/// the disk already. That takes long enough for a person to save the file meanwhile.
/// Returns whether the file was written.
pub fn replace_atomic(path: &Path, bytes: &[u8], still: impl FnOnce() -> std::io::Result<bool>) -> std::io::Result<bool> {
    let dir = path.parent().unwrap_or(Path::new("."));
    fs::create_dir_all(dir)?;
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(".ord-{}-{n}.tmp", std::process::id()));
    let done = (|| {
        let mut f = fs::File::create_new(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        let go = still()?;
        if go {
            fs::rename(&tmp, path)?;
        }
        Ok(go)
    })();
    if !matches!(done, Ok(true)) {
        let _ = fs::remove_file(&tmp);
    }
    done
}

pub struct LocalBlobs {
    root: PathBuf,
}

impl LocalBlobs {
    pub fn new(objects: &Path) -> Self {
        Self { root: objects.join("sha256") }
    }

    fn path(&self, sha: &str) -> StoreResult<PathBuf> {
        // Also keeps a hostile journal line from naming a path outside the store.
        if !is_sha256_hex(sha) {
            return Err(StoreError::Corrupt(format!("`{sha}` is not a SHA-256 value")));
        }
        Ok(self.root.join(&sha[..2]).join(sha))
    }

    pub fn exists(&self, sha: &str) -> bool {
        self.path(sha).is_ok_and(|p| p.is_file())
    }
}

impl BlobStore for LocalBlobs {
    fn put(&self, bytes: &[u8]) -> StoreResult<String> {
        let sha = sha256_hex(bytes);
        let p = self.path(&sha)?;
        // A file of the right size may still be damaged, so compare the content.
        if !fs::read(&p).is_ok_and(|b| b == bytes) {
            write_atomic(&p, bytes)?;
        }
        Ok(sha)
    }

    fn get(&self, sha: &str) -> StoreResult<Option<Vec<u8>>> {
        match fs::read(self.path(sha)?) {
            Ok(b) if sha256_hex(&b) == sha => Ok(Some(b)),
            Ok(_) => Err(StoreError::Corrupt(format!("the content of object {sha} does not match its name"))),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn has(&self, sha: &str) -> StoreResult<bool> {
        Ok(self.exists(sha))
    }

    fn delete(&self, sha: &str) -> StoreResult<()> {
        match fs::remove_file(self.path(sha)?) {
            Err(e) if e.kind() != ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }

    fn list(&self) -> StoreResult<Vec<String>> {
        let mut out = Vec::new();
        let Ok(dirs) = fs::read_dir(&self.root) else {
            return Ok(out);
        };
        for d in dirs {
            let d = d?;
            if !d.file_type()?.is_dir() {
                continue;
            }
            for f in fs::read_dir(d.path())? {
                let name = f?.file_name().to_string_lossy().into_owned();
                if is_sha256_hex(&name) {
                    out.push(name);
                }
            }
        }
        out.sort();
        Ok(out)
    }
}
