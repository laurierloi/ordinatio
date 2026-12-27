//! A mounted slice on an ordinary disk, and a watcher that notices edits.

use ordinatio_core::sha256::sha256_hex;
use ordinatio_gateway_core::{MountState, Workspace};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, ErrorKind, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

pub struct DiskWorkspace {
    root: PathBuf,
}

impl DiskWorkspace {
    /// Uses `root` as the mounted folder and creates it when needed.
    pub fn new(root: &Path) -> io::Result<Self> {
        fs::create_dir_all(root)?;
        Ok(Self { root: root.canonicalize()? })
    }
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The place of a file, which must be below the root even through links (T4-01).
    fn locate(&self, path: &str, create: bool) -> io::Result<PathBuf> {
        let bad = |m: &str| io::Error::new(ErrorKind::InvalidInput, format!("`{path}` {m}"));
        let rel = Path::new(path);
        if path.contains('\\') || !rel.components().all(|c| matches!(c, Component::Normal(_))) || path.is_empty() {
            return Err(bad("is not a plain relative path"));
        }
        let full = self.root.join(rel);
        let dir = full.parent().unwrap_or(&self.root);
        // Check each existing folder before creating anything below it.
        let mut at = self.root.clone();
        for c in dir.strip_prefix(&self.root).unwrap_or(Path::new("")).components() {
            at.push(c);
            match fs::symlink_metadata(&at) {
                Ok(m) if m.is_dir() => {}
                Ok(_) => return Err(bad("passes through something that is not a folder")),
                Err(e) if e.kind() == ErrorKind::NotFound && create => fs::create_dir(&at)?,
                Err(e) => return Err(e),
            }
        }
        if fs::symlink_metadata(&full).is_ok_and(|m| m.is_symlink()) {
            return Err(bad("is a symbolic link"));
        }
        Ok(full)
    }

    /// Writes a file in one step, if `still` agrees when everything is ready.
    fn put(&self, path: &str, bytes: &[u8], read_only: bool, still: impl FnOnce(&Path) -> bool) -> io::Result<bool> {
        let full = self.locate(path, true)?;
        let tmp = full.with_file_name(format!(".ord-{}-mount.tmp", std::process::id()));
        let _ = fs::remove_file(&tmp);
        // Speed matters more than surviving a power cut: a mount can be made again.
        fs::File::create_new(&tmp)?.write_all(bytes)?;
        set_mode(&tmp, read_only)?;
        if !still(&full) {
            fs::remove_file(&tmp)?;
            return Ok(false);
        }
        #[cfg(windows)]
        if full.exists() {
            // Windows does not replace read-only files.
            set_mode(&full, false)?;
        }
        fs::rename(&tmp, &full)?;
        Ok(true)
    }
}

fn set_mode(p: &Path, read_only: bool) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(p, fs::Permissions::from_mode(if read_only { 0o444 } else { 0o644 }))
    }
    #[cfg(not(unix))]
    {
        let mut m = fs::metadata(p)?.permissions();
        m.set_readonly(read_only);
        fs::set_permissions(p, m)
    }
}

impl Workspace for DiskWorkspace {
    fn list(&self, skip: &dyn Fn(&str) -> bool) -> io::Result<BTreeMap<String, String>> {
        let mut out = BTreeMap::new();
        let mut todo = vec![String::new()];
        while let Some(rel) = todo.pop() {
            for e in fs::read_dir(self.root.join(&rel))? {
                let e = e?;
                let Ok(name) = e.file_name().into_string() else { continue };
                let path = format!("{rel}{name}");
                let t = e.file_type()?;
                if t.is_dir() {
                    if !skip(&path) {
                        todo.push(format!("{path}/"));
                    }
                } else if t.is_file() {
                    match fs::read(e.path()) {
                        Ok(b) => {
                            out.insert(path, sha256_hex(&b));
                        }
                        Err(x) if x.kind() == ErrorKind::NotFound => {}
                        Err(x) => return Err(x),
                    }
                }
            }
        }
        Ok(out)
    }

    fn read(&self, path: &str) -> io::Result<Vec<u8>> {
        fs::read(self.locate(path, false)?)
    }

    fn write(&self, path: &str, bytes: &[u8], read_only: bool) -> io::Result<()> {
        self.put(path, bytes, read_only, |_| true).map(|_| ())
    }

    fn replace(&self, path: &str, bytes: &[u8], read_only: bool, was: Option<&str>) -> io::Result<bool> {
        self.put(path, bytes, read_only, |full| fs::read(full).ok().map(|b| sha256_hex(&b)).as_deref() == was)
    }

    fn set_read_only(&self, path: &str, read_only: bool) -> io::Result<()> {
        set_mode(&self.locate(path, false)?, read_only)
    }

    fn remove(&self, path: &str) -> io::Result<()> {
        let full = self.locate(path, false)?;
        #[cfg(windows)]
        set_mode(&full, false)?;
        fs::remove_file(&full)?;
        let mut up = full.parent();
        while let Some(p) = up.filter(|p| *p != self.root) {
            if fs::remove_dir(p).is_err() {
                break;
            }
            up = p.parent();
        }
        Ok(())
    }
}

/// Mount state files, one per mounted folder, below the local data folder.
pub struct StateFile {
    path: PathBuf,
}

impl StateFile {
    pub fn new(data: &Path, mount: &Path) -> Self {
        let id = sha256_hex(mount.to_string_lossy().as_bytes());
        Self { path: data.join("mounts").join(&id[..16]).join("state.json") }
    }
    pub fn load(&self) -> Option<MountState> {
        MountState::parse(&fs::read_to_string(&self.path).ok()?)
    }
    pub fn save(&self, s: &MountState) -> io::Result<()> {
        use ordinatio_core::json::JsonCodec;
        if let Some(d) = self.path.parent() {
            fs::create_dir_all(d)?;
        }
        let tmp = self.path.with_extension("tmp");
        fs::write(&tmp, s.to_json().to_string())?;
        fs::rename(tmp, &self.path)
    }
    pub fn remove(&self) {
        if let Some(d) = self.path.parent() {
            let _ = fs::remove_dir_all(d);
        }
    }
}

/// Path, size and time of every file, cheap enough to compute often.
fn signature(roots: &[PathBuf]) -> Vec<(PathBuf, u64, Option<SystemTime>)> {
    let mut out = Vec::new();
    let mut todo = roots.to_vec();
    while let Some(d) = todo.pop() {
        for e in fs::read_dir(&d).into_iter().flatten().flatten() {
            match e.metadata() {
                Ok(m) if m.is_dir() => todo.push(e.path()),
                Ok(m) => out.push((e.path(), m.len(), m.modified().ok())),
                Err(_) => {}
            }
        }
    }
    out.sort();
    out
}

/// Calls `on_change` after files below `roots` changed and then stayed still for
/// `quiet`. It polls, which also works on network and synced folders, where change
/// notifications are often missing. `on_change` returns false to stop.
pub fn watch(roots: &[PathBuf], poll: Duration, quiet: Duration, on_change: impl FnMut() -> bool) {
    watch_every(roots, poll, quiet, None, on_change);
}

/// Like [`watch`], and also calls `on_change` when nothing changed for the time `every`.
pub fn watch_every(roots: &[PathBuf], poll: Duration, quiet: Duration, every: Option<Duration>, mut on_change: impl FnMut() -> bool) {
    let mut last = signature(roots);
    let mut since: Option<Instant> = None;
    let mut ran = Instant::now();
    loop {
        std::thread::sleep(poll);
        let now = signature(roots);
        if now != last {
            last = now;
            since = Some(Instant::now());
        } else if since.map_or_else(|| every.is_some_and(|e| ran.elapsed() >= e), |t| t.elapsed() >= quiet) {
            since = None;
            if !on_change() {
                return;
            }
            ran = Instant::now();
            // Something may have been saved during the callback. Its own writes cause
            // one more run, which then finds nothing to do.
            let after = signature(roots);
            if after != last {
                last = after;
                since = Some(Instant::now());
            }
        }
    }
}
