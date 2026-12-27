//! Runs the `rclone` program. It holds the accounts and keys; nothing here sees them.

use crate::{Fail, io_problem, problem};
use ordinatio_core::json::Json;
use std::fs;
use std::path::Path;
use std::process::{Command, Output, Stdio};

pub(crate) struct Rclone<'a> {
    /// `<remote>:<folder>`, or a folder of this computer.
    pub remote: &'a str,
    /// Whether the storage knows the SHA-256 of its files.
    pub hashes: bool,
}

/// One file of the remote.
#[derive(Clone, Debug)]
pub(crate) struct Entry {
    pub path: String,
    pub size: i64,
    /// Changes whenever the content does: the hash where there is one, or size and time.
    pub mark: String,
    pub sha: Option<String>,
}

pub(crate) fn sha_mark(sha: &str) -> String {
    format!("sha256:{sha}")
}

/// The folder `sub` of a remote.
pub(crate) fn join(remote: &str, sub: &str) -> String {
    match remote {
        r if sub.is_empty() || r.ends_with(':') || r.ends_with('/') => format!("{r}{sub}"),
        r => format!("{r}/{sub}"),
    }
}

fn start(args: &[&str]) -> Result<Output, Fail> {
    let program = std::env::var_os("ORD_RCLONE").filter(|v| !v.is_empty()).unwrap_or_else(|| "rclone".into());
    let mut c = Command::new(&program);
    // Google's own documents have no bytes to compare, so they are left out.
    if std::env::var_os("RCLONE_DRIVE_SKIP_GDOCS").is_none() {
        c.env("RCLONE_DRIVE_SKIP_GDOCS", "true");
    }
    // At the level ERROR, rclone would hide its critical errors.
    c.args(args).args(["--ask-password=false", "--log-level", "NOTICE"]).stdin(Stdio::null());
    c.output().map_err(|e| {
        problem(
            "NoRclone",
            "The program `rclone` cannot be started.",
            format!("{}: {e}.", program.to_string_lossy()),
            "Install rclone from your package manager or https://rclone.org/install/",
        )
    })
}

fn failed(remote: &str, o: &Output) -> Fail {
    let err = String::from_utf8_lossy(&o.stderr);
    let lines = || err.lines().map(str::trim).filter(|l| !l.is_empty());
    // After a crash of rclone, the reason is followed by a long trace.
    let last = lines().find(|l| l.starts_with("panic:")).or_else(|| lines().next_back()).unwrap_or("it gave no reason");
    problem(
        "RemoteFailed",
        format!("The exchange with `{remote}` did not finish."),
        format!("rclone says: {last}"),
        format!("Check the connection with `rclone lsf \"{remote}\"`, then run: ord sync"),
    )
}

/// Whether the storage behind `remote` keeps SHA-256 hashes that cost nothing to ask for.
pub(crate) fn knows_sha256(remote: &str) -> Result<bool, Fail> {
    let o = start(&["backend", "features", remote])?;
    if !o.status.success() {
        return Err(failed(remote, &o));
    }
    let j = Json::parse(&String::from_utf8_lossy(&o.stdout)).unwrap_or(Json::Null);
    let has = matches!(j.get("Hashes"), Some(Json::Arr(v)) if v.iter().any(|h| h.as_str() == Some("sha256")));
    let slow = matches!(j.get("Features").and_then(|f| f.get("SlowHash")), Some(Json::Bool(true)));
    Ok(has && !slow)
}

impl Rclone<'_> {
    fn list(&self, extra: &[&str]) -> Result<Vec<Entry>, Fail> {
        let mut a = vec!["lsjson", "-R", "--files-only", "--no-mimetype", "--fast-list"];
        if self.hashes {
            a.extend(["--hash", "--hash-type", "sha256"]);
        }
        a.extend(extra);
        a.push(self.remote);
        let o = start(&a)?;
        // 3: the folder does not exist yet.
        if o.status.code() == Some(3) {
            return Ok(Vec::new());
        }
        if !o.status.success() {
            return Err(failed(self.remote, &o));
        }
        let bad =
            |e: String| problem("RemoteFailed", format!("The list of `{}` cannot be read.", self.remote), format!("{e}."), "Update rclone, then run: ord sync");
        let Json::Arr(all) = Json::parse(&String::from_utf8_lossy(&o.stdout)).map_err(|e| bad(e.to_string()))? else {
            return Err(bad("it is not a list".into()));
        };
        all.iter()
            .map(|j| {
                let path = j.get("Path").and_then(Json::as_str).ok_or_else(|| bad("a file has no name".into()))?.to_owned();
                let size = match j.get("Size") {
                    Some(Json::Int(n)) => *n,
                    _ => -1,
                };
                let sha = j.get("Hashes").and_then(|h| h.get("sha256")).and_then(Json::as_str).filter(|s| !s.is_empty()).map(str::to_owned);
                let time = j.get("ModTime").and_then(Json::as_str).unwrap_or("");
                let mark = sha.as_deref().map_or_else(|| format!("{size}@{time}"), sha_mark);
                Ok(Entry { path, size, mark, sha })
            })
            .collect()
    }

    /// Everything of Ordinatio's below the remote. Other files there are never looked at.
    pub fn list_all(&self) -> Result<Vec<Entry>, Fail> {
        self.list(&[
            "--filter",
            "+ /files/**",
            "--filter",
            "+ /.ordinatio/*.json",
            "--filter",
            "+ /.ordinatio/journal/*",
            "--filter",
            "+ /.ordinatio/objects/**",
            "--filter",
            "- *",
        ])
    }

    pub fn list_journals(&self) -> Result<Vec<Entry>, Fail> {
        self.list(&["--filter", "+ /.ordinatio/journal/*", "--filter", "- *"])
    }

    /// The named files, as far as they exist.
    pub fn list_these(&self, paths: &[&str], work: &Path) -> Result<Vec<Entry>, Fail> {
        let names = names_file(paths, work)?;
        self.list(&["--files-from-raw", &names])
    }

    /// Copies the named files; ones that do not exist are left out.
    fn copy(&self, from: &str, to: &str, paths: &[&str], work: &Path) -> Result<(), Fail> {
        if paths.is_empty() {
            return Ok(());
        }
        let names = names_file(paths, work)?;
        let mut a = vec!["copy", "--files-from-raw", &names, "--ignore-times"];
        // Looking up a few files is faster than listing all; for many it is not.
        if paths.len() < 100 {
            a.push("--no-traverse");
        }
        a.extend([from, to]);
        let o = start(&a)?;
        if o.status.success() { Ok(()) } else { Err(failed(self.remote, &o)) }
    }

    pub fn fetch(&self, paths: &[&str], into: &Path, work: &Path) -> Result<(), Fail> {
        self.copy(self.remote, &into.to_string_lossy(), paths, work)
    }

    pub fn send(&self, from: &Path, paths: &[&str], work: &Path) -> Result<(), Fail> {
        self.copy(&from.to_string_lossy(), self.remote, paths, work)
    }

    pub fn delete(&self, paths: &[&str], work: &Path) -> Result<(), Fail> {
        if paths.is_empty() {
            // Without a list, rclone would delete everything.
            return Ok(());
        }
        let names = names_file(paths, work)?;
        let o = start(&["delete", "--files-from-raw", &names, self.remote])?;
        if o.status.success() { Ok(()) } else { Err(failed(self.remote, &o)) }
    }
}

fn names_file(paths: &[&str], work: &Path) -> Result<String, Fail> {
    let f = work.join("names");
    fs::write(&f, paths.iter().map(|p| format!("{p}\n")).collect::<String>()).map_err(|e| io_problem("The exchange cannot be prepared.", e))?;
    Ok(f.to_string_lossy().into_owned())
}
