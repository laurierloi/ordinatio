//! Pinned packs (section 8.3).
//!
//! `scriptorium.lock` names one commit and one content hash per pack. A pack is used
//! only when the files on this machine have exactly that hash, so neither a moved tag
//! nor a changed copy can slip in. Fetching runs `git`; nothing from a pack is ever
//! executed.

use crate::toml;
use crate::{Config, ConfigError, PackRef};
use ordinatio_core::sha256::{Sha256, is_sha256_hex};
use ordinatio_parser::yaml::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pin {
    pub name: String,
    pub repo: String,
    pub tag: String,
    /// A Git commit, or `directory` for a plain folder.
    pub commit: String,
    pub digest: String,
}

type Res<T> = Result<T, ConfigError>;

fn fail<T>(message: impl Into<String>) -> Res<T> {
    Err(ConfigError { file: "scriptorium.lock".into(), message: message.into(), payload: None })
}

/// Hash over all paths and contents, independent of file times and order.
pub fn tree_digest(root: &Path) -> std::io::Result<String> {
    let mut files = Vec::new();
    let mut todo = vec![String::new()];
    while let Some(rel) = todo.pop() {
        for e in fs::read_dir(root.join(&rel))? {
            let e = e?;
            let name = e.file_name().into_string().map_err(|n| std::io::Error::other(format!("{n:?} is not valid Unicode")))?;
            let path = format!("{rel}{name}");
            let t = e.file_type()?;
            if path == ".git" {
                continue;
            }
            if t.is_symlink() {
                return Err(std::io::Error::other(format!("{path} is a symbolic link, which packs may not contain")));
            }
            if t.is_dir() { todo.push(path + "/") } else { files.push(path) }
        }
    }
    files.sort();
    let mut h = Sha256::new();
    for f in files {
        let b = fs::read(root.join(&f))?;
        for part in [f.as_bytes(), &b] {
            h.update(&(part.len() as u64).to_be_bytes());
            h.update(part);
        }
    }
    Ok(h.finish_hex())
}

pub fn read_lock(repo: &Path) -> Res<Vec<Pin>> {
    let Ok(t) = fs::read_to_string(repo.join("scriptorium.lock")) else { return Ok(vec![]) };
    let m = toml::parse(&t).or_else(|e| fail(format!("line {}: {}", e.line, e.message)))?;
    let Some((_, Value::Seq(rows))) = m.iter().find(|(k, _)| k == "pack") else { return Ok(vec![]) };
    rows.iter()
        .map(|r| {
            let Value::Map(r) = r else { return fail("`pack` must be a table") };
            let get = |k: &str| match r.iter().find(|(x, _)| x == k).and_then(|(_, v)| v.as_str()) {
                Some(v) => Ok(v.to_owned()),
                None => fail(format!("`{k}` is missing")),
            };
            let p = Pin { name: get("name")?, repo: get("repo")?, tag: get("tag")?, commit: get("commit")?, digest: get("digest")? };
            let commit_ok = p.commit == "directory" || (p.commit.len() == 40 && p.commit.bytes().all(|b| b.is_ascii_hexdigit()));
            if !commit_ok || !is_sha256_hex(&p.digest) || !ordinatio_core::uri::is_slug(&p.name) {
                return fail(format!("the entry for `{}` is not valid", p.name));
            }
            Ok(p)
        })
        .collect()
}

fn quote(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

pub fn write_lock(repo: &Path, pins: &[Pin]) -> std::io::Result<()> {
    let mut t = String::from("# Written by `ord pack update`. Commit this file together with scriptorium.toml.\n");
    for p in pins {
        t.push_str("\n[[pack]]\n");
        for (k, v) in [("name", &p.name), ("repo", &p.repo), ("tag", &p.tag), ("commit", &p.commit), ("digest", &p.digest)] {
            t.push_str(&format!("{k} = {}\n", quote(v)));
        }
    }
    let tmp = repo.join("scriptorium.lock.tmp");
    fs::write(&tmp, t)?;
    fs::rename(tmp, repo.join("scriptorium.lock"))
}

/// Where a pinned pack is kept on this machine.
fn cached(cache: &Path, p: &Pin) -> PathBuf {
    cache.join(format!("{}-{}", p.name, &p.digest[..16]))
}

/// A path as other programs understand it. Windows has a longer form that git refuses.
fn plain(p: &Path) -> String {
    let t = p.to_string_lossy();
    match t.strip_prefix(r"\\?\") {
        Some(x) if !x.starts_with("UNC") => x.to_owned(),
        _ => t.into_owned(),
    }
}

fn git(dir: Option<&Path>, args: &[&str]) -> std::io::Result<String> {
    let mut c = Command::new("git");
    if let Some(d) = dir {
        c.current_dir(plain(d));
    }
    // No prompts, no hooks, and no transport that runs programs named in an address.
    c.args(["-c", "core.hooksPath=/dev/null", "-c", "protocol.ext.allow=never", "-c", "core.symlinks=false"]);
    // The same bytes on every system, since the lock file holds their hash.
    c.args(["-c", "core.autocrlf=false", "-c", "core.eol=lf"]).args(args).env("GIT_TERMINAL_PROMPT", "0");
    let o = c.output()?;
    if !o.status.success() {
        return Err(std::io::Error::other(String::from_utf8_lossy(&o.stderr).trim().to_owned()));
    }
    Ok(String::from_utf8_lossy(&o.stdout).trim().to_owned())
}

fn copy(a: &Path, b: &Path) -> std::io::Result<()> {
    fs::create_dir_all(b)?;
    for e in fs::read_dir(a)? {
        let e = e?;
        if e.file_name() == ".git" {
            continue;
        }
        if e.file_type()?.is_dir() {
            copy(&e.path(), &b.join(e.file_name()))?;
        } else {
            fs::copy(e.path(), b.join(e.file_name()))?;
        }
    }
    Ok(())
}

/// Fetches a pack at its tag, or at `commit`, into the cache.
fn fetch(base: &Path, cache: &Path, r: &PackRef, commit: Option<&str>) -> std::io::Result<Pin> {
    fs::create_dir_all(cache)?;
    let tmp = cache.join(format!(".fetch-{}-{}", r.name, std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let done = (|| {
        let local = base.join(&r.repo);
        let commit = if local.is_dir() && !local.join(".git").exists() {
            tree_digest(&local)?; // Refuses links before anything is copied.
            copy(&local, &tmp)?;
            "directory".to_owned()
        } else {
            let from = if local.is_dir() { plain(&local) } else { r.repo.clone() };
            if from.starts_with('-') || r.tag.starts_with('-') {
                return Err(std::io::Error::other("the address or tag is not valid"));
            }
            let to = plain(&tmp);
            git(None, &["clone", "--quiet", "--no-checkout", "--", &from, &to])?;
            let want = match commit {
                Some(c) => c.to_owned(),
                None => git(Some(&tmp), &["rev-parse", "--verify", &format!("refs/tags/{}^{{commit}}", r.tag)])?,
            };
            git(Some(&tmp), &["checkout", "--quiet", "--detach", &want])?;
            fs::remove_dir_all(tmp.join(".git"))?;
            want
        };
        let pin = Pin { name: r.name.clone(), repo: r.repo.clone(), tag: r.tag.clone(), commit, digest: tree_digest(&tmp)? };
        let to = cached(cache, &pin);
        if !to.exists() {
            fs::rename(&tmp, &to)?;
        }
        Ok(pin)
    })();
    let _ = fs::remove_dir_all(&tmp);
    done
}

/// Resolves the tags of all packs, or only of `only`, and returns the new pins.
pub fn update(cfg: &Config, cache: &Path, only: Option<&str>) -> Res<Vec<Pin>> {
    let old = read_lock(&cfg.root)?;
    if let Some(n) = only.filter(|n| !cfg.packs.iter().any(|p| p.name == *n)) {
        return fail(format!("the configuration uses no pack called `{n}`"));
    }
    cfg.packs
        .iter()
        .map(|r| match old.iter().find(|p| p.name == r.name && only.is_some_and(|n| n != r.name)) {
            Some(p) => Ok(p.clone()),
            None => fetch(&cfg.root, cache, r, None).or_else(|e| fail(format!("the pack `{}` cannot be fetched: {e}", r.name))),
        })
        .collect()
}

/// Loads a configuration with its pinned packs. Missing packs are fetched at exactly
/// the pinned commit; anything that does not match the lock is an error.
pub fn load(repo: &Path, cache: &Path) -> Res<Config> {
    let cfg = Config::load_unchecked(repo)?;
    let pins = read_lock(repo)?;
    let mut layers = Vec::new();
    for r in &cfg.packs {
        let Some(p) = pins.iter().find(|p| p.name == r.name && p.repo == r.repo && p.tag == r.tag) else {
            return fail(format!("the pack `{}` at `{}` is not pinned; run `ord pack update`", r.name, r.tag));
        };
        let dir = cached(cache, p);
        if !dir.is_dir() {
            let got = fetch(&cfg.root, cache, r, (p.commit != "directory").then_some(p.commit.as_str()));
            let got = got.or_else(|e| fail(format!("the pack `{}` cannot be fetched: {e}", r.name)))?;
            if got.digest != p.digest {
                return fail(format!("the pack `{}` differs from its pinned content; if that is intended, run `ord pack update`", r.name));
            }
        }
        match tree_digest(&dir) {
            Ok(d) if d == p.digest => layers.push((r.name.clone(), dir)),
            _ => return fail(format!("the local copy of the pack `{}` was changed; delete {}", r.name, dir.display())),
        }
    }
    Config::load_layers(repo, &layers)
}
