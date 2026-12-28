//! `ord validate`: checks of the graph by programs from outside (FR-28, FR-34), such as
//! a SHACL validator or a reasoner.
//!
//! Only programs of the instance's own repository run, and only if `allowed_hooks` names
//! the hash of exactly what they contain. A program gets the graph on standard input, an
//! empty folder and an empty environment, and has limited time. It is not a sandbox: a
//! program that someone allowed can still read files and use the network.

use crate::args::{Args, usage};
use crate::instance::{Fail, io_problem, problem};
use crate::{Global, Out, Output, obj};
use ordinatio_config::{Config, HookRef};
use ordinatio_core::json::Json;
use ordinatio_core::sha256::sha256_hex;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const MAX_OUTPUT: u64 = 1 << 20;

type Graph<'a> = &'a dyn Fn(Option<&str>) -> Result<String, Fail>;

pub fn local(raw: &[String], g: &Global) -> Out {
    let s = g.open()?;
    let graph = |slice: Option<&str>| s.graph(ordinatio_engine::graph::GraphFormat::Jsonl, slice).map(|x| x.1);
    run(raw, Some(&s.e.cfg), &graph)
}

pub fn run(raw: &[String], cfg: Option<&Config>, graph: Graph<'_>) -> Out {
    let a = Args::parse(raw, &["slice", "timeout", "config"], &[])?;
    a.at_most(0)?;
    let given = a.get("config").map(|d| Config::load(Path::new(d)).map_err(|e| Fail::from(e.payload()))).transpose()?;
    let Some(cfg) = given.as_ref().or(cfg) else {
        return Err(usage("--config is missing.", "Add --config <folder with scriptorium.toml>, where the validators are"));
    };
    let secs: u64 = a.get("timeout").map_or(Ok(60), str::parse).map_err(|_| usage("--timeout needs a number of seconds.", "--timeout 60"))?;
    if cfg.allowed_hooks.is_empty() {
        return Err(problem(
            "NoValidators",
            "Nothing was checked.",
            "`validators.allowed_hooks` in scriptorium.toml is empty.",
            "Add \"validators/<file> sha256:<hash>\" to it; `sha256sum <file>` prints the hash",
        ));
    }
    let graph = graph(a.get("slice"))?;
    let (mut t, mut all, mut errors) = (String::new(), Vec::new(), 0);
    for h in &cfg.allowed_hooks {
        let found = one(&cfg.root, h, graph.as_bytes(), Duration::from_secs(secs))?;
        t.push_str(&format!("{}: {}\n", h.file, if found.is_empty() { "no problems".to_owned() } else { format!("{} findings", found.len()) }));
        for f in found {
            let get = |k: &str| f.get(k).and_then(Json::as_str).unwrap_or("").to_owned();
            let error = get("severity") != "warning";
            errors += u32::from(error);
            t.push_str(&format!("  {:<8} {} {}\n", if error { "error" } else { "warning" }, get("subject"), get("message")));
            all.push(obj(vec![("validator", Json::Str(h.file.clone())), ("finding", f)]));
        }
    }
    Ok(Output { text: t, json: obj(vec![("errors", Json::Int(errors.into())), ("findings", Json::Arr(all))]), code: u8::from(errors > 0) })
}

struct Folder(PathBuf);
impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A program to run, in a folder of its own that is removed afterwards.
pub struct Copy(Folder);
impl Copy {
    pub fn program(&self) -> PathBuf {
        self.0.0.join("program")
    }
}

/// Copies a program of the repository, if it is exactly the one that `setting` names. What
/// runs later is this copy of the bytes that were checked.
pub fn checked_copy(root: &Path, h: &HookRef, setting: &str) -> Result<Copy, Fail> {
    let bytes = fs::read(root.join(&h.file)).map_err(|e| io_problem(&format!("`{}` cannot be read.", h.file), e))?;
    let is = sha256_hex(&bytes);
    if is != h.sha256 {
        return Err(problem(
            "ProgramChanged",
            format!("`{}` was not run.", h.file),
            format!("It is not the file that was allowed. Its hash is {is}."),
            format!("Read the file. If it is right, put the new hash into `{setting}`"),
        ));
    }
    let io = |e: std::io::Error| io_problem("The program cannot be prepared.", e);
    let copy = Copy(Folder(std::env::temp_dir().join(format!("ord-program-{}-{}", std::process::id(), &is[..12]))));
    let _ = fs::remove_dir_all(&copy.0.0);
    let mut b = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(&copy.0.0).map_err(io)?;
    {
        let mut o = fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o700);
        o.open(copy.program()).and_then(|mut f| f.write_all(&bytes)).map_err(io)?;
    }
    Ok(copy)
}

/// Starts a fresh copy. Another thread may have started a program while it was still open.
pub fn patiently<T>(mut start: impl FnMut() -> std::io::Result<T>) -> std::io::Result<T> {
    let mut tries = 0;
    loop {
        match start() {
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && tries < 50 => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(10));
            }
            r => return r,
        }
    }
}

fn one(root: &Path, h: &HookRef, graph: &[u8], limit: Duration) -> Result<Vec<Json>, Fail> {
    let failed = |why: String| {
        problem("ValidatorFailed", format!("`{}` did not finish its check.", h.file), why, "Correct the validator, or remove it from `allowed_hooks`")
    };
    let copy = checked_copy(root, h, "allowed_hooks")?;
    let work = copy.0.0.join("work");
    fs::create_dir(&work).map_err(|e| io_problem("The program cannot be prepared.", e))?;
    let mut c = Command::new(copy.program());
    c.current_dir(&work).env_clear().env("PATH", "/usr/local/bin:/usr/bin:/bin").env("LANG", "C.UTF-8").env("HOME", &work);
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut c, 0);
    c.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = patiently(|| c.spawn()).map_err(|e| failed(format!("It cannot be started: {e}.")))?;
    let (input, mut out, mut err) = (child.stdin.take(), child.stdout.take(), child.stderr.take());
    let graph = graph.to_vec();
    // It may stop reading early, which is its own business.
    std::thread::spawn(move || input.map(|mut i| i.write_all(&graph)));
    let read = |r: Option<Box<dyn Read + Send>>| {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut b = Vec::new();
            if let Some(r) = r {
                let _ = r.take(MAX_OUTPUT + 1).read_to_end(&mut b);
            }
            let _ = tx.send(b);
        });
        rx
    };
    let out = read(out.take().map(|x| Box::new(x) as _));
    let err = read(err.take().map(|x| Box::new(x) as _));
    let until = Instant::now() + limit;
    let left = || until.saturating_duration_since(Instant::now());
    let text = out.recv_timeout(left());
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) if text.is_ok() => break Some(s),
            Ok(None) if text.is_ok() && !left().is_zero() && text.as_ref().is_ok_and(|t| t.len() as u64 <= MAX_OUTPUT) => {
                std::thread::sleep(Duration::from_millis(10));
            }
            _ => break None,
        }
    };
    // Also whatever it started and left behind.
    #[cfg(unix)]
    let _ = Command::new("kill").args(["-KILL", "--", &format!("-{}", child.id())]).stdout(Stdio::null()).stderr(Stdio::null()).status();
    let _ = child.kill();
    let _ = child.wait();
    let (Some(status), Ok(text)) = (status, text.map_err(drop).and_then(|t| if t.len() as u64 > MAX_OUTPUT { Err(()) } else { Ok(t) })) else {
        return Err(failed(format!("It took longer than {} seconds, or wrote too much.", limit.as_secs())));
    };
    if !status.success() {
        let e = err.recv_timeout(Duration::from_secs(1)).unwrap_or_default();
        let e = String::from_utf8_lossy(&e);
        return Err(failed(format!("It ended with {status}: {}", e.lines().last().unwrap_or("no message").chars().take(300).collect::<String>())));
    }
    let text = String::from_utf8_lossy(&text).into_owned();
    let parse = |l: &str| Json::parse(l).ok().filter(|j| j.get("message").and_then(Json::as_str).is_some());
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| parse(l).ok_or_else(|| failed(format!("It wrote a line that is no finding: {}", l.chars().take(200).collect::<String>()))))
        .collect()
}
