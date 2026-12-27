//! `ord bundle`: one slice in one signed file, for a place that cannot reach the server
//! (FR-25). It holds exactly what a mount of the slice would show to the same caller.

use crate::args::{Args, usage};
use crate::instance::{Fail, io_problem, problem};
use crate::transfer::{MAX_BYTES, write_new};
use crate::{Out, done, obj};
use ordinatio_core::json::Json;
use ordinatio_core::sha256::sha256_hex;
use ordinatio_core::*;
use ordinatio_driver_sync::DiskWorkspace;
use ordinatio_engine::block_on;
use ordinatio_gateway_core::{GatewayCore, GatewayError, MountState, Workspace};
use ordinatio_parser::ignore::Ignore;
use ordinatio_protocol::ControlPlane;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::Path;

/// A folder that exists only in memory.
#[derive(Default)]
struct Memory(RefCell<BTreeMap<String, (Vec<u8>, bool)>>);

impl Workspace for Memory {
    fn list(&self, _: &dyn Fn(&str) -> bool) -> io::Result<BTreeMap<String, String>> {
        Ok(self.0.borrow().iter().map(|(p, f)| (p.clone(), sha256_hex(&f.0))).collect())
    }
    fn read(&self, path: &str) -> io::Result<Vec<u8>> {
        self.0.borrow().get(path).map(|f| f.0.clone()).ok_or_else(|| io::ErrorKind::NotFound.into())
    }
    fn write(&self, path: &str, bytes: &[u8], read_only: bool) -> io::Result<()> {
        self.0.borrow_mut().insert(path.to_owned(), (bytes.to_vec(), read_only));
        Ok(())
    }
    fn replace(&self, path: &str, bytes: &[u8], read_only: bool, _: Option<&str>) -> io::Result<bool> {
        // Nobody else can change this folder.
        self.write(path, bytes, read_only).map(|()| true)
    }
    fn set_read_only(&self, path: &str, read_only: bool) -> io::Result<()> {
        if let Some(f) = self.0.borrow_mut().get_mut(path) {
            f.1 = read_only;
        }
        Ok(())
    }
    fn remove(&self, path: &str) -> io::Result<()> {
        self.0.borrow_mut().remove(path);
        Ok(())
    }
}

type Files = BTreeMap<String, Vec<u8>>;
/// For whom, and what.
type Collected = Result<(Vec<String>, Files), Fail>;

/// The files of a slice, as this caller would find them in a mounted folder.
pub fn collect<C: ControlPlane>(c: &C, ctx: &CallerContext, slice: &str, chain: &[String]) -> Result<Files, GatewayError> {
    let w = Memory::default();
    let state = MountState::new(slice, &chain.iter().map(String::as_str).collect::<Vec<_>>());
    let mut g = GatewayCore { control: c, workspace: &w, ctx, state, ignore: Ignore::new("") };
    block_on(g.hydrate())?;
    Ok(w.0.into_inner().into_iter().map(|(p, f)| (p, f.0)).collect())
}

pub fn run(raw: &[String], collect: &dyn Fn(&str) -> Collected) -> Out {
    let a = Args::parse(raw, &["out", "sign", "from"], &[])?;
    a.at_most(3)?;
    if a.need(0, "slice|open")? == "open" {
        return open(&a);
    }
    a.at_most(1)?;
    let slice = a.need(0, "slice")?;
    let out = a.get("out").ok_or_else(|| usage("--out is missing.", "ord bundle <slice> --out <file>.scr.tar.zst"))?;
    let key = a.get("sign").map(|f| fs::read_to_string(f).map_err(|e| io_problem(&format!("`{f}` cannot be read."), e))).transpose()?;
    let (chain, files) = collect(slice)?;
    let entry =
        |(p, b): (&String, &Vec<u8>)| obj(vec![("path", Json::Str(p.clone())), ("sha256", Json::Str(sha256_hex(b))), ("size", Json::Int(b.len() as i64))]);
    let list = obj(vec![
        ("slice_bundle", Json::Int(1)),
        ("slice", Json::Str(slice.to_owned())),
        ("for", Json::Str(chain.join(" for "))),
        ("files", Json::Arr(files.iter().map(entry).collect())),
    ]);
    let n = files.len();
    let b = ordinatio_bundle::write(&list.to_string(), &files.into_iter().collect::<Vec<_>>(), key.as_deref())
        .map_err(|e| problem("NoBundle", "The bundle was not made.", format!("{e}."), "Check the key file"))?;
    write_new(Path::new(out), &b, true)?;
    let mut t = format!("{n} files of `{slice}` written to {out}\nWhoever has this file can read them, also after your rights change.\n");
    if key.is_none() {
        t.push_str("It is not signed. The receiver cannot see who made it.\n");
    }
    done(t, obj(vec![("slice", Json::Str(slice.to_owned())), ("files", Json::Int(n as i64)), ("out", Json::Str(out.to_owned()))]))
}

/// `ord bundle open <file> <dir>`: needs no server and no configuration.
fn open(a: &Args) -> Out {
    let (f, dir) = (a.need(1, "file")?, a.need(2, "dir")?);
    let bad = |why: String| problem("BadBundle", "The bundle was not opened.", why, "Ask for a new one");
    let data = fs::read(f).map_err(|e| io_problem(&format!("`{f}` cannot be read."), e))?;
    let o = ordinatio_bundle::read(&data, MAX_BYTES).map_err(|e| bad(format!("{e}.")))?;
    crate::transfer::check_sender(a.get("from"), o.signed_by.as_deref())?;
    let j = Json::parse(&o.list).map_err(|_| bad("Its list cannot be read.".into()))?;
    let Some(Json::Arr(list)) = j.get("files").filter(|_| j.get("slice_bundle") == Some(&Json::Int(1))) else {
        return Err(bad("It is another kind of bundle, or a newer one.".into()));
    };
    let get = |e: &Json, k: &str| e.get(k).and_then(Json::as_str).unwrap_or("").to_owned();
    let want: BTreeSet<(String, String)> = list.iter().map(|e| (get(e, "path"), get(e, "sha256"))).collect();
    let is: BTreeSet<(String, String)> = o.files.iter().map(|(p, b)| (p.clone(), sha256_hex(b))).collect();
    if want != is || list.len() != o.files.len() {
        return Err(bad("Its list and its files differ.".into()));
    }
    let w = DiskWorkspace::new(Path::new(dir)).map_err(|e| io_problem("The folder cannot be used.", e))?;
    if fs::read_dir(w.root()).map(|mut d| d.next().is_some()).unwrap_or(true) {
        return Err(problem("NotEmpty", "The bundle was not opened.", format!("`{dir}` is not empty."), "Choose an empty folder"));
    }
    if let Some((p, _)) = o.files.iter().find(|(p, _)| p.split('/').any(|s| s.is_empty() || s == "." || s == "..") || p.contains(['\\', ':', '\0'])) {
        return Err(bad(format!("`{p}` is not a valid path.")));
    }
    for (p, b) in &o.files {
        w.write(p, b, true).map_err(|e| io_problem(&format!("`{p}` cannot be written."), e))?;
    }
    let who = o
        .signed_by
        .as_deref()
        .map_or_else(|| "Not signed: nothing proves who made it.".to_owned(), |k| format!("Signed with the key {}", ordinatio_bundle::fingerprint(k)));
    done(
        format!("{} files of `{}` written to {dir}\n{who}\n", o.files.len(), get(&j, "slice")),
        obj(vec![("files", Json::Int(o.files.len() as i64)), ("slice", Json::Str(get(&j, "slice")))]),
    )
}

pub fn local(raw: &[String], g: &crate::Global) -> Out {
    run(raw, &|slice| {
        let s = g.open()?;
        Ok((s.chain.clone(), collect(&s.e, &s.ctx, slice, &s.chain).map_err(crate::gw)?))
    })
}
