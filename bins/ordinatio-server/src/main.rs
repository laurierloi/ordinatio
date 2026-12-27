//! `ordinatio-server`: starts the server, and looks after its keys and storage.

use ordinatio_engine::{Severity, system_clock};
use ordinatio_objects::InstanceKeys;
use ordinatio_server::run::Settings;
use ordinatio_server::token::Ring;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

const HELP: &str = "\
ordinatio-server - the team server

  ordinatio-server run                 Start
  ordinatio-server check               Read the settings, connect, and stop
  ordinatio-server import <folder>     Copy a synced folder with its history into the server
  ordinatio-server keys new            Create a signing key; it is used after ten minutes
  ordinatio-server keys prune          Remove signing keys that no token needs any more
  ordinatio-server object-key <name>   Print a new line for `storage.key_file`
  ordinatio-server rewrap              Protect all object keys with the newest instance key
  ordinatio-server fsck                Compare the database with the object storage

Every command reads the file named by --settings, or ./server.toml.
Before the first start: ord admin bootstrap --db \"<superuser connection>\"
";

fn go() -> Result<ExitCode, String> {
    let mut a: Vec<String> = std::env::args().skip(1).collect();
    let mut file = "server.toml".to_owned();
    if let Some(i) = a.iter().position(|x| x == "--settings") {
        file = a.get(i + 1).cloned().ok_or("--settings needs a file")?;
        a.drain(i..=i + 1);
    }
    let load = || Settings::load(Path::new(&file));
    let ok = Ok(ExitCode::SUCCESS);
    match a.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["run"] => {
            let s = load()?;
            s.run(&Arc::new(AtomicBool::new(false)), |at| eprintln!("listening on {at} as {}", s.public_url))?;
            ok
        }
        ["check"] => {
            let s = load()?;
            s.app(Arc::new(AtomicBool::new(false)))?;
            println!("The settings are valid, and the database and keys work.");
            ok
        }
        ["import", folder] => {
            let m = load()?.import(Path::new(folder))?;
            println!(
                "Copied {} documents with {} versions, {} old addresses and {} markers. {} were there already.",
                m.documents, m.versions, m.aliases, m.tombstones, m.already_there
            );
            ok
        }
        ["keys", "new"] => {
            println!("{}", Ring::add_key(&load()?.keys_dir(), system_clock())?.display());
            ok
        }
        ["keys", "prune"] => {
            // Tokens live for a day at most.
            let n = Ring::load(&load()?.keys_dir())?.prune(system_clock(), 2 * 86_400_000)?;
            println!("Removed {n} keys.");
            ok
        }
        ["object-key", name] => {
            print!("{}", InstanceKeys::new_line(name)?);
            ok
        }
        ["rewrap"] => {
            let s = load()?;
            let f = s.key_file.clone().ok_or("`storage.key_file` is not set")?;
            let keys = InstanceKeys::parse(&std::fs::read_to_string(&f).map_err(|e| e.to_string())?)?;
            let n = s.store()?.rewrap_blob_keys(|sha, w| keys.rewrap(sha, w)).map_err(|e| e.to_string())?;
            println!("Rewrapped {n} object keys. Older instance keys can go once this prints 0.");
            ok
        }
        ["fsck"] => {
            let f = load()?.engine()?.fsck_team().map_err(|e| e.to_string())?;
            for x in &f {
                println!("{} {}: {}\n    Fix: {}", if x.severity == Severity::Error { "error  " } else { "warning" }, x.code, x.what, x.fix);
            }
            if f.is_empty() {
                println!("No problems found.");
            }
            Ok(if f.iter().any(|x| x.severity == Severity::Error) { ExitCode::FAILURE } else { ExitCode::SUCCESS })
        }
        [] | ["help" | "--help" | "-h"] => {
            print!("{HELP}");
            ok
        }
        _ => Err("this command is not known; see `ordinatio-server help`".into()),
    }
}

fn main() -> ExitCode {
    go().unwrap_or_else(|e| {
        eprintln!("{e}");
        ExitCode::FAILURE
    })
}
