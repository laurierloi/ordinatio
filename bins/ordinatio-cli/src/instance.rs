//! Which instance a command works on. Settings live in the local data folder, one
//! folder per instance, so that nothing machine-specific is synced.

use crate::args::usage;
use ordinatio_config::Config;
use ordinatio_core::json::{Json, JsonCodec};
use ordinatio_core::{CallerContext, ErrorPayload, json_struct};
use ordinatio_engine::Engine;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

pub type Fail = Box<ErrorPayload>;

json_struct! {
    pub struct Settings {
        pub sync_dir: String,
        pub config: String,
        pub machine: String,
        pub principal: String,
    }
}

pub struct Instance {
    pub id: String,
    pub data: PathBuf,
    pub settings: Settings,
}

pub fn problem(code: &str, what: impl Into<String>, why: impl Into<String>, fix: impl Into<String>) -> Fail {
    ErrorPayload::new(code, what, why, fix).boxed()
}

pub fn io_problem(what: &str, e: impl std::fmt::Display) -> Fail {
    problem("FileError", what, format!("{e}."), "Check the path and its permissions, then try again")
}

pub fn base() -> Result<PathBuf, Fail> {
    let var = |n: &str| env::var_os(n).filter(|v| !v.is_empty()).map(PathBuf::from);
    var("ORDINATIO_DATA")
        .or_else(|| var("XDG_DATA_HOME").map(|p| p.join("ordinatio")))
        .or_else(|| var("LOCALAPPDATA").map(|p| p.join("ordinatio")))
        .or_else(|| var("HOME").map(|p| p.join(".local/share/ordinatio")))
        .ok_or_else(|| {
            problem(
                "NoDataFolder",
                "There is no folder for local data.",
                "Neither HOME nor ORDINATIO_DATA is set.",
                "Set ORDINATIO_DATA to a folder that is not synced",
            )
        })
}

/// Fetched packs, shared by all instances of this machine.
pub fn cache_dir() -> Result<PathBuf, Fail> {
    Ok(base()?.join("packs"))
}

fn machine_name() -> String {
    let raw = env::var("ORD_MACHINE")
        .ok()
        .or_else(|| env::var("COMPUTERNAME").ok())
        .or_else(|| fs::read_to_string("/etc/hostname").ok())
        .unwrap_or_else(|| env::var("HOSTNAME").unwrap_or_else(|_| "machine".into()));
    let s = ordinatio_engine::author::slugify(raw.trim());
    let s: String = s.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').collect();
    // Two machines with one name would write to the same journal file.
    let id = ordinatio_engine::new_id(ordinatio_engine::system_clock()).to_string().to_ascii_lowercase();
    format!("{}-{}", if s.is_empty() { "machine" } else { &s }, &id[id.len() - 4..])
}

pub fn load_config(repo: &Path) -> Result<Config, Fail> {
    crate::packs::load(repo)
}

impl Instance {
    pub fn create(sync_dir: &Path, repo: &Path, principal: Option<&str>, machine: Option<&str>) -> Result<(Self, Config), Fail> {
        let full = |p: &Path| std::path::absolute(p).map_err(|e| io_problem("The path cannot be used.", e));
        let cfg = load_config(repo)?;
        let data = base()?.join(&cfg.instance_id);
        let who = match principal {
            Some(p) => p.to_owned(),
            None => {
                let mut people = cfg.principals.values().filter(|p| p.kind == ordinatio_core::PrincipalKind::Human);
                match (people.next(), people.next()) {
                    (Some(p), None) => p.id.clone(),
                    _ => {
                        return Err(usage(
                            "It is not clear who you are, because the configuration lists several people or none.",
                            "Add --as <principal>, for example --as user:me",
                        ));
                    }
                }
            }
        };
        cfg.context(&[&who], ordinatio_engine::system_clock())?;
        let old = fs::read_to_string(data.join("instance.json")).ok().and_then(|t| Settings::from_json(&Json::parse(&t).ok()?).ok());
        let settings = Settings {
            sync_dir: full(sync_dir)?.to_string_lossy().into_owned(),
            config: full(repo)?.to_string_lossy().into_owned(),
            machine: machine.map(str::to_owned).or(old.map(|o| o.machine)).unwrap_or_else(machine_name),
            principal: who,
        };
        fs::create_dir_all(&data).map_err(|e| io_problem("The local data folder cannot be created.", e))?;
        fs::write(data.join("instance.json"), format!("{}\n", settings.to_json())).map_err(|e| io_problem("The settings cannot be saved.", e))?;
        Ok((Self { id: cfg.instance_id.clone(), data, settings }, cfg))
    }

    /// The instance named by `--ctx` or `ORD_CTX`, or the only one there is.
    pub fn find(name: Option<&str>) -> Result<Self, Fail> {
        let base = base()?;
        let from_env = env::var("ORD_CTX").ok().filter(|s| !s.is_empty());
        let name = name.map(str::to_owned).or(from_env);
        let mut all: Vec<String> = fs::read_dir(&base)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.path().join("instance.json").is_file())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        all.sort();
        let id = match (name, &all[..]) {
            (Some(n), _) if all.contains(&n) => n,
            (Some(n), _) => {
                return Err(problem(
                    "UnknownInstance",
                    format!("There is no instance `{n}` on this machine."),
                    format!("Known instances: {}.", if all.is_empty() { "none".into() } else { all.join(", ") }),
                    "ord init <sync-dir> --config <repo>",
                ));
            }
            (None, [one]) => one.clone(),
            (None, []) => {
                return Err(problem(
                    "NoInstance",
                    "This machine has no instance yet.",
                    "An instance is created once per machine.",
                    "ord init <sync-dir> --config <repo>",
                ));
            }
            (None, _) => {
                return Err(problem("ChooseInstance", "This machine has several instances.", format!("They are: {}.", all.join(", ")), "Add --ctx=<instance>"));
            }
        };
        let data = base.join(&id);
        let text = fs::read_to_string(data.join("instance.json")).map_err(|e| io_problem("The settings cannot be read.", e))?;
        let settings = Json::parse(&text).and_then(|j| Settings::from_json(&j)).map_err(|e| io_problem("The settings are damaged.", e))?;
        Ok(Self { id, data, settings })
    }

    pub fn config(&self) -> Result<Config, Fail> {
        load_config(Path::new(&self.settings.config))
    }

    pub fn open(&self) -> Result<Engine, Fail> {
        Engine::open(self.config()?, Path::new(&self.settings.sync_dir), &self.data, &self.settings.machine).map_err(|e| {
            problem(
                "CannotOpen",
                format!("The instance `{}` cannot be opened.", self.id),
                format!("{e}."),
                "ord fsck, or ord reindex if the local index is damaged",
            )
        })
    }

    /// The caller: the person set at `ord init`, or an agent working for them.
    pub fn caller(&self, e: &Engine, acting: Option<&str>) -> Result<(CallerContext, Vec<String>), Fail> {
        let me = &self.settings.principal;
        let chain: Vec<&str> = match acting {
            Some(a) if a != me => {
                // The machine's owner can hand rights to an agent, but not become another person.
                let agent = e.cfg.principals.get(a).is_none_or(|p| p.kind != ordinatio_core::PrincipalKind::Human);
                if !agent {
                    return Err(problem(
                        "NotYou",
                        format!("This machine belongs to `{me}`, not to `{a}`."),
                        "Only agents can act on someone's behalf.",
                        "ord init <sync-dir> --config <repo> --as <principal>",
                    ));
                }
                vec![a, me]
            }
            _ => vec![me],
        };
        Ok((e.cfg.context(&chain, e.now())?, chain.into_iter().map(str::to_owned).collect()))
    }
}
