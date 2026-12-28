//! Commands for packs, proposals, migrations and the digest.

use crate::args::{Args, usage};
use crate::instance::{Fail, Instance, cache_dir, io_problem, problem};
use crate::{Global, Out, Output, cp, done, list, obj, strs};
use ordinatio_config::{Config, packs};
use ordinatio_core::json::{Json, JsonCodec};
use ordinatio_engine::{Digest, PackReport};
use std::path::Path;

pub fn load(repo: &Path) -> Result<Config, Fail> {
    packs::load(repo, &cache_dir()?).map_err(|e| e.payload().boxed())
}

pub fn apply(raw: &[String], g: &Global) -> Out {
    let a = Args::parse(raw, &[], &["dry-run"])?;
    a.at_most(0)?;
    let dry = a.flag("dry-run");
    let s = g.open()?;
    Ok(apply_output(&s.e.apply_packs(&s.ctx, dry).map_err(cp)?, dry))
}

pub fn apply_output(r: &PackReport, dry: bool) -> Output {
    let mut t = String::new();
    list(&mut t, "created", &r.created);
    list(&mut t, "updated", &r.updated);
    list(&mut t, "proposed", &r.proposed);
    list(&mut t, "detached", &r.detached);
    let n = r.created.len() + r.updated.len() + r.proposed.len() + r.detached.len();
    t.push_str(match (n, dry) {
        (0, _) => "Everything matches the configuration.\n",
        (_, true) => "Nothing was changed. Run without --dry-run to apply this.\n",
        _ => "",
    });
    let j = obj(vec![
        ("dry_run", Json::Bool(dry)),
        ("created", strs(&r.created)),
        ("updated", strs(&r.updated)),
        ("proposed", strs(&r.proposed)),
        ("detached", strs(&r.detached)),
    ]);
    Output { text: t, json: j, code: if dry && n > 0 { 2 } else { 0 } }
}

pub fn pack(raw: &[String], g: &Global) -> Out {
    let a = Args::parse(raw, &["out", "config"], &["dry-run"])?;
    a.at_most(2)?;
    match a.need(0, "update|export")? {
        "update" => {
            // Packs must be pinned before `ord init`, so a folder can be named directly.
            let repo = match a.get("config") {
                Some(c) => c.to_owned(),
                None => Instance::find(g.ctx.as_deref())?.settings.config,
            };
            let repo = Path::new(&repo);
            let cfg = Config::load_unchecked(repo).map_err(|e| e.payload().boxed())?;
            let old = packs::read_lock(repo).map_err(|e| e.payload().boxed())?;
            let new = packs::update(&cfg, &cache_dir()?, a.positional.get(1).map(String::as_str)).map_err(|e| e.payload().boxed())?;
            let short = |s: &str| s[..s.len().min(12)].to_owned();
            let mut t = String::new();
            let mut changed = Vec::new();
            for p in &new {
                let was = old.iter().find(|o| o.name == p.name);
                if was != Some(p) {
                    t.push_str(&format!(
                        "{}: {} -> {} ({}, content {})\n",
                        p.name,
                        was.map_or("not pinned".into(), |o| o.tag.clone()),
                        p.tag,
                        short(&p.commit),
                        short(&p.digest)
                    ));
                    changed.push(p.name.clone());
                }
            }
            for o in old.iter().filter(|o| !new.iter().any(|p| p.name == o.name)) {
                t.push_str(&format!("{}: removed\n", o.name));
                changed.push(o.name.clone());
            }
            if changed.is_empty() {
                t.push_str("All packs are pinned as configured.\n");
            } else if a.flag("dry-run") {
                t.push_str("Nothing was changed.\n");
            } else {
                packs::write_lock(repo, &new).map_err(|e| io_problem("scriptorium.lock cannot be written.", e))?;
                t.push_str("Wrote scriptorium.lock. Next: ord apply --dry-run\n");
            }
            done(t, obj(vec![("changed", strs(&changed))]))
        }
        "export" => {
            let s = g.open()?;
            let (path, text) = s.e.export_seed(&s.ctx, a.need(1, "uri")?).map_err(cp)?;
            let j = obj(vec![("path", Json::Str(path)), ("text", Json::Str(text.clone()))]);
            match a.get("out") {
                None => done(text, j),
                Some(o) => {
                    let mut f = std::fs::File::create_new(o).map_err(|e| io_problem(&format!("{o} cannot be created."), e))?;
                    std::io::Write::write_all(&mut f, text.as_bytes()).map_err(|e| io_problem("The file cannot be written.", e))?;
                    done(format!("{o}\n"), j)
                }
            }
        }
        x => Err(usage(format!("There is no command `ord pack {x}`."), "ord pack update, or ord pack export <uri>")),
    }
}

pub fn migrate_docs(raw: &[String], g: &Global) -> Out {
    let a = Args::parse(raw, &["template", "to"], &["dry-run", "apply-as-proposals"])?;
    a.at_most(0)?;
    let ty = a.get("template").ok_or_else(|| usage("--template is missing.", "ord migrate-docs --template <type> --to <version> --dry-run"))?;
    let to = a
        .get("to")
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| usage("--to needs a version number.", "ord migrate-docs --template <type> --to <version> --dry-run"))?;
    let propose = a.flag("apply-as-proposals");
    if propose == a.flag("dry-run") {
        return Err(usage("Choose what to do.", "Add --dry-run or --apply-as-proposals"));
    }
    let s = g.open()?;
    let r = s.e.migrate_documents(&s.ctx, ty, to, propose).map_err(cp)?;
    let mut t = String::new();
    if !propose {
        for (rel, new) in &r.changed {
            let old = s.e.find(&s.ctx, rel).and_then(|d| s.e.text_for(&s.ctx, &d, &d.blob_sha256)).map_err(cp)?.0;
            t.push_str(&crate::diff::unified(&String::from_utf8_lossy(&old), new, rel, &format!("{rel} (version {to})")));
        }
    }
    list(&mut t, "proposed", &r.proposed);
    if r.changed.is_empty() {
        t.push_str("No document needs this migration.\n");
    }
    let changed: Vec<String> = r.changed.iter().map(|c| c.0.clone()).collect();
    Ok(Output {
        text: t,
        json: obj(vec![("documents", strs(&changed)), ("proposed", strs(&r.proposed))]),
        code: if !propose && !changed.is_empty() { 2 } else { 0 },
    })
}

pub fn digest(raw: &[String], g: &Global) -> Out {
    let a = Args::parse(raw, &["format"], &["all"])?;
    a.at_most(0)?;
    let s = g.open()?;
    digest_output(&s.e.digest(&s.ctx, a.flag("all")).map_err(cp)?, a.get("format"))
}

pub fn digest_output(d: &Digest, format: Option<&str>) -> Out {
    let json_wanted = match format {
        None | Some("md") => false,
        Some("json") => true,
        Some(x) => return Err(usage(format!("`{x}` is not a format."), "Use md or json")),
    };
    let mut t = String::from("# Digest\n");
    if d.sections.is_empty() {
        t.push_str("\nNothing needs your attention.\n");
    }
    for ordinatio_engine::DigestSection { title, items } in &d.sections {
        t.push_str(&format!("\n## {title} ({})\n\n", items.len()));
        for i in items {
            t.push_str(&format!("- `{}`: {}\n  `{}`\n", i.what, i.why, i.command));
        }
    }
    let j = d.sections.to_json();
    done(if json_wanted { format!("{j}\n") } else { t }, j)
}

/// `ord promote --reject` and `--into`.
pub fn decide(a: &Args, g: &Global) -> Out {
    let what = a.need(0, "uri")?;
    let s = g.open()?;
    if let Some(reason) = a.get("reject") {
        if reason.trim().is_empty() {
            return Err(problem(
                "Usage",
                "A rejection needs a reason.",
                "The reason is shown to whoever proposes the same again.",
                "ord promote <uri> --reject \"<reason>\"",
            ));
        }
        s.e.reject(&s.ctx, what, reason).map_err(cp)?;
        return done(format!("Rejected {what}\n"), obj(vec![("rejected", Json::Str(what.into()))]));
    }
    let target = a.get("into").unwrap_or_default();
    if a.flag("attest-trust") && a.get("version").is_none() {
        let read = |w: &str| {
            let d = s.e.find(&s.ctx, w).map_err(cp)?;
            Ok::<_, crate::Fail>((s.e.text_for(&s.ctx, &d, &d.blob_sha256).map_err(cp)?.0, d))
        };
        let ((new, p), (old, d)) = (read(what)?, read(target)?);
        return crate::read_first(a, what, &format!("{}.{}", p.current_version_id, d.current_version_id), &new, Some(&old));
    }
    let r = s.e.accept_into(&s.ctx, what, target, a.get("version"), a.flag("attest-trust")).map_err(cp)?;
    crate::done_with(format!("Updated {target} from the proposal\n"), target, r.to_json())
}
