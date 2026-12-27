//! `ord remote`, and the part of `ord sync` that exchanges with it through `rclone`.

use crate::args::{Args, usage};
use crate::instance::Fail;
use crate::{Global, Out, Output, Session, done, list, obj, problem_text, problems, st, strs, sync_output};
use ordinatio_core::CallerContext;
use ordinatio_core::json::{Json, JsonCodec};
pub use ordinatio_driver_rclone::Remote;
use ordinatio_driver_rclone::{Exchange, exchange, merge};
use ordinatio_engine::{Engine, SyncReport};

pub fn remote(raw: &[String], g: &Global) -> Out {
    let a = Args::parse(raw, &[], &[])?;
    let what = a.positional.first().map_or("show", String::as_str);
    a.at_most(if what == "set" { 2 } else { 1 })?;
    let inst = crate::Instance::find(g.ctx.as_deref())?;
    let shown = |r: Option<&Remote>| r.map_or(Json::Null, |r| Json::Str(r.remote.clone()));
    match what {
        "show" => {
            let r = Remote::load(&inst.data)?;
            let text = r.as_ref().map_or_else(
                || "No remote is set. To use one: ord remote set <remote:folder>\n".to_owned(),
                |r| format!("`{}` is exchanged with {}\n", inst.settings.sync_dir, r.remote),
            );
            done(text, obj(vec![("remote", shown(r.as_ref()))]))
        }
        "set" => {
            let r = Remote::set(&inst.data, &inst.id, a.need(1, "remote:folder")?)?;
            done(format!("`{}` will be exchanged with {}\nNext: ord sync\n", inst.settings.sync_dir, r.remote), obj(vec![("remote", shown(Some(&r)))]))
        }
        "off" => {
            Remote::forget(&inst.data)?;
            done("The remote is not used any more. The files there and here stay as they are.\n", obj(vec![("remote", Json::Null)]))
        }
        x => Err(usage(format!("`ord remote {x}` does not exist."), "ord remote, ord remote set <remote:folder>, or ord remote off")),
    }
}

/// The first sync of an instance: what others already have comes before the starter documents.
pub fn take_in(e: &Engine, ctx: &CallerContext, r: Option<&Remote>) -> Result<SyncReport, Fail> {
    match r {
        Some(r) => Ok(exchange(e, ctx, r, false)?.0),
        None => e.sync(ctx, false).map_err(st),
    }
}

/// Starter documents are only added once it is known what the remote has.
pub fn init_again(mut e: Fail) -> Fail {
    e.fix_command = format!("{}\nAfter that, run the same `ord init` again", e.fix_command);
    e
}

fn exchange_json(x: &Exchange) -> Json {
    obj(vec![
        ("fetched", strs(&x.fetched)),
        ("removed", strs(&x.removed)),
        ("sent", strs(&x.sent)),
        ("withdrawn", strs(&x.withdrawn)),
        ("errors", problems(&x.errors)),
    ])
}

/// Local edits are stored first and in any case, also without a connection.
pub fn sync(s: &Session, r: Option<&Remote>, confirm: bool) -> Result<Output, Fail> {
    let mut all = s.e.sync(&s.ctx, confirm).map_err(st)?;
    let Some(r) = r else { return Ok(sync_output(&all)) };
    let (x, failed) = match exchange(&s.e, &s.ctx, r, confirm) {
        Ok((later, x)) => {
            merge(&mut all, later);
            (x, None)
        }
        Err(e) => (Exchange::default(), Some(e)),
    };
    let mut o = sync_output(&all);
    if !x.is_quiet() || failed.is_some() {
        let mut t = String::new();
        list(&mut t, "fetched", &x.fetched);
        list(&mut t, "removed", &x.removed);
        list(&mut t, "sent", &x.sent);
        list(&mut t, "withdrawn", &x.withdrawn);
        problem_text(&mut t, &x.errors, &[]);
        if let Some(e) = &failed {
            t.push_str(&format!("offline   {}\n          {}\n          Fix: {}\n", e.what, e.why, e.fix_command));
        }
        let quiet = all.saved.len() + all.refreshed.len() + all.deleted.len() + all.expired.len() + all.conflicts.len() + all.waiting.len() == 0
            && all.errors.is_empty()
            && all.warnings.is_empty();
        o.text = if quiet { t } else { o.text + &t };
    }
    let mut j = exchange_json(&x);
    if let (Json::Obj(f), Some(e)) = (&mut j, &failed) {
        f.push(("error".into(), e.to_json()));
    }
    if let Json::Obj(f) = &mut o.json {
        f.push(("remote".into(), j));
    }
    o.code = o.code.max(u8::from(failed.is_some() || !x.errors.is_empty()));
    Ok(o)
}

/// Whether any file or document changed.
pub fn is_news(o: &Output) -> bool {
    let some = |j: Option<&Json>| matches!(j, Some(Json::Arr(v)) if !v.is_empty());
    ["saved", "refreshed", "deleted", "expired"].iter().any(|k| some(o.json.get(k)))
        || o.json.get("remote").is_some_and(|r| ["fetched", "removed", "sent", "withdrawn"].iter().any(|k| some(r.get(k))))
}
