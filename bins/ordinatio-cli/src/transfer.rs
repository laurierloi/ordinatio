//! `ord transfer`: documents for another instance, in one signed file.

use crate::args::{Args, usage};
use crate::instance::{Fail, io_problem, problem};
use crate::{Global, Out, Output, cp, done, obj};
use ordinatio_core::base64;
use ordinatio_core::json::{Json, JsonCodec};
use ordinatio_engine::{Bundle, BundleFile, ExportReport, ImportReport, Selection, parse_manifest};
use std::fs;
use std::io::Write;
use std::path::Path;

/// Enough for thousands of documents, and small enough to unpack in memory.
pub const MAX_BYTES: usize = 1 << 30;

pub struct Wanted {
    pub documents: Vec<String>,
    pub project: Option<String>,
    pub domain: Option<String>,
    pub strip: bool,
}

type Export<'a> = &'a dyn Fn(&Wanted) -> Result<ExportReport, Fail>;
type Import<'a> = &'a dyn Fn(&Bundle, Option<&str>) -> Result<ImportReport, Fail>;

pub fn only(given: Option<&str>, all: &[String]) -> Result<String, Fail> {
    match (given, all) {
        (Some(d), _) => Ok(d.to_owned()),
        (None, [one]) => Ok(one.clone()),
        _ => Err(usage("There are several domains.", format!("Add --domain with one of: {}", all.join(", ")))),
    }
}

pub fn local(raw: &[String], g: &Global) -> Out {
    let export = |w: &Wanted| {
        let s = g.open()?;
        let sel = match &w.project {
            Some(name) => Selection::Project { name, domain: w.domain.as_deref() },
            None => Selection::Documents(&w.documents),
        };
        s.e.export_bundle(&s.ctx, &sel, w.strip).map_err(cp)
    };
    let import = |b: &Bundle, domain: Option<&str>| {
        let s = g.open()?;
        let all: Vec<String> = s.e.cfg.domains.keys().cloned().collect();
        s.e.import_bundle(&s.ctx, b, &only(domain, &all)?).map_err(cp)
    };
    run(raw, &export, &import)
}

fn bundle_problem(what: &str, e: &ordinatio_bundle::Error) -> Fail {
    problem("BadBundle", what, format!("{e}."), "Ask the sender for a new copy")
}

pub fn run(raw: &[String], export: Export<'_>, import: Import<'_>) -> Out {
    let a = Args::parse(raw, &["project", "domain", "out", "sign", "from"], &["strip-private"])?;
    match a.need(0, "export|import|keygen")? {
        "export" => {
            let w = Wanted {
                documents: a.positional[1..].to_vec(),
                project: a.get("project").map(str::to_owned),
                domain: a.get("domain").map(str::to_owned),
                strip: a.flag("strip-private"),
            };
            if w.documents.is_empty() == w.project.is_none() {
                return Err(usage("Say what to export.", "ord transfer export <uri|path>... --out <file>, or --project <project>"));
            }
            let out = a.get("out").ok_or_else(|| usage("--out is missing.", "Add --out <file>.scr.tar.zst"))?;
            let key = a.get("sign").map(|f| fs::read_to_string(f).map_err(|e| io_problem(&format!("`{f}` cannot be read."), e))).transpose()?;
            let r = export(&w)?;
            let files: Vec<(String, Vec<u8>)> = r.bundle.files.into_iter().map(|f| (f.path, f.content_base64.0)).collect();
            let b = ordinatio_bundle::write(&r.bundle.manifest.to_json().to_string(), &files, key.as_deref())
                .map_err(|e| problem("NoBundle", "The bundle was not made.", format!("{e}."), "Check the key file"))?;
            write_new(Path::new(out), &b, false)?;
            let mut t = format!("{} documents written to {out}\n", files.len());
            for x in &r.skipped {
                t.push_str(&format!("left out   {}: {}\n", x.path, x.error.why));
            }
            if key.is_none() {
                t.push_str("It is not signed. The receiver cannot see who made it.\n");
            }
            done(
                t,
                obj(vec![
                    ("bundle_id", Json::Str(r.bundle.manifest.id())),
                    ("out", Json::Str(out.to_owned())),
                    ("documents", Json::Int(files.len() as i64)),
                    ("skipped", r.skipped.to_json()),
                ]),
            )
        }
        "import" => {
            a.at_most(2)?;
            let f = a.need(1, "file")?;
            let data = fs::read(f).map_err(|e| io_problem(&format!("`{f}` cannot be read."), e))?;
            let o = ordinatio_bundle::read(&data, MAX_BYTES).map_err(|e| bundle_problem("The bundle was not imported.", &e))?;
            check_sender(a.get("from"), o.signed_by.as_deref())?;
            let manifest = parse_manifest(&o.list).map_err(cp)?;
            let files = o.files.into_iter().map(|(path, b)| BundleFile { path, content_base64: base64::Bytes(b) }).collect();
            let r = import(&Bundle { manifest, files }, a.get("domain"))?;
            let mut t = match &o.signed_by {
                Some(k) => format!("Signed with the key {}\n", ordinatio_bundle::fingerprint(k)),
                None => "Not signed: nothing proves who made it.\n".to_owned(),
            };
            for x in &r.imported {
                t.push_str(&format!("imported   {x}\n"));
            }
            for x in &r.present {
                t.push_str(&format!("there      {x}\n"));
            }
            for x in r.warnings.iter().flatten() {
                t.push_str(&format!("look at    {}: {}\n", x.path, x.error.what));
            }
            for x in &r.skipped {
                t.push_str(&format!("refused    {}: {} {}\n", x.path, x.error.what, x.error.why));
            }
            t.push_str("Only you see them, and no one has vouched for them. After reading one: ord promote <uri> --attest-trust\n");
            let mut j = r.to_json();
            if let Json::Obj(f) = &mut j {
                f.push(("signed_by".into(), o.signed_by.to_json()));
            }
            Ok(Output { text: t, json: j, code: u8::from(!r.skipped.is_empty()) })
        }
        "keygen" => {
            a.at_most(2)?;
            let f = a.need(1, "key file")?;
            let k = ordinatio_bundle::new_key().map_err(|e| io_problem("The key was not made.", e))?;
            write_new(Path::new(f), k.as_bytes(), true)?;
            let p = ordinatio_bundle::public_name(&k).map_err(|e| io_problem("The key was not made.", e))?;
            let t = format!(
                "Private key: {f} (keep it to yourself)\nPublic key, for receivers:\n{p}\nShort form to compare: {}\n",
                ordinatio_bundle::fingerprint(&p)
            );
            done(t, obj(vec![("public_key", Json::Str(p)), ("file", Json::Str(f.to_owned()))]))
        }
        x => Err(usage(format!("There is no command `ord transfer {x}`."), "ord transfer export, import or keygen")),
    }
}

/// Never replaces a file.
pub fn write_new(f: &Path, b: &[u8], private: bool) -> Result<(), Fail> {
    let mut o = fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    if private {
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    }
    let _ = private;
    o.open(f).and_then(|mut x| x.write_all(b)).map_err(|e| io_problem(&format!("`{}` cannot be written.", f.display()), e))
}

/// Compares the signature of a bundle with the key that the receiver expects.
pub fn check_sender(want: Option<&str>, is: Option<&str>) -> Result<(), Fail> {
    if want.is_none() || want == is {
        return Ok(());
    }
    let why = is.map_or_else(|| "It is not signed.".to_owned(), |x| format!("It was signed with another key, {}.", ordinatio_bundle::fingerprint(x)));
    Err(problem("WrongSender", "The bundle was not used.", why, "Ask the sender, or check the key after --from"))
}
