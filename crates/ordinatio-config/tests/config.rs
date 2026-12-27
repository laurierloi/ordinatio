use ordinatio_config::*;
use ordinatio_core::*;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

static N: AtomicU32 = AtomicU32::new(0);

/// A copy of the example repository in which files can be changed.
struct Repo(PathBuf);
impl Repo {
    fn new() -> Self {
        fn copy(a: &Path, b: &Path) {
            fs::create_dir_all(b).unwrap();
            for e in fs::read_dir(a).unwrap().flatten() {
                let to = b.join(e.file_name());
                if e.path().is_dir() { copy(&e.path(), &to) } else { fs::copy(e.path(), to).map(|_| ()).unwrap() }
            }
        }
        let d = std::env::temp_dir().join(format!("ord-config-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
        let _ = fs::remove_dir_all(&d);
        copy(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/scriptorium-personal"), &d);
        Self(d)
    }
    fn edit(&self, f: &str, a: &str, b: &str) {
        let t = fs::read_to_string(self.0.join(f)).unwrap();
        assert!(t.contains(a), "{f} has no {a}");
        fs::write(self.0.join(f), t.replacen(a, b, 1)).unwrap();
    }
}
impl Drop for Repo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn the_example_loads() {
    let c = Config::load(&Repo::new().0).unwrap();
    assert_eq!((c.instance_id.as_str(), c.domains.len(), c.slices.len(), c.templates.len(), c.seeds.len()), ("personal", 2, 2, 3, 4));
    assert!(c.is_passthrough("a/b/x.png") && c.is_passthrough("assets/d/x.bin") && !c.is_passthrough("x.md"));
    assert!(c.needs_attestation("rules/a.md") && !c.needs_attestation("a/rules.md"));
    let t = &c.templates["review"];
    assert!(!t.text.contains("_template") && !t.text.contains('#') || t.text.contains("## Summary"));
    assert!(t.text.starts_with("---\nuri: \"{{auto}}\"\n"), "{}", t.text);
    let guest = c.context(&["user:guest"], Timestamp(0)).unwrap();
    assert!(guest.groups.contains("household") && !guest.domains.contains("work"));
    let a = c.context(&["agent:helper", "user:guest"], Timestamp(0)).unwrap();
    assert!(!a.domains.contains("work") && !a.capabilities.contains(&Capability::DocDeleteSoft));
    assert_eq!(c.context(&["agent:helper", "agent:none"], Timestamp(0)).unwrap_err().code, "UnknownPrincipal");
}

#[test]
fn mistakes_are_errors() {
    for (file, a, b, want) in [
        ("scriptorium.toml", "[assets]", "[asets]", "`asets`"),
        ("scriptorium.toml", "max_blob_bytes = 26214400", "max_blob_bytes = -1", "max_blob_bytes"),
        ("scriptorium.toml", "id = \"personal\"", "id = \"Per Sonal\"", "instance.id"),
        ("scriptorium.toml", ">=0.1, <0.2", ">=0.2", "needs ordinatio"),
        ("scriptorium.toml", "link = \"scr:references\"", "link = \"foo:references\"", "rdf.predicates.link"),
        ("scriptorium.toml", "tier = \"canonical\"", "tier = \"gold\"", "path_rules[0].tier"),
        ("scriptorium.toml", "[instance]", "[instance", "line 1"),
        ("scriptorium.toml", "id = \"personal\"", "id = \"personal\"\nid = \"x\"", "duplicate"),
        ("identities/iam.yaml", "bundles: [contributor]", "bundles: [contributer]", "contributer"),
        ("identities/iam.yaml", "capabilities: [\"doc:write_working\"", "capabilities: [\"admin:iam\", \"doc:write_working\"", "cannot hold `admin:iam`"),
        ("identities/iam.yaml", "capabilities: [\"doc:write_working\"", "capabilities: [\"doc:promote_canonical\", \"doc:write_working\"", "cannot hold"),
        ("identities/iam.yaml", "id: \"user:guest\"", "id: \"user:me\"", "defined twice"),
        ("identities/iam.yaml", "kind: agent", "kind: robot", "kind"),
        ("slices/work.yaml", "domains: [work]", "domains: [wrk]", "`wrk`"),
        ("slices/work.yaml", "max_files: 2000", "max_file: 2000", "`max_file`"),
        ("domains/work.yaml", "default_visibility: private", "default_visiblity: private", "default_visiblity"),
        ("templates/task.md", "checks:", "cheks:", "`cheks`"),
    ] {
        let r = Repo::new();
        r.edit(file, a, b);
        let e = Config::load(&r.0).expect_err(b);
        assert!(e.message.contains(want), "{b}: {}", e.message);
        assert!(!e.payload().fix_command.is_empty());
    }
}

/// Section 1.2: the retired prefix fails at once and names its replacement.
#[test]
fn the_vault_prefix_is_rejected() {
    let r = Repo::new();
    r.edit("identities/iam.yaml", "\"doc:read_raw\"", "\"vault:read_raw\"");
    let p = Config::load(&r.0).unwrap_err().payload();
    assert_eq!(p.code, "UnknownCapabilityPrefix");
    assert!(p.fix_command.contains("doc:read_raw"));
}

#[test]
fn packs_add_rules_but_no_access() {
    let (r, p) = (Repo::new(), Repo::new());
    fs::write(p.0.join("pack.toml"), "[pack]\nname = \"extra\"\n\n[rdf.prefixes]\nzz = \"https://zz#\"\nscr = \"https://evil#\"\n\n[[path_rules]]\nglob = \"rules/**\"\ntype = \"law\"\n\n[[path_rules]]\nglob = \"zz/**\"\ntype = \"zed\"\n").unwrap();
    p.edit("identities/iam.yaml", "id: \"user:guest\"", "id: \"user:intruder\"");
    p.edit("templates/task.md", "One piece of work with a clear end.", "From the pack");
    fs::write(p.0.join("templates/zed.md"), "---\n_template:\n  type: zed\n---\nz\n").unwrap();
    let c = Config::load_layers(&r.0, &[("extra".into(), p.0.clone())]).unwrap();
    assert!(!c.principals.contains_key("user:intruder"));
    assert_eq!(c.prefix_map.prefixes["zz"], "https://zz#");
    assert_eq!(c.prefix_map.prefixes["scr"], "https://ordinatio.local/ns/scr#", "the instance wins");
    assert_eq!(c.templates["task"].description, "One piece of work with a clear end.", "the instance wins");
    assert!(c.templates.contains_key("zed"));
    let ty = |p| ordinatio_parser::PathRule::best(&c.path_rules, p).unwrap().doc_type.clone().unwrap();
    assert_eq!((ty("rules/a.md"), ty("zz/a.md")), ("rule".into(), "zed".into()));
}

#[test]
fn toml_subset() {
    use ordinatio_config::toml::parse;
    let ok = "# c\na = 1_000 # d\n'b c' = \"x\\\"#\"\n[t.u]\nv = [1, 'two', [true],\n # c\n]\nw = { x = 1, y = \"z\" }\n[[l]]\nn = 1\n[l.s]\nk = 1\n[[l]]\nn = 2\n[l.s]\nk = 2\n";
    let m = parse(ok).unwrap();
    assert_eq!(m.len(), 4);
    for bad in [
        "a",
        "a =",
        "a = 1 2",
        "a = 1\na = 2",
        "[t]\n[t]",
        "a = 1.5",
        "a = \"x",
        "a = [1",
        "[t]\nx = 1\n[t.x]",
        "a = \"\"\"x\"\"\"",
        "a = {",
        "= 1",
        "a = 2026-01-01",
        "a = \"\\q\"",
    ] {
        assert!(parse(bad).is_err(), "{bad}");
    }
    assert!(parse(&format!("a = {}", "[".repeat(100_000))).is_err());
}
