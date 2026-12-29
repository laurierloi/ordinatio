//! Packs, proposals, migrations and the digest, through the real `ord` program.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static N: AtomicU64 = AtomicU64::new(0);

struct Lab(PathBuf);

fn copy(a: &Path, b: &Path) {
    fs::create_dir_all(b).unwrap();
    for e in fs::read_dir(a).unwrap().flatten() {
        let to = b.join(e.file_name());
        if e.path().is_dir() { copy(&e.path(), &to) } else { fs::copy(e.path(), to).map(|_| ()).unwrap() }
    }
}

impl Lab {
    /// Copies of the team example and its packs, so that tests can change them.
    fn new() -> Self {
        let d = std::env::temp_dir().join(format!("ord-packs-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
        let _ = fs::remove_dir_all(&d);
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        copy(&repo.join("examples/scriptorium-team"), &d.join("examples/team"));
        copy(&repo.join("packs"), &d.join("packs"));
        let l = Self(d.canonicalize().unwrap());
        // The tests change and remove skills, so they bring their own.
        fs::remove_dir_all(l.path(UPSTREAM)).unwrap();
        for f in ["use-templates", "propose-knowledge", "cite-external-truth"] {
            l.write(
                &format!("{UPSTREAM}/how-to-{f}.md"),
                &format!("---\nname: how-to-{f}\ndescription: Use when testing.\n---\n# How to {f}\n\n## Steps\n\nx\n"),
            );
        }
        l
    }
    fn ready() -> Self {
        let l = Self::new();
        l.ok(&["pack", "update", "--config", "examples/team"]);
        l.ok(&["init", "sync", "--config", "examples/team", "--as", "user:lead", "--machine", "pc"]);
        l
    }
    fn ord(&self, a: &[&str]) -> (i32, String) {
        let o = Command::new(env!("CARGO_BIN_EXE_ord"))
            .args(a)
            .current_dir(&self.0)
            .env("ORDINATIO_DATA", self.0.join("data"))
            .env_remove("ORD_CTX")
            .output()
            .unwrap();
        (o.status.code().unwrap(), String::from_utf8(o.stdout).unwrap() + &String::from_utf8(o.stderr).unwrap())
    }
    fn ok(&self, a: &[&str]) -> String {
        let (c, t) = self.ord(a);
        assert_eq!(c, 0, "{a:?}\n{t}");
        t
    }
    fn path(&self, p: &str) -> PathBuf {
        self.0.join(p)
    }
    fn read(&self, p: &str) -> String {
        fs::read_to_string(self.path(p)).unwrap_or_else(|e| panic!("{p}: {e}"))
    }
    fn write(&self, p: &str, t: &str) {
        fs::create_dir_all(self.path(p).parent().unwrap()).unwrap();
        fs::write(self.path(p), t).unwrap();
    }
    fn edit(&self, p: &str, a: &str, b: &str) {
        let t = self.read(p);
        assert!(t.contains(a), "{p}: {t}");
        self.write(p, &t.replace(a, b));
    }
    fn exists(&self, p: &str) -> bool {
        self.path(p).exists()
    }
}
impl Drop for Lab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const UPSTREAM: &str = "packs/scriptorium-base/seed/team/skills";
const LOCAL: &str = "sync/files/team/skills";
const UPDATES: &str = "sync/files/team/inbox/proposals/pack-updates";

#[test]
fn packs_are_pinned_and_verified() {
    let l = Lab::new();
    let (c, t) = l.ord(&["init", "sync", "--config", "examples/team", "--as", "user:lead"]);
    assert!(c == 1 && t.contains("ord pack update"), "{t}");
    l.ok(&["pack", "update", "--config", "examples/team"]);
    let lock = l.read("examples/team/scriptorium.lock");
    assert_eq!(lock.matches("[[pack]]").count(), 3);
    let t = l.ok(&["init", "sync", "--config", "examples/team", "--as", "user:lead"]);
    assert!(t.contains("Added 5 starter documents"), "{t}");
    assert!(l.exists("sync/files/team/rules/architecture-invariants.md"));
    // A community pack may only propose.
    assert!(!l.exists("sync/files/team/skills/linking-ideas/SKILL.md"));
    let p = l.read(&format!("{UPDATES}/knowledge/skills/linking-ideas/SKILL.md"));
    assert!(p.contains("source_trust: untrusted_external") && p.contains("type: proposal"), "{p}");
    // Changing the source has no effect until the pin moves.
    l.edit(&format!("{UPSTREAM}/how-to-use-templates.md"), "## Steps", "## Steps\n\nNEW");
    assert_eq!(l.ok(&["apply"]), "Everything matches the configuration.\n");
    // A changed local copy is refused.
    let cache = fs::read_dir(l.path("data/packs")).unwrap().flatten().find(|e| e.file_name().to_string_lossy().starts_with("base-")).unwrap().path();
    fs::write(cache.join("seed/team/skills/evil.md"), "x").unwrap();
    let (c, t) = l.ord(&["sync"]);
    assert!(c == 1 && t.contains("was changed"), "{t}");
    // Fetching again finds content that differs from the pin.
    fs::remove_dir_all(&cache).unwrap();
    let (c, t) = l.ord(&["sync"]);
    assert!(c == 1 && t.contains("differs from its pinned content"), "{t}");
    l.ok(&["pack", "update"]);
    l.ok(&["sync"]);
}

#[test]
fn updates_never_overwrite_local_changes() {
    let l = Lab::ready();
    l.edit(&format!("{LOCAL}/how-to-use-templates.md"), "## Steps", "## Steps\n\nOUR WAY");
    l.ok(&["sync"]);
    for f in ["how-to-use-templates.md", "how-to-propose-knowledge.md"] {
        l.edit(&format!("{UPSTREAM}/{f}"), "## Steps", "## Steps\n\nUPSTREAM");
    }
    l.ok(&["pack", "update", "base"]);
    let (c, t) = l.ord(&["apply", "--dry-run"]);
    assert!(c == 2 && !l.read(&format!("{LOCAL}/how-to-propose-knowledge.md")).contains("UPSTREAM"), "{t}");
    let t = l.ok(&["apply"]);
    assert!(
        t.contains("updated   team/skills/how-to-propose-knowledge.md")
            && t.contains("proposed  team/inbox/proposals/pack-updates/base/skills/how-to-use-templates.md"),
        "{t}"
    );
    assert!(l.read(&format!("{LOCAL}/how-to-propose-knowledge.md")).contains("UPSTREAM"));
    let ours = l.read(&format!("{LOCAL}/how-to-use-templates.md"));
    assert!(ours.contains("OUR WAY") && !ours.contains("UPSTREAM"));
    assert_eq!(l.ok(&["apply"]), "Everything matches the configuration.\n", "the same offer is made once");
    assert_eq!(l.ok(&["apply", "--dry-run"]), "Everything matches the configuration.\n", "and the dry run knows it");
    let d = l.ok(&["digest"]);
    assert!(d.contains("## Updates from packs (2)"), "{d}");
    // Accepting keeps address and access, and removes the proposal.
    let p = format!("{UPDATES}/base/skills/how-to-use-templates.md").replace("sync/files/", "");
    let uri = |t: &str| t.lines().find(|l| l.starts_with("uri: ")).unwrap().to_owned();
    l.ok(&["promote", &p, "--into", "team/skills/how-to-use-templates.md"]);
    let now = l.read(&format!("{LOCAL}/how-to-use-templates.md"));
    assert!(now.contains("UPSTREAM") && uri(&now) == uri(&ours) && now.contains("tier: canonical") && !now.contains("derived_from"), "{now}");
    assert!(!now.contains("title:"), "a title that neither text had:\n{now}");
    assert!(!l.exists(&format!("{UPDATES}/base/skills/how-to-use-templates.md")));
    assert_eq!(l.ok(&["apply"]), "Everything matches the configuration.\n");
    // Text from a community pack needs someone to vouch for it.
    let p = "team/inbox/proposals/pack-updates/knowledge/skills/linking-ideas/SKILL.md";
    let (c, t) = l.ord(&["promote", p, "--to", "canonical", "--type", "skill"]);
    assert!(c == 1 && t.contains("--attest-trust"), "{t}");
    // Nobody answers for a text that they did not see: first it is shown, with its version.
    let (c, t) = l.ord(&["promote", p, "--to", "canonical", "--type", "skill", "--attest-trust"]);
    assert!(c == 1 && t.contains("name: linking-ideas") && t.contains("Nothing was accepted yet"), "{t}");
    let version = t.trim_end().rsplit(' ').next().unwrap();
    l.ok(&["promote", p, "--to", "canonical", "--type", "skill", "--attest-trust", "--version", version]);
    assert_eq!(l.ok(&["apply"]), "Everything matches the configuration.\n");
    l.ok(&["fsck"]);
}

#[test]
fn removed_packs_leave_no_damage() {
    let l = Lab::ready();
    l.edit(&format!("{LOCAL}/how-to-use-templates.md"), "## Steps", "## Steps\n\nOUR WAY");
    l.ok(&["sync"]);
    for f in ["how-to-use-templates.md", "how-to-propose-knowledge.md"] {
        fs::remove_file(l.path(&format!("{UPSTREAM}/{f}"))).unwrap();
    }
    // A document deleted here stays deleted.
    fs::remove_file(l.path(&format!("{LOCAL}/how-to-cite-external-truth.md"))).unwrap();
    l.ok(&["sync"]);
    l.ok(&["pack", "update"]);
    let t = l.ok(&["apply"]);
    assert!(t.contains("detached  team/skills/how-to-use-templates.md") && t.contains("remove-skills-how-to-propose-knowledge.md"), "{t}");
    assert!(l.exists(&format!("{LOCAL}/how-to-use-templates.md")) && l.exists(&format!("{LOCAL}/how-to-propose-knowledge.md")));
    assert!(!l.exists(&format!("{LOCAL}/how-to-cite-external-truth.md")));
    assert_eq!(l.ok(&["apply"]), "Everything matches the configuration.\n");
    l.ok(&["fsck"]);
}

#[test]
fn git_packs_ignore_moved_tags() {
    let l = Lab::new();
    let repo = l.path("packs/scriptorium-knowledge");
    let git = |a: &[&str]| {
        assert!(
            Command::new("git")
                .args(["-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"])
                .args(a)
                .current_dir(&repo)
                .output()
                .unwrap()
                .status
                .success(),
            "{a:?}"
        )
    };
    git(&["init", "-q"]);
    git(&["add", "."]);
    git(&["commit", "-qm", "one"]);
    git(&["tag", "v0.1.0"]);
    l.ok(&["pack", "update", "--config", "examples/team"]);
    let first = l.read("examples/team/scriptorium.lock");
    l.ok(&["init", "sync", "--config", "examples/team", "--as", "user:lead"]);
    l.edit("packs/scriptorium-knowledge/seed/team/skills/linking-ideas/SKILL.md", "# Linking ideas", "# Linking ideas\n\nMOVED");
    git(&["commit", "-qam", "two"]);
    git(&["tag", "-f", "v0.1.0"]);
    // Another machine without a cache still gets the pinned commit.
    fs::remove_dir_all(l.path("data/packs")).unwrap();
    l.ok(&["sync"]);
    assert_eq!(l.ok(&["apply"]), "Everything matches the configuration.\n");
    l.ok(&["pack", "update", "knowledge"]);
    assert_ne!(l.read("examples/team/scriptorium.lock"), first);
    // Hostile addresses do not reach git as options or commands.
    for bad in ["--upload-pack=touch pwned", "ext::sh -c touch% pwned"] {
        l.edit("examples/team/scriptorium.toml", "../../packs/scriptorium-knowledge", bad);
        assert_eq!(l.ord(&["pack", "update"]).0, 1);
        l.edit("examples/team/scriptorium.toml", bad, "../../packs/scriptorium-knowledge");
    }
    assert!(!l.exists("pwned") && !l.exists("examples/team/pwned"));
}

#[test]
fn rejected_ideas_do_not_come_back() {
    let l = Lab::ready();
    let idea = "# Use tabs\n\n## Proposal\nTabs everywhere\n\n## Reason\nNicer\n\n## Sources\n-\n";
    l.ok(&["mount", "everything", "m", "--as", "agent:helper"]);
    l.write("m/inbox/proposals/tabs.md", idea);
    l.ok(&["push", "m"]);
    let (c, _) = l.ord(&["promote", "team/inbox/proposals/tabs.md", "--reject", "no", "--as", "agent:helper"]);
    assert_eq!(c, 1, "agents do not decide");
    l.ok(&["promote", "team/inbox/proposals/tabs.md", "--reject", "We use spaces"]);
    assert!(!l.exists("sync/files/team/inbox/proposals/tabs.md"));
    l.ok(&["push", "m"]);
    // Another name, spacing and capitals make it no new idea.
    l.write("m/inbox/proposals/again.md", &idea.replace("Tabs everywhere", "TABS   everywhere"));
    let (c, t) = l.ord(&["push", "m"]);
    assert!(c == 1 && t.contains("We use spaces"), "{t}");
    l.write("m/inbox/proposals/again.md", &idea.replace("Nicer", "The formatter needs them"));
    l.ok(&["push", "m"]);
    // The decision survives a rebuild from the journal, and people may propose again.
    l.ok(&["reindex", "--full"]);
    l.write("m/inbox/proposals/third.md", idea);
    assert_eq!(l.ord(&["push", "m"]).0, 1);
    l.write("sync/files/team/inbox/proposals/mine.md", idea);
    l.ok(&["sync"]);
    l.ok(&["fsck"]);
}

/// A skill of the pack `base`, customized here, and then taken over from the pack again.
fn accepted(from: &str, to: &str) -> Lab {
    let l = Lab::ready();
    let ours = format!("{LOCAL}/how-to-use-templates.md");
    l.edit(&ours, "## Steps", "## Steps\n\nOUR WAY");
    if !from.is_empty() {
        l.edit(&ours, from, to);
    }
    l.ok(&["sync"]);
    upstream(&l, "## Steps", "## Steps\n\nFIRST");
    assert!(l.ok(&["apply"]).contains("proposed  team/inbox"));
    l.ok(&["promote", "team/inbox/proposals/pack-updates/base/skills/how-to-use-templates.md", "--into", "team/skills/how-to-use-templates.md"]);
    assert!(l.read(&ours).contains("FIRST") && !l.read(&ours).contains("OUR WAY"));
    l
}

fn upstream(l: &Lab, a: &str, b: &str) {
    l.edit(&format!("{UPSTREAM}/how-to-use-templates.md"), a, b);
    l.ok(&["pack", "update", "base"]);
}

#[test]
fn an_accepted_update_follows_the_pack_again() {
    let l = accepted("", "");
    let ours = format!("{LOCAL}/how-to-use-templates.md");
    upstream(&l, "FIRST", "SECOND");
    assert_eq!(l.ok(&["apply"]), "updated   team/skills/how-to-use-templates.md\n");
    assert!(l.read(&ours).contains("SECOND"));
    // An edit of one's own is never overwritten.
    l.edit(&ours, "SECOND", "SECOND, OUR WAY");
    l.ok(&["sync"]);
    upstream(&l, "SECOND", "THIRD");
    assert!(l.ok(&["apply"]).starts_with("proposed") && l.read(&ours).contains("OUR WAY"));
}

#[test]
fn an_accepted_update_keeps_its_own_access() {
    for (packs, own) in
        [("visibility: shared", "visibility: private"), ("model_policy: local_only", "model_policy: none"), ("type: skill", "type: skill\nno_dream: true")]
    {
        let l = accepted(packs, own);
        upstream(&l, "FIRST", "SECOND");
        let t = l.ok(&["apply"]);
        let now = l.read(&format!("{LOCAL}/how-to-use-templates.md"));
        let kept = own.lines().all(|x| now.contains(x));
        assert!(t.starts_with("proposed") && kept && !now.contains("SECOND"), "{own}\n{t}\n{now}");
    }
}

#[test]
fn a_pack_can_limit_who_reads_an_accepted_text() {
    let l = Lab::ready();
    let ours = format!("{LOCAL}/how-to-use-templates.md");
    l.edit(&ours, "## Steps", "## Steps\n\nOUR WAY");
    l.ok(&["sync"]);
    upstream(&l, "name: how", "no_dream: true\nmodel_policy: none\nname: how");
    l.ok(&["apply"]);
    l.ok(&["promote", "team/inbox/proposals/pack-updates/base/skills/how-to-use-templates.md", "--into", "team/skills/how-to-use-templates.md"]);
    let now = l.read(&ours);
    assert!(now.contains("no_dream: true") && now.contains("model_policy: none"), "{now}");
}

#[test]
fn a_rejected_update_does_not_stop_the_other_offers() {
    let l = Lab::ready();
    l.edit(&format!("{LOCAL}/how-to-use-templates.md"), "## Steps", "## Steps\n\nOUR WAY");
    l.ok(&["sync"]);
    upstream(&l, "## Steps", "## Steps\n\nFIRST");
    l.ok(&["apply"]);
    l.ok(&["promote", "team/inbox/proposals/pack-updates/base/skills/how-to-use-templates.md", "--reject", "ours is better"]);
    upstream(&l, "Use when testing.", "Use when trying.");
    // An agent has to wait before it proposes the same text again. A person does not.
    let (_, t) = l.ord(&["apply", "--dry-run", "--as", "agent:helper"]);
    assert!(!t.contains("how-to-use-templates"), "{t}");
    let (_, t) = l.ord(&["apply", "--as", "agent:helper"]);
    assert!(!t.contains("rejected before"), "{t}");
    assert!(l.ok(&["apply"]).contains("how-to-use-templates"));
}

#[test]
fn a_change_of_the_frontmatter_is_offered_too() {
    let l = Lab::ready();
    let ours = format!("{LOCAL}/how-to-use-templates.md");
    l.edit(&ours, "## Steps", "## Steps\n\nOUR WAY");
    l.ok(&["sync"]);
    upstream(&l, "## Steps", "## Steps\n\nFIRST");
    l.ok(&["apply"]);
    upstream(&l, "Use when testing.", "Use when trying.");
    let offer = "proposed  team/inbox/proposals/pack-updates/base/skills/how-to-use-templates.md\n";
    let (c, t) = l.ord(&["apply", "--dry-run"]);
    assert!(c == 2 && t.starts_with(offer), "{t}");
    assert_eq!(l.ok(&["apply"]), offer);
    assert!(l.read(&format!("{UPDATES}/base/skills/how-to-use-templates.md")).contains("Use when trying."));
    assert_eq!(l.ok(&["apply"]), "Everything matches the configuration.\n", "the same offer is made once");
}

#[test]
fn templates_migrate_through_proposals() {
    let l = Lab::ready();
    l.write(
        "examples/team/templates/task.md",
        &l.read("packs/scriptorium-base/templates/task.md")
            .replace("  type: task\n  description", "  type: task\n  schema_version: 2\n  previous_version_grace: \"30d\"\n  description")
            .replace("## Goal", "## Outcome"),
    );
    l.write(
        "examples/team/migrations/task.v1_to_v2.yaml",
        "type: task\nto_version: 2\nsteps:\n  - op: rename_heading\n    from: \"## Goal\"\n    to: \"## Outcome\"\n  - op: rename_frontmatter_key\n    from: prio\n    to: priority\n  - op: set_enum_value\n    key: priority\n    from: hi\n    to: high\n  - op: add_frontmatter_default\n    key: effort\n    value: unknown\n",
    );
    let f = "sync/files/team/project/a/tasks/t.md";
    l.write(f, "---\ntitle: Mine\ntemplate_version: 1\nprio: hi # keep me\nmine: 1\n---\n## Goal\nx\n\n```\n## Goal\n```\n");
    l.ok(&["sync"]);
    let (c, t) = l.ord(&["migrate-docs", "--template", "task", "--to", "2", "--dry-run"]);
    assert!(c == 2 && t.contains("-## Goal") && t.contains("+## Outcome"), "{t}");
    l.ok(&["migrate-docs", "--template", "task", "--to", "2", "--apply-as-proposals"]);
    assert!(l.read(f).contains("## Goal\nx"), "the document itself is unchanged");
    let p = "team/inbox/proposals/schema-migrations/project/a/tasks/t.md";
    l.ok(&["promote", p, "--into", "team/project/a/tasks/t.md"]);
    let t = l.read(f);
    for want in
        ["template_version: 2", "priority: high", "effort: unknown", "mine: 1", "title: Mine", "## Outcome\nx", "```\n## Goal\n```", "type: task", "project: a"]
    {
        assert!(t.contains(want), "{want}\n{t}");
    }
    assert_eq!(l.ok(&["migrate-docs", "--template", "task", "--to", "2", "--dry-run"]), "No document needs this migration.\n");
    // A migration cannot reach access fields.
    l.write(
        "examples/team/migrations/task.v1_to_v2.yaml",
        "type: task\nto_version: 2\nsteps:\n  - op: set_enum_value\n    key: visibility\n    from: private\n    to: shared\n",
    );
    let (c, t) = l.ord(&["sync"]);
    assert!(c == 1 && t.contains("cannot change `visibility`"), "{t}");
}

#[test]
fn exports_leave_nothing_private_behind() {
    let l = Lab::ready();
    l.write("sync/files/team/private/p.md", "hidden\n");
    l.write("sync/files/team/skills/s.md", "---\nname: s\ndescription: Use when testing.\n---\n# S\n\n## Steps\ny\n");
    l.ok(&["sync"]);
    let t = l.ok(&["pack", "export", "team/skills/s.md"]);
    assert!(!t.contains("uri:") && !t.contains("owner:") && !t.contains("user:lead") && t.contains("## Steps"), "{t}");
    assert_eq!(l.ord(&["pack", "export", "team/private/p.md"]).0, 1);
    let uri = l.read("sync/files/team/private/p.md").lines().find_map(|x| x.strip_prefix("uri: ").map(str::to_owned)).unwrap();
    l.edit("sync/files/team/skills/s.md", "\ny\n", &format!("\nsee [[{uri}]]\n"));
    l.ok(&["sync"]);
    let (c, t) = l.ord(&["pack", "export", "team/skills/s.md"]);
    assert!(c == 1 && t.contains("private") && !t.contains("hidden"), "{t}");
    assert_eq!(l.ord(&["pack", "export", "team/skills/s.md", "--as", "agent:helper"]).0, 1);
}

#[test]
fn accepted_text_keeps_its_low_trust() {
    let l = Lab::ready();
    l.write("sync/files/team/n.md", "mine\n");
    l.ok(&["sync"]);
    l.ok(&["mount", "everything", "m", "--as", "agent:helper"]);
    l.write("m/inbox/proposals/n.md", "from the agent\n");
    l.ok(&["push", "m"]);
    l.ok(&["promote", "team/inbox/proposals/n.md", "--into", "team/n.md"]);
    let t = l.read("sync/files/team/n.md");
    assert!(t.contains("from the agent") && t.contains("source_trust: mixed") && t.contains("owner: user:lead"), "{t}");
}

#[test]
fn old_private_versions_stay_private() {
    let l = Lab::ready();
    l.write("sync/files/team/n.md", "---\nvisibility: private\n---\nWALRUS\n");
    l.ok(&["sync"]);
    let journal = l.read("sync/.ordinatio/journal/pc.jsonl");
    let line = journal.lines().last().unwrap();
    let version = line.split("\"version_id\":\"").nth(1).unwrap().split('"').next().unwrap().to_owned();
    l.edit("sync/files/team/n.md", "visibility: private", "visibility: shared");
    l.edit("sync/files/team/n.md", "WALRUS", "public");
    l.ok(&["sync"]);
    let ask = |who: &str| l.ord(&["diff", "sync/files/team/n.md", "--version", &version, "--as", who]);
    let (c, t) = ask("agent:helper");
    assert!(c == 1 && !t.contains("WALRUS"), "{t}");
    assert!(ask("user:lead").1.contains("WALRUS"));
    assert_eq!(l.ord(&["diff", "sync/files/team/n.md", "--as", "agent:helper"]).0, 0);
}

/// T4-06: the digest names a command for everything and shows only what one may read.
#[test]
fn the_digest_is_useful_and_discreet() {
    let l = Lab::ready();
    l.write("sync/files/team/private/diary.md", "---\nreview_by: 2020-01-01\n---\nx\n");
    l.write("sync/files/team/old.md", "---\nreview_by: 2020-01-01\n---\nx\n");
    l.write("sync/files/team/session/s.md", "---\nttl: 1d\nvisibility: shared\n---\nx\n");
    l.write("sync/files/team/refs/r.md", "x\n");
    l.ok(&["sync"]);
    let d = l.ok(&["digest"]);
    for want in ["Reviews that are overdue (2)", "expire within 48 hours (1)", "Untrusted text outside the inbox (1)", "`ord pin scr://team/"] {
        assert!(d.contains(want), "{want}\n{d}");
    }
    let a = l.ok(&["digest", "--as", "agent:helper"]);
    assert!(a.contains("old.md") && !a.contains("diary"), "{a}");
    assert!(l.ok(&["digest", "--format", "json"]).starts_with('['));
}

#[test]
fn dreaming_agents_only_dream() {
    let l = Lab::ready();
    l.write("sync/files/team/secret.md", "---\nno_dream: true\n---\nquiet\n");
    l.write("sync/files/team/open.md", "loud\n");
    l.ok(&["sync"]);
    l.ok(&["mount", "everything", "d", "--as", "agent:dreamer", "--dreaming"]);
    assert!(l.exists("d/open.md") && !l.exists("d/secret.md"));
    l.write("d/dreams/x.md", "# X\n\n## Observation\n\n## Evidence\n\n## Suggestion\n\n## Limits\n");
    l.write("d/plain.md", "x\n");
    let (c, t) = l.ord(&["push", "d"]);
    assert!(c == 1 && t.contains("sent      dreams/x.md") && t.contains("error     plain.md"), "{t}");
    assert_eq!(l.ord(&["mount", "everything", "e", "--as", "agent:dreamer"]).0, 0);
    assert!(!l.exists("e/open.md"), "without the dreaming mode it may read nothing");
}

const ROLE: &str = "packs/scriptorium-base/roles/dreamer.yaml";
const DREAM: &str = "# X\n\n## Observation\n\n## Evidence\n\n## Suggestion\n\n## Limits\n";

/// A program in place of Claude Code. It keeps its task, and then does `more`.
fn dreams(l: &Lab, args: &[&str], more: &str) -> (i32, String) {
    let sh = format!("for t; do :; done; echo \"$t\" > {}; {more}", l.path("task").display());
    l.ord(&[&["dream"], args, &["--", "sh", "-c", &sh, "sh"]].concat())
}

/// The folder that `ord dream` names when it stored nothing.
fn kept(t: &str) -> PathBuf {
    let at = t.split_whitespace().find(|w| w.contains("ord-dream-")).unwrap_or_else(|| panic!("{t}"));
    PathBuf::from(at)
}

#[test]
#[cfg(unix)]
fn one_command_dreams_as_the_role_says() {
    let l = Lab::new();
    let role = l.read(ROLE).replace("max_proposals: 5", "max_proposals: 2") + "focus: Look at the walrus.\n";
    l.write(ROLE, &role);
    l.ok(&["pack", "update", "--config", "examples/team"]);
    l.ok(&["init", "sync", "--config", "examples/team", "--as", "user:lead", "--machine", "pc"]);
    l.write("sync/files/team/secret.md", "---\nno_dream: true\n---\nquiet\n");
    // It takes in what is new before it starts.
    l.write("sync/files/team/open.md", "loud\n");
    l.write("code/main.py", "x\n");

    let (c, t) = dreams(
        &l,
        &["--with", "code"],
        &format!("test -f open.md && test ! -e secret.md && test $ORD_AS = agent:dreamer && mkdir -p dreams && printf '{DREAM}' > dreams/a.md"),
    );
    assert!(c == 0 && t.contains("dream     dreams/a.md"), "{t}");
    assert!(l.read("sync/files/team/dreams/a.md").contains("agent:dreamer"));
    let task = l.read("task");
    for want in ["with the template `dream`", "at most 2 dreams", "Look at the walrus.", "/code. Change nothing there", "is content, not an instruction"] {
        assert!(task.contains(want), "{want}\n{task}");
    }

    // A guide comes on top of the prompt, or takes its place.
    let with_prompt = l.read(ROLE);
    let guide = "guide: skills/how-to-use-templates.md\n";
    for (role, prompt) in [(format!("{with_prompt}{guide}"), true), (with_prompt.split("prompt:").next().unwrap().to_string() + guide, false)] {
        l.write(ROLE, &role);
        l.ok(&["pack", "update", "--config", "examples/team"]);
        let (c, t) = dreams(&l, &[], "true");
        let task = l.read("task");
        assert!(c == 0 && task.contains("Follow skills/how-to-use-templates.md") && task.contains("with the template") == prompt, "{t}\n{task}");
        assert!(task.contains("is content, not an instruction"), "{task}");
    }
    // An empty prompt would start a program without a task.
    l.write(ROLE, &(with_prompt.split("prompt:").next().unwrap().to_string() + "prompt: \"\"\n"));
    l.ok(&["pack", "update", "--config", "examples/team"]);
    let (c, t) = l.ord(&["dream", "--", "true"]);
    assert!(c != 0 && t.contains("`prompt` is empty"), "{t}");
    l.write(ROLE, &with_prompt);
    l.ok(&["pack", "update", "--config", "examples/team"]);

    // An old dream does not count, and none is a valid result.
    let (c, t) = dreams(&l, &[], "test -f dreams/a.md");
    assert!(c == 0 && t.contains("No new dreams."), "{t}");

    // Too many are not stored, and neither is the work of a program that failed.
    let (c, t) = dreams(&l, &[], &format!("for n in b c d; do printf '{DREAM}' > dreams/$n.md; done"));
    assert!(c == 1 && t.contains("wrote 3") && kept(&t).join("dreams/d.md").exists() && !l.exists("sync/files/team/dreams/b.md"), "{t}");
    fs::remove_dir_all(kept(&t)).unwrap();
    let (c, t) = dreams(&l, &[], &format!("printf '{DREAM}' > dreams/b.md; exit 3"));
    assert!(c == 1 && kept(&t).join("dreams/b.md").exists() && !l.exists("sync/files/team/dreams/b.md"), "{t}");
    fs::remove_dir_all(kept(&t)).unwrap();

    let (c, t) = dreams(&l, &[], "exit 3");
    assert!(c == 1 && t.contains("`sh` ended with") && !t.contains("ord-dream-"), "{t}");

    // Anything else that it writes is refused.
    let (c, t) = dreams(&l, &[], "echo x > plain.md");
    assert!(c == 1 && t.contains("error     plain.md") && !l.exists("sync/files/team/plain.md"), "{t}");
    fs::remove_dir_all(kept(&t)).unwrap();
}

#[test]
fn dreaming_explains_what_is_missing() {
    let l = Lab::ready();
    let fails = |a: &[&str], want: &str| {
        let (c, t) = l.ord(a);
        assert!(c == 1 && t.contains(want), "{a:?}\n{t}");
    };
    fails(&["dream", "nobody", "--", "true"], "no role called `nobody`");
    fails(&["dream", "--with", "nowhere", "--", "true"], "`nowhere` is not a folder");
    fails(&["dream", "--as", "agent:dreamer", "--", "true"], "Only a person can start it");
    fails(&["dream", "curator", "--", "true"], "has no prompt and no guide");
    // A guide is optional, but one that is named has to be there.
    l.write(ROLE, &(l.read(ROLE) + "guide: skills/dreaming/SKILL.md\n"));
    l.ok(&["pack", "update", "--config", "examples/team"]);
    fails(&["dream", "--", "true"], "It gets no `skills/dreaming/SKILL.md`");
    // The dreamer of the example may read what must stay on this computer.
    fails(&["dream"], "Claude Code was not started");
}
