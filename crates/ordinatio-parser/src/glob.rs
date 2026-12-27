//! Path globs and the configured rules that use them.

use ordinatio_core::{ModelPolicy, SourceTrust, Tier, Visibility};

/// Matches `*` and `?` within one path segment, and `**` across segments.
pub fn glob_match(glob: &str, path: &str) -> bool {
    let g: Vec<&str> = glob.split('/').collect();
    let p: Vec<&str> = path.split('/').collect();
    // reach[j]: the globs so far match exactly the first j path segments.
    let mut reach = vec![false; p.len() + 1];
    reach[0] = true;
    for (gi, seg) in g.iter().enumerate() {
        let mut next = vec![false; p.len() + 1];
        if *seg == "**" {
            let mut on = false;
            for j in 0..=p.len() {
                on |= reach[j];
                next[j] = on;
            }
            if gi + 1 == g.len() && gi > 0 {
                // A trailing `**` covers what is inside a folder, not the folder itself.
                for j in (0..=p.len()).rev() {
                    next[j] = j > 0 && next[j - 1];
                }
            }
        } else {
            for j in 0..p.len() {
                next[j + 1] = reach[j] && segment_match(seg, p[j]);
            }
        }
        reach = next;
    }
    reach[p.len()]
}

fn segment_match(g: &str, s: &str) -> bool {
    let (g, s): (Vec<char>, Vec<char>) = (g.chars().collect(), s.chars().collect());
    let (mut i, mut j, mut star) = (0, 0, None);
    while j < s.len() {
        if g.get(i) == Some(&'*') {
            star = Some((i, j));
            i += 1;
        } else if g.get(i).is_some_and(|&c| c == '?' || c == s[j]) {
            i += 1;
            j += 1;
        } else if let Some((si, sj)) = star {
            i = si + 1;
            j = sj + 1;
            star = Some((si, sj + 1));
        } else {
            return false;
        }
    }
    g[i..].iter().all(|&c| c == '*')
}

/// One `[[path_rules]]` entry from `scriptorium.toml`.
#[derive(Clone, Debug, Default)]
pub struct PathRule {
    pub glob: String,
    pub doc_type: Option<String>,
    pub tier: Option<Tier>,
    pub visibility: Option<Visibility>,
    pub source_trust: Option<SourceTrust>,
    pub model_policy: Option<ModelPolicy>,
    pub ttl_days: Option<u32>,
}

impl PathRule {
    /// The matching rule with the longest literal prefix. Ties go to the rule with
    /// more literal text, then to the later one, which comes from a later pack.
    pub fn best<'a>(rules: &'a [PathRule], path: &str) -> Option<&'a PathRule> {
        let wild = |c: &char| matches!(c, '*' | '?');
        rules.iter().filter(|r| glob_match(&r.glob, path)).max_by_key(|r| {
            let prefix = r.glob.chars().take_while(|c| !wild(c)).count();
            (prefix, r.glob.chars().filter(|c| !wild(c)).count())
        })
    }
}
