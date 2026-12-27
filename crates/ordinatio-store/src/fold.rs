//! Turns the journal records of one document into its state.
//!
//! The result depends only on the set of records, not on their order, so every
//! machine reaches the same state once it has the same journals (T4-09).

use crate::journal::{AliasRecord, TombstoneRecord, UpsertRecord};
use ordinatio_core::{TombstoneReason, Visibility};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Folded {
    pub head: Option<UpsertRecord>,
    /// All versions of a live document, oldest first.
    pub versions: Vec<UpsertRecord>,
    /// Concurrent versions that still need a decision.
    pub forks: Vec<UpsertRecord>,
    /// The head's own text names an older access state than the one that applies.
    pub stale_access: bool,
    /// Set when the document ended.
    pub tombstone: Option<TombstoneRecord>,
}

/// Sharing and editing at the same time is no conflict: the edit becomes the text, and
/// the latest decision on access applies to it. So a version that changes only access
/// steps back when another line continues from the text that it was made for.
fn drop_access_leaves(versions: &[UpsertRecord], leaves: &mut Vec<&UpsertRecord>) {
    if leaves.len() < 2 || leaves.iter().all(|v| !v.access_only) {
        return;
    }
    let by_id: HashMap<&str, &UpsertRecord> = versions.iter().map(|v| (v.version_id.as_str(), v)).collect();
    let text_of = |v: &UpsertRecord| {
        let mut at = v.version_id.clone();
        while let Some(UpsertRecord { access_only: true, parent_version_id: Some(p), .. }) = by_id.get(at.as_str()) {
            at.clone_from(p);
        }
        at
    };
    let reaches = |v: &UpsertRecord, target: &str| {
        let (mut seen, mut queue) = (HashSet::new(), vec![v.version_id.as_str()]);
        while let Some(id) = queue.pop() {
            if id == target {
                return true;
            }
            if seen.insert(id)
                && let Some(x) = by_id.get(id)
            {
                queue.extend(x.parent_version_id.iter().chain(&x.merges).map(String::as_str));
            }
        }
        false
    };
    let all = leaves.clone();
    leaves.retain(|v| {
        if !v.access_only {
            return true;
        }
        let text = text_of(v);
        !all.iter().filter(|o| o.version_id != v.version_id && reaches(o, &text)).any(|o| {
            // Of several that only change access, the last one stays.
            let same = o.access_only && text_of(o) == text;
            !same || (o.access_at, o.ts, &o.version_id) > (v.access_at, v.ts, &v.version_id)
        })
    });
}

pub fn fold(mut versions: Vec<UpsertRecord>, tombstones: &[TombstoneRecord]) -> Folded {
    versions.sort_by(|a, b| (a.ts, &a.version_id).cmp(&(b.ts, &b.version_id)));
    // A hard purge erases what it saw, by time, because it may not name versions.
    let purged = tombstones.iter().filter(|t| t.reason == TombstoneReason::HardPurged).map(|t| t.ts).max();
    if let Some(p) = purged {
        versions.retain(|v| v.ts > p);
    }
    let mut dead: HashSet<String> = HashSet::new();
    {
        let by_id: HashMap<&str, &UpsertRecord> = versions.iter().map(|v| (v.version_id.as_str(), v)).collect();
        let mut queue: Vec<&str> = tombstones.iter().filter_map(|t| t.last_version_id.as_deref()).collect();
        while let Some(id) = queue.pop() {
            if dead.insert(id.to_owned())
                && let Some(v) = by_id.get(id)
            {
                queue.extend(v.parent_version_id.as_deref());
                queue.extend(v.merges.iter().map(String::as_str));
            }
        }
    }
    if versions.iter().all(|v| dead.contains(&v.version_id)) {
        let tombstone = tombstones
            .iter()
            .max_by(|a, b| {
                // A purge outranks an expiry; otherwise the first one counts.
                let k = |t: &TombstoneRecord| (t.reason == TombstoneReason::HardPurged, t.keep_stub);
                k(a).cmp(&k(b)).then_with(|| (b.ts, &b.event_id).cmp(&(a.ts, &a.event_id)))
            })
            .cloned();
        return Folded { tombstone, ..Default::default() };
    }
    let used: HashSet<&str> = versions.iter().flat_map(|v| v.parent_version_id.iter().chain(&v.merges)).map(String::as_str).collect();
    let mut leaves: Vec<&UpsertRecord> = versions.iter().filter(|v| !used.contains(v.version_id.as_str()) && !dead.contains(&v.version_id)).collect();
    drop_access_leaves(&versions, &mut leaves);
    // An edit outlives a concurrent deletion, and recovered copies come last.
    leaves.sort_by(|a, b| {
        let k = |v: &UpsertRecord| (v.deleted_at.is_none(), !v.fork, v.ts);
        k(b).cmp(&k(a)).then_with(|| b.version_id.cmp(&a.version_id))
    });
    let mut head = leaves.first().map(|v| (*v).clone());
    // Who may see the document is decided on its own: the latest decision counts, even
    // when a later edit was made without knowing it. Otherwise, an edit from a computer
    // that was offline would undo a revocation. On a tie, the stricter state wins.
    let strict = |v: &UpsertRecord| match v.visibility {
        Visibility::Private => 2,
        Visibility::Scoped => 1,
        Visibility::Shared => 0,
    };
    let decision = versions.iter().max_by(|a, b| {
        let k = |v: &UpsertRecord| (v.access_at, strict(v), std::cmp::Reverse(v.grants.len()));
        k(a).cmp(&k(b)).then_with(|| a.version_id.cmp(&b.version_id))
    });
    let mut stale_access = false;
    if let (Some(h), Some(d)) = (&mut head, decision)
        && d.access_at.is_some()
        && (h.visibility, &h.grants, &h.shares) != (d.visibility, &d.grants, &d.shares)
    {
        h.visibility = d.visibility;
        h.grants.clone_from(&d.grants);
        h.shares.clone_from(&d.shares);
        h.access_at = d.access_at;
        stale_access = true;
    }
    let forks = match &head {
        // Equal content on the same path is not a conflict.
        Some(h) => leaves[1..]
            .iter()
            .filter(|v| v.deleted_at.is_none() && (&v.sha256, &v.path, &v.uri) != (&h.sha256, &h.path, &h.uri))
            .map(|v| (*v).clone())
            .collect(),
        None => Vec::new(),
    };
    Folded { head, versions, forks, stale_access, tombstone: None }
}

/// Applies alias records in time order with one-hop flattening (T1-02).
/// Returns old address to (current address, record).
pub fn fold_aliases(mut records: Vec<AliasRecord>) -> BTreeMap<String, (String, AliasRecord)> {
    records.sort_by(|a, b| (a.ts, &a.event_id).cmp(&(b.ts, &b.event_id)));
    let mut map: BTreeMap<String, (String, AliasRecord)> = BTreeMap::new();
    let mut seen = BTreeSet::new();
    for r in records {
        if !seen.insert(r.event_id.clone()) {
            continue;
        }
        let (old, new) = (r.alias_uri.to_string(), r.canonical_uri.to_string());
        if old == new {
            continue;
        }
        // Moving back to an earlier address makes that address current again.
        map.remove(&new);
        for (target, _) in map.values_mut() {
            if *target == old {
                target.clone_from(&new);
            }
        }
        map.insert(old, (new, r));
    }
    map
}
