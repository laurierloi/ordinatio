//! Unicode NFC normalization (UAX #15), table-driven.

use crate::nfc_tables::{CCC, COMP, DECOMP};

const S_BASE: u32 = 0xAC00;
const L_BASE: u32 = 0x1100;
const V_BASE: u32 = 0x1161;
const T_BASE: u32 = 0x11A7;
const L_COUNT: u32 = 19;
const V_COUNT: u32 = 21;
const T_COUNT: u32 = 28;
const S_COUNT: u32 = L_COUNT * V_COUNT * T_COUNT;

fn ccc(c: char) -> u8 {
    CCC.binary_search_by_key(&(c as u32), |e| e.0).map(|i| CCC[i].1).unwrap_or(0)
}

fn push_decomposed(c: u32, out: &mut Vec<char>) {
    if (S_BASE..S_BASE + S_COUNT).contains(&c) {
        let s = c - S_BASE;
        out.extend(char::from_u32(L_BASE + s / (V_COUNT * T_COUNT)));
        out.extend(char::from_u32(V_BASE + (s % (V_COUNT * T_COUNT)) / T_COUNT));
        if !s.is_multiple_of(T_COUNT) {
            out.extend(char::from_u32(T_BASE + s % T_COUNT));
        }
    } else if let Ok(i) = DECOMP.binary_search_by_key(&c, |e| e.0) {
        let (_, a, b) = DECOMP[i];
        push_decomposed(a, out);
        if b != 0 {
            push_decomposed(b, out);
        }
    } else {
        out.extend(char::from_u32(c));
    }
}

fn compose(a: char, b: char) -> Option<char> {
    let (a, b) = (a as u32, b as u32);
    if (L_BASE..L_BASE + L_COUNT).contains(&a) && (V_BASE..V_BASE + V_COUNT).contains(&b) {
        return char::from_u32(S_BASE + ((a - L_BASE) * V_COUNT + (b - V_BASE)) * T_COUNT);
    }
    if (S_BASE..S_BASE + S_COUNT).contains(&a) && (a - S_BASE).is_multiple_of(T_COUNT) && (T_BASE + 1..T_BASE + T_COUNT).contains(&b) {
        return char::from_u32(a + (b - T_BASE));
    }
    COMP.binary_search_by_key(&(a, b), |e| (e.0, e.1)).ok().and_then(|i| char::from_u32(COMP[i].2))
}

/// Returns the NFC form of `s`.
pub fn nfc(s: &str) -> String {
    if s.is_ascii() {
        return s.to_owned();
    }
    let mut d = Vec::with_capacity(s.len());
    for c in s.chars() {
        push_decomposed(c as u32, &mut d);
    }
    // Canonical ordering: stable-sort each run of non-starters by class.
    let mut i = 0;
    while i < d.len() {
        if ccc(d[i]) == 0 {
            i += 1;
            continue;
        }
        let start = i;
        while i < d.len() && ccc(d[i]) != 0 {
            i += 1;
        }
        d[start..i].sort_by_key(|&c| ccc(c));
    }
    let mut out: Vec<char> = Vec::with_capacity(d.len());
    let mut starter: Option<usize> = None;
    let mut last_class = 0u8;
    for c in d {
        let class = ccc(c);
        if let Some(si) = starter {
            let adjacent = si + 1 == out.len();
            if (adjacent || (last_class != 0 && last_class < class))
                && let Some(p) = compose(out[si], c)
            {
                out[si] = p;
                continue;
            }
        }
        if class == 0 {
            starter = Some(out.len());
        }
        last_class = class;
        out.push(c);
    }
    out.into_iter().collect()
}

/// Lowercase NFC: the canonical form used for `path` and link-target keys.
pub fn nfc_lower(s: &str) -> String {
    nfc(&nfc(s).to_lowercase())
}
