//! Canonical `scr://<domain>/<type>/<ulid>` addresses and alias resolution (FR-01).

use crate::json::{Json, JsonCodec, JsonError};
use std::fmt;

const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// A 128-bit ULID. Creation takes time and randomness as arguments, so it stays pure.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ulid(u128);

impl Ulid {
    pub const fn from_parts(unix_ms: u64, random: u128) -> Self {
        Self((((unix_ms & 0xFFFF_FFFF_FFFF) as u128) << 80) | (random & ((1 << 80) - 1)))
    }

    /// Accepts only the canonical form: 26 uppercase Crockford Base32 characters.
    /// When the identifier was made, in milliseconds.
    pub const fn unix_ms(self) -> u64 {
        (self.0 >> 80) as u64
    }
    pub fn parse(s: &str) -> Option<Self> {
        if s.len() != 26 || s.as_bytes()[0] > b'7' {
            return None;
        }
        s.bytes()
            .try_fold(0u128, |acc, b| {
                let v = CROCKFORD.iter().position(|&c| c == b)?;
                Some((acc << 5) | v as u128)
            })
            .map(Self)
    }
}

impl fmt::Display for Ulid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        (0..26).rev().try_for_each(|i| {
            let c = CROCKFORD[(self.0 >> (i * 5)) as usize & 31];
            fmt::Write::write_char(f, c as char)
        })
    }
}

/// Lowercase ASCII slug: starts with a letter or digit, then letters, digits, `-` or `_`.
pub fn is_slug(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=64).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'-' | b'_'))
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Uri {
    domain: String,
    doc_type: String,
    ulid: Ulid,
}

impl Uri {
    pub fn new(domain: &str, doc_type: &str, ulid: Ulid) -> Option<Self> {
        (is_slug(domain) && is_slug(doc_type)).then(|| Self { domain: domain.to_owned(), doc_type: doc_type.to_owned(), ulid })
    }

    pub fn parse(s: &str) -> Option<Self> {
        let mut it = s.strip_prefix("scr://")?.split('/');
        let (d, t, u) = (it.next()?, it.next()?, it.next()?);
        if it.next().is_some() {
            return None;
        }
        Self::new(d, t, Ulid::parse(u)?)
    }

    pub fn domain(&self) -> &str {
        &self.domain
    }
    pub fn doc_type(&self) -> &str {
        &self.doc_type
    }
    pub fn ulid(&self) -> Ulid {
        self.ulid
    }

    /// The address after an in-place domain move or type change: same ULID (T1-02).
    pub fn relocated(&self, domain: &str, doc_type: &str) -> Option<Self> {
        Self::new(domain, doc_type, self.ulid)
    }
}

impl fmt::Display for Uri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "scr://{}/{}/{}", self.domain, self.doc_type, self.ulid)
    }
}

impl JsonCodec for Uri {
    fn to_json(&self) -> Json {
        Json::Str(self.to_string())
    }
    fn from_json(j: &Json) -> Result<Self, JsonError> {
        j.as_str().and_then(Self::parse).ok_or_else(|| JsonError("expected a scr://<domain>/<type>/<ulid> URI".into()))
    }
}

/// Longest alias chain that is followed before giving up.
pub const MAX_ALIAS_HOPS: usize = 4;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AliasError {
    Cycle,
    TooManyHops,
}

/// Follows aliases from `start`; `next` returns the canonical target of an alias.
pub fn resolve_alias(start: &Uri, next: impl Fn(&Uri) -> Option<Uri>) -> Result<Uri, AliasError> {
    let mut seen = vec![start.clone()];
    loop {
        let cur = &seen[seen.len() - 1];
        let Some(n) = next(cur) else {
            return Ok(cur.clone());
        };
        if seen.contains(&n) {
            return Err(AliasError::Cycle);
        }
        if seen.len() > MAX_ALIAS_HOPS {
            return Err(AliasError::TooManyHops);
        }
        seen.push(n);
    }
}
