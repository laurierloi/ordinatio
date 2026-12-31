//! Blocks secrets and personal numbers before anything is stored (FR-31, T2-03).

use ordinatio_core::ErrorPayload;
use ordinatio_core::json::Json;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub kind: &'static str,
    /// One-based position in the scanned text.
    pub line: usize,
    pub column: usize,
    /// Characters to remove. The secret itself is never repeated.
    pub length: usize,
}

impl Finding {
    pub fn payload(path: &str, findings: &[Finding]) -> ErrorPayload {
        let list: Vec<String> = findings.iter().map(|f| format!("{} at line {}, column {}", f.kind, f.line, f.column)).collect();
        ErrorPayload::new(
            "SecretDetected",
            format!("`{path}` was not saved because it seems to contain a secret or personal number."),
            format!("Found: {}. Saved versions are permanent, so secrets must never be stored.", list.join("; ")),
            "Remove the text at each position, keep the secret in a password manager, and save again. If it was a real key, revoke it",
        )
        .with_details(Json::Arr(
            findings
                .iter()
                .map(|f| {
                    Json::Obj(vec![
                        ("kind".into(), Json::Str(f.kind.into())),
                        ("line".into(), Json::Int(f.line as i64)),
                        ("column".into(), Json::Int(f.column as i64)),
                        ("length".into(), Json::Int(f.length as i64)),
                    ])
                })
                .collect(),
        ))
    }
}

fn token(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

struct Prefix {
    kind: &'static str,
    prefix: &'static str,
    min: usize,
    chars: fn(u8) -> bool,
}

const fn p(kind: &'static str, prefix: &'static str, min: usize, chars: fn(u8) -> bool) -> Prefix {
    Prefix { kind, prefix, min, chars }
}

fn upper(b: u8) -> bool {
    b.is_ascii_uppercase() || b.is_ascii_digit()
}
fn alnum(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

/// Known token formats: prefix, then at least `min` characters of the given class.
const PREFIXES: &[Prefix] = &[
    p("AWS access key", "AKIA", 16, upper),
    p("AWS access key", "ASIA", 16, upper),
    p("GitHub token", "ghp_", 36, alnum),
    p("GitHub token", "gho_", 36, alnum),
    p("GitHub token", "ghu_", 36, alnum),
    p("GitHub token", "ghs_", 36, alnum),
    p("GitHub token", "ghr_", 36, alnum),
    p("GitHub token", "github_pat_", 40, token),
    p("GitLab token", "glpat-", 20, token),
    p("Anthropic API key", "sk-ant-", 20, token),
    p("OpenAI API key", "sk-proj-", 20, token),
    p("API key", "sk-", 32, alnum),
    p("Slack token", "xoxb-", 20, token),
    p("Slack token", "xoxp-", 20, token),
    p("Slack token", "xoxa-", 20, token),
    p("Slack token", "xoxr-", 20, token),
    p("Slack token", "xoxs-", 20, token),
    p("Slack token", "xapp-", 20, token),
    p("Google API key", "AIza", 35, token),
    p("Stripe key", "sk_live_", 16, alnum),
    p("Stripe key", "rk_live_", 16, alnum),
    p("npm token", "npm_", 36, alnum),
    p("PyPI token", "pypi-", 40, token),
    p("Hugging Face token", "hf_", 30, alnum),
    p("SendGrid key", "SG.", 40, |b| token(b) || b == b'.'),
];

const SECRET_NAMES: &[&str] =
    &["SECRET", "TOKEN", "PASSWORD", "PASSWD", "PASSPHRASE", "API_KEY", "APIKEY", "PRIVATE_KEY", "ACCESS_KEY", "ENCRYPTION_KEY", "CREDENTIALS", "DATABASE_URL"];

/// Returns every finding, in text order. Overlapping findings are reported once, as one that covers
/// all. An agent may have written the text, so the time must not grow faster than its length, also
/// in one long line.
pub fn scan_secrets(text: &str) -> Vec<Finding> {
    scan(text, false)
}

/// With `known`, only formats that chance does not produce count. They are chosen before overlaps
/// become one finding, so that nothing next to a key can hide it.
fn scan(text: &str, known: bool) -> Vec<Finding> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let mut hits: Vec<(usize, usize, &'static str)> = Vec::new();
        private_key(line, &mut hits);
        prefixed(line, &mut hits);
        jwt(line, &mut hits);
        assignment(line, &mut hits);
        url_password(line, &mut hits);
        numbers(line, &mut hits);
        if known {
            hits.retain(|(_, _, kind)| matches!(*kind, "private key" | "signed token (JWT)") || PREFIXES.iter().any(|p| p.kind == *kind));
        }
        hits.sort();
        let (mut end, mut column) = (0, 1);
        for (a, b, kind) in hits {
            if a >= end {
                column += line[end..a].chars().count();
                let length = line[a..b].chars().count();
                out.push(Finding { kind, line: n + 1, column, length });
                column += length;
                end = b;
            } else if b > end
                && let Some(last) = out.last_mut()
            {
                let more = line[end..b].chars().count();
                last.length += more;
                column += more;
                end = b;
            }
        }
    }
    out
}

/// `scan_secrets` for the bytes of a file, which may not be UTF-8. Nobody can tell from them how a
/// program will read them, so every way counts. With `text`, the name of the file says that it is
/// one. In other files, only formats that chance does not produce count.
pub fn scan_secret_bytes(b: &[u8], text: bool) -> Vec<Finding> {
    let lossy = String::from_utf8_lossy(b);
    let utf_8 = matches!(lossy, std::borrow::Cow::Borrowed(_));
    if utf_8 && !b.contains(&0) {
        return scan_secrets(&lossy);
    }
    let text = text || utf_8;
    let mut found = scan(&lossy, !text && b.iter().any(|c| *c < 9));
    let wide = |f: fn([u8; 2]) -> u16| {
        let units = b.as_chunks::<2>().0.iter().map(|p| f(*p));
        scan_secrets(&char::decode_utf16(units).map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER)).collect::<String>())
    };
    if found.is_empty() && (text || is_marked_utf_16(b)) {
        found = wide(u16::from_le_bytes);
        if found.is_empty() {
            found = wide(u16::from_be_bytes);
        }
        // Also where the pairs do not start at an even place.
        if found.is_empty() {
            found = scan_secrets(&lossy.replace('\0', ""));
        }
    } else if found.is_empty() && b.contains(&0) {
        // The known formats have only letters that UTF-16 writes with a NUL.
        found = scan(&lossy.replace('\0', ""), true);
    }
    found
}

/// Whether a file starts with the two bytes with which programs mark UTF-16. They are never UTF-8.
pub fn is_marked_utf_16(b: &[u8]) -> bool {
    matches!(b, [0xFF, 0xFE, ..] | [0xFE, 0xFF, ..])
}

type Hits = Vec<(usize, usize, &'static str)>;

fn private_key(line: &str, hits: &mut Hits) {
    if let Some(a) = line.find("-----BEGIN ") {
        let rest = &line[a + 11..];
        if let Some(e) = rest.find("-----")
            && rest[..e].contains("PRIVATE KEY")
        {
            hits.push((a, a + 11 + e + 5, "private key"));
        }
    }
}

fn run(b: &[u8], from: usize, f: fn(u8) -> bool) -> usize {
    b[from..].iter().take_while(|&&c| f(c)).count()
}

fn prefixed(line: &str, hits: &mut Hits) {
    let b = line.as_bytes();
    for p in PREFIXES {
        // Where the last run ends, and the last finding. A run can have the prefix in it many times.
        let (mut end, mut found) = (0, 0);
        for (a, _) in line.match_indices(p.prefix) {
            if a < found || a > 0 && alnum(b[a - 1]) {
                continue;
            }
            let start = a + p.prefix.len();
            if start >= end {
                end = start + run(b, start, p.chars);
            }
            if end - start >= p.min && !is_placeholder(&line[start..end]) {
                hits.push((a, end, p.kind));
                found = end;
            }
        }
    }
}

fn jwt(line: &str, hits: &mut Hits) {
    let b = line.as_bytes();
    for (a, _) in line.match_indices("eyJ") {
        if a > 0 && token(b[a - 1]) {
            continue;
        }
        let h = run(b, a, token);
        let mid = a + h + 1;
        if b.get(a + h) != Some(&b'.') || !line[mid..].starts_with("eyJ") {
            continue;
        }
        let m = run(b, mid, token);
        if b.get(mid + m) == Some(&b'.') {
            let s = run(b, mid + m + 1, token);
            if s >= 16 {
                hits.push((a, mid + m + 1 + s, "signed token (JWT)"));
            }
        }
    }
}

/// `NAME=value` and `name: value`, where the name says it is a secret.
fn assignment(line: &str, hits: &mut Hits) {
    let b = line.as_bytes();
    // Where the last value without quotes ends. It can have many names in it.
    let mut end = 0;
    // The next digit and the next letter, which many values can share too.
    let (mut digit, mut letter) = (0, 0);
    let next = |at: &mut usize, from: usize, f: fn(&u8) -> bool| {
        if *at < from {
            *at = b[from..].iter().position(f).map_or(b.len(), |n| from + n);
        }
        *at
    };
    for (i, &c) in b.iter().enumerate() {
        if c != b'=' && c != b':' {
            continue;
        }
        let before = line[..i].trim_end_matches([' ', '"', '\'']);
        let name_len = before.bytes().rev().take_while(|&x| token(x)).count();
        let name = before[before.len() - name_len..].to_ascii_uppercase().replace('-', "_");
        let hit = SECRET_NAMES.iter().any(|s| name == *s || name.ends_with(&format!("_{s}")));
        if !hit {
            continue;
        }
        let mut v = i + 1 + run(b, i + 1, |x| x == b' ');
        // `password: hunter2` in prose needs a stricter test than `PASSWORD=...`.
        let spaced = c == b':' || v > i + 1;
        let quoted = matches!(b.get(v), Some(b'"' | b'\''));
        let value = if quoted {
            let q = b[v];
            v += 1;
            let n = b[v..].iter().position(|&x| x == q).unwrap_or(b.len() - v);
            &line[v..v + n]
        } else {
            if v >= end {
                end = line[v..].find([' ', '\t', ',', ';', '`', ')']).map_or(b.len(), |n| v + n);
            }
            &line[v..end]
        };
        let stop = v + value.len();
        let mixed = next(&mut digit, v, u8::is_ascii_digit) < stop && next(&mut letter, v, u8::is_ascii_alphabetic) < stop;
        let strong = value.len() >= 8 && (!spaced || mixed);
        if strong && !is_placeholder(value) {
            hits.push((v, stop, "secret value"));
        }
    }
}

/// `scheme://user:password@host`
fn url_password(line: &str, hits: &mut Hits) {
    for (a, _) in line.match_indices("://") {
        let rest = &line[a + 3..];
        let end = rest.find(['/', ' ', '"', '\'', ')', '>', '`']).unwrap_or(rest.len());
        let Some(at) = rest[..end].rfind('@') else {
            continue;
        };
        let Some(colon) = rest[..at].find(':') else {
            continue;
        };
        let pw = &rest[colon + 1..at];
        if pw.len() >= 3 && !is_placeholder(pw) {
            hits.push((a + 3 + colon + 1, a + 3 + at, "password in a link"));
        }
    }
}

/// Many long values can share one end, so only the beginning is searched for the words. A value of
/// one repeated character is read to its end, which is before the next name or prefix.
fn is_placeholder(v: &str) -> bool {
    let first = v.chars().next().map(|c| c.to_ascii_lowercase());
    let l = v[..v.floor_char_boundary(256)].to_ascii_lowercase();
    v.starts_with(['$', '<', '{', '%', '*', '['])
        || v.chars().all(|c| Some(c.to_ascii_lowercase()) == first)
        || ["example", "changeme", "change-me", "change_me", "placeholder", "redacted", "xxxx", "your-", "your_", "..."].iter().any(|p| l.contains(p))
        || matches!(l.as_str(), "password" | "secret" | "token" | "pass" | "pwd")
}

fn luhn(d: &[u8]) -> bool {
    let sum: u32 = d
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &x)| {
            let x = u32::from(x) * (1 + i as u32 % 2);
            x / 10 + x % 10
        })
        .sum();
    sum.is_multiple_of(10)
}

/// Payment card numbers, and US or Canadian social numbers written with separators.
fn numbers(line: &str, hits: &mut Hits) {
    let b = line.as_bytes();
    let names_sin = line.contains("SIN");
    let mut i = 0;
    while i < b.len() {
        let inside = i > 0 && (alnum(b[i - 1]) || matches!(b[i - 1], b'.' | b'-' | b'_' | b'/'));
        if !b[i].is_ascii_digit() || inside {
            i += 1;
            continue;
        }
        let start = i;
        let mut digits = Vec::new();
        let mut groups = vec![0usize];
        let mut sep = None;
        while i < b.len() {
            if b[i].is_ascii_digit() {
                digits.push(b[i] - b'0');
                if let Some(g) = groups.last_mut() {
                    *g += 1;
                }
            } else if (b[i] == b' ' || b[i] == b'-') && sep.is_none_or(|s| s == b[i]) && b.get(i + 1).is_some_and(u8::is_ascii_digit) {
                sep = Some(b[i]);
                groups.push(0);
            } else {
                break;
            }
            i += 1;
        }
        if b.get(i).is_some_and(|&c| alnum(c) || c == b'_' || c == b'-') {
            continue;
        }
        let two = digits[0] * 10 + digits.get(1).copied().unwrap_or(0);
        let shape = matches!(groups[..], [13..=19] | [4, 4, 4, 4] | [4, 6, 5]);
        let network = matches!((two, digits.len()), (34 | 37, 15) | (40..=49, 13 | 16 | 19) | (22..=27 | 51..=55, 16) | (60 | 64 | 65, 16));
        let uniform = digits.iter().all(|d| *d == digits[0]);
        if shape && network && !uniform && luhn(&digits) {
            hits.push((start, i, "payment card number"));
        } else if groups[..] == [3, 2, 4] && sep == Some(b'-') {
            let n = |r: std::ops::Range<usize>| digits[r].iter().fold(0u32, |a, &d| a * 10 + u32::from(d));
            let (area, group, serial) = (n(0..3), n(3..5), n(5..9));
            if area != 0 && area != 666 && area < 900 && group != 0 && serial != 0 {
                hits.push((start, i, "US social security number"));
            }
        } else if groups[..] == [3, 3, 3] && (sep == Some(b'-') || names_sin) && digits[0] != 0 && digits[0] != 8 && luhn(&digits) {
            hits.push((start, i, "Canadian social insurance number"));
        }
    }
}
