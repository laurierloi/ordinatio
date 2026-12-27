//! Minimal JSON value, codec trait and the [`json_struct!`](crate::json_struct) macro.
//!
//! Object keys keep insertion order, so output is deterministic (NFR-05).

use std::collections::BTreeSet;
use std::fmt;

#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JsonError(pub String);

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for JsonError {}

const MAX_DEPTH: usize = 64;

impl Json {
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn parse(s: &str) -> Result<Json, JsonError> {
        let mut p = Parser { s, i: 0 };
        let v = p.value(0)?;
        p.ws();
        if p.i != s.len() {
            return Err(p.err("trailing characters"));
        }
        Ok(v)
    }
}

impl fmt::Display for Json {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Json::Null => f.write_str("null"),
            Json::Bool(b) => write!(f, "{b}"),
            Json::Int(i) => write!(f, "{i}"),
            // `{:?}` always prints a decimal point or exponent, so floats stay floats.
            Json::Float(x) if x.is_finite() => write!(f, "{x:?}"),
            Json::Float(_) => f.write_str("null"),
            Json::Str(s) => write_str(f, s),
            Json::Arr(a) => {
                f.write_str("[")?;
                for (i, v) in a.iter().enumerate() {
                    if i > 0 {
                        f.write_str(",")?;
                    }
                    v.fmt(f)?;
                }
                f.write_str("]")
            }
            Json::Obj(m) => {
                f.write_str("{")?;
                for (i, (k, v)) in m.iter().enumerate() {
                    if i > 0 {
                        f.write_str(",")?;
                    }
                    write_str(f, k)?;
                    f.write_str(":")?;
                    v.fmt(f)?;
                }
                f.write_str("}")
            }
        }
    }
}

fn write_str(f: &mut fmt::Formatter<'_>, s: &str) -> fmt::Result {
    use fmt::Write;
    f.write_char('"')?;
    for c in s.chars() {
        match c {
            '"' => f.write_str("\\\"")?,
            '\\' => f.write_str("\\\\")?,
            '\n' => f.write_str("\\n")?,
            '\r' => f.write_str("\\r")?,
            '\t' => f.write_str("\\t")?,
            c if (c as u32) < 0x20 => write!(f, "\\u{:04x}", c as u32)?,
            c => f.write_char(c)?,
        }
    }
    f.write_char('"')
}

struct Parser<'a> {
    s: &'a str,
    i: usize,
}

impl Parser<'_> {
    fn err(&self, m: &str) -> JsonError {
        JsonError(format!("{m} at byte {}", self.i))
    }
    fn peek(&self) -> Option<u8> {
        self.s.as_bytes().get(self.i).copied()
    }
    fn ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.i += 1;
        }
    }
    fn eat(&mut self, b: u8) -> bool {
        let hit = self.peek() == Some(b);
        self.i += hit as usize;
        hit
    }
    fn value(&mut self, depth: usize) -> Result<Json, JsonError> {
        if depth > MAX_DEPTH {
            return Err(self.err("nesting too deep"));
        }
        self.ws();
        match self.peek() {
            Some(b'"') => Ok(Json::Str(self.string()?)),
            Some(b'[') => {
                self.i += 1;
                let mut a = Vec::new();
                self.ws();
                if self.eat(b']') {
                    return Ok(Json::Arr(a));
                }
                loop {
                    a.push(self.value(depth + 1)?);
                    self.ws();
                    if self.eat(b']') {
                        return Ok(Json::Arr(a));
                    }
                    if !self.eat(b',') {
                        return Err(self.err("expected ',' or ']'"));
                    }
                }
            }
            Some(b'{') => {
                self.i += 1;
                let mut m = Vec::new();
                let mut seen = BTreeSet::new();
                self.ws();
                if self.eat(b'}') {
                    return Ok(Json::Obj(m));
                }
                loop {
                    self.ws();
                    let k = self.string()?;
                    if !seen.insert(k.clone()) {
                        return Err(self.err("duplicate key"));
                    }
                    self.ws();
                    if !self.eat(b':') {
                        return Err(self.err("expected ':'"));
                    }
                    m.push((k, self.value(depth + 1)?));
                    self.ws();
                    if self.eat(b'}') {
                        return Ok(Json::Obj(m));
                    }
                    if !self.eat(b',') {
                        return Err(self.err("expected ',' or '}'"));
                    }
                }
            }
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => {
                for (lit, v) in [("null", Json::Null), ("true", Json::Bool(true)), ("false", Json::Bool(false))] {
                    if self.s.as_bytes()[self.i..].starts_with(lit.as_bytes()) {
                        self.i += lit.len();
                        return Ok(v);
                    }
                }
                Err(self.err("expected a value"))
            }
        }
    }
    fn digits(&mut self) -> usize {
        let start = self.i;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.i += 1;
        }
        self.i - start
    }
    fn number(&mut self) -> Result<Json, JsonError> {
        let start = self.i;
        self.eat(b'-');
        let leading_zero = self.peek() == Some(b'0');
        let n = self.digits();
        if n == 0 || (leading_zero && n > 1) {
            return Err(self.err("invalid number"));
        }
        let mut float = false;
        if self.eat(b'.') {
            float = true;
            if self.digits() == 0 {
                return Err(self.err("invalid number"));
            }
        }
        if self.eat(b'e') || self.eat(b'E') {
            float = true;
            let _ = self.eat(b'+') || self.eat(b'-');
            if self.digits() == 0 {
                return Err(self.err("invalid number"));
            }
        }
        let t = &self.s[start..self.i];
        if !float && let Ok(i) = t.parse() {
            return Ok(Json::Int(i));
        }
        match t.parse::<f64>() {
            Ok(x) if x.is_finite() => Ok(Json::Float(x)),
            _ => Err(self.err("number out of range")),
        }
    }
    fn hex4(&mut self) -> Result<u32, JsonError> {
        let h = self.s.as_bytes().get(self.i..self.i + 4);
        let h = h.filter(|h| h.iter().all(u8::is_ascii_hexdigit));
        let h = h.ok_or_else(|| self.err("invalid \\u escape"))?;
        let v = h.iter().fold(0, |a, &b| a * 16 + (b as char).to_digit(16).unwrap_or(0));
        self.i += 4;
        Ok(v)
    }
    fn string(&mut self) -> Result<String, JsonError> {
        if !self.eat(b'"') {
            return Err(self.err("expected a string"));
        }
        let mut out = String::new();
        loop {
            let start = self.i;
            while !matches!(self.peek(), None | Some(b'"' | b'\\' | 0..=0x1f)) {
                self.i += 1;
            }
            out.push_str(&self.s[start..self.i]);
            if self.eat(b'"') {
                return Ok(out);
            }
            if !self.eat(b'\\') {
                return Err(self.err("unterminated string or raw control character"));
            }
            let e = self.peek().ok_or_else(|| self.err("unterminated string"))?;
            self.i += 1;
            out.push(match e {
                b'"' => '"',
                b'\\' => '\\',
                b'/' => '/',
                b'b' => '\u{8}',
                b'f' => '\u{c}',
                b'n' => '\n',
                b'r' => '\r',
                b't' => '\t',
                b'u' => {
                    let mut c = self.hex4()?;
                    if (0xD800..0xDC00).contains(&c) {
                        if !(self.eat(b'\\') && self.eat(b'u')) {
                            return Err(self.err("lone surrogate"));
                        }
                        let lo = self.hex4()?;
                        if !(0xDC00..0xE000).contains(&lo) {
                            return Err(self.err("lone surrogate"));
                        }
                        c = 0x10000 + ((c - 0xD800) << 10) + (lo - 0xDC00);
                    }
                    char::from_u32(c).ok_or_else(|| self.err("lone surrogate"))?
                }
                _ => {
                    self.i -= 1;
                    return Err(self.err("invalid escape"));
                }
            });
        }
    }
}

/// Conversion to and from [`Json`].
pub trait JsonCodec: Sized {
    fn to_json(&self) -> Json;
    fn from_json(j: &Json) -> Result<Self, JsonError>;
    /// Value to use when the key is absent; `None` means the field is required.
    fn if_missing() -> Option<Self> {
        None
    }
}

impl JsonCodec for Json {
    fn to_json(&self) -> Json {
        self.clone()
    }
    fn from_json(j: &Json) -> Result<Self, JsonError> {
        Ok(j.clone())
    }
}
impl JsonCodec for String {
    fn to_json(&self) -> Json {
        Json::Str(self.clone())
    }
    fn from_json(j: &Json) -> Result<Self, JsonError> {
        j.as_str().map(str::to_owned).ok_or_else(|| JsonError("expected a string".into()))
    }
}
impl JsonCodec for bool {
    fn to_json(&self) -> Json {
        Json::Bool(*self)
    }
    fn from_json(j: &Json) -> Result<Self, JsonError> {
        match j {
            Json::Bool(b) => Ok(*b),
            _ => Err(JsonError("expected a boolean".into())),
        }
    }
}
impl JsonCodec for i64 {
    fn to_json(&self) -> Json {
        Json::Int(*self)
    }
    fn from_json(j: &Json) -> Result<Self, JsonError> {
        match j {
            Json::Int(i) => Ok(*i),
            _ => Err(JsonError("expected an integer".into())),
        }
    }
}
impl JsonCodec for u32 {
    fn to_json(&self) -> Json {
        Json::Int((*self).into())
    }
    fn from_json(j: &Json) -> Result<Self, JsonError> {
        u32::try_from(i64::from_json(j)?).map_err(|_| JsonError("integer out of range".into()))
    }
}
impl<T: JsonCodec> JsonCodec for Option<T> {
    fn to_json(&self) -> Json {
        self.as_ref().map_or(Json::Null, T::to_json)
    }
    fn from_json(j: &Json) -> Result<Self, JsonError> {
        match j {
            Json::Null => Ok(None),
            j => T::from_json(j).map(Some),
        }
    }
    fn if_missing() -> Option<Self> {
        Some(None)
    }
}
impl<T: JsonCodec> JsonCodec for Vec<T> {
    fn to_json(&self) -> Json {
        Json::Arr(self.iter().map(T::to_json).collect())
    }
    fn from_json(j: &Json) -> Result<Self, JsonError> {
        match j {
            Json::Arr(a) => a.iter().map(T::from_json).collect(),
            _ => Err(JsonError("expected an array".into())),
        }
    }
}

/// Reads one struct field; used by [`json_struct!`](crate::json_struct).
pub fn field<T: JsonCodec>(j: &Json, name: &str) -> Result<T, JsonError> {
    match j.get(name) {
        Some(v) => T::from_json(v).map_err(|e| JsonError(format!("{name}: {e}"))),
        None => T::if_missing().ok_or_else(|| JsonError(format!("{name}: missing field"))),
    }
}

/// Declares a plain struct together with its [`JsonCodec`](crate::json::JsonCodec).
#[macro_export]
macro_rules! json_struct {
    ($(#[$m:meta])* pub struct $n:ident { $($(#[$fm:meta])* pub $f:ident : $t:ty),* $(,)? }) => {
        $(#[$m])*
        #[derive(Clone, Debug, PartialEq)]
        pub struct $n { $($(#[$fm])* pub $f: $t),* }
        impl $crate::json::JsonCodec for $n {
            fn to_json(&self) -> $crate::json::Json {
                $crate::json::Json::Obj(vec![
                    $((stringify!($f).to_owned(), $crate::json::JsonCodec::to_json(&self.$f))),*
                ])
            }
            fn from_json(j: &$crate::json::Json) -> Result<Self, $crate::json::JsonError> {
                if !matches!(j, $crate::json::Json::Obj(_)) {
                    return Err($crate::json::JsonError("expected an object".into()));
                }
                Ok(Self { $($f: $crate::json::field(j, stringify!($f))?),* })
            }
        }
    };
}

/// Declares a fieldless enum with fixed string names, usable in JSON, YAML and SQL.
#[macro_export]
macro_rules! str_enum {
    ($(#[$m:meta])* pub enum $n:ident { $($(#[$vm:meta])* $v:ident = $s:literal),* $(,)? }) => {
        $(#[$m])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum $n { $($(#[$vm])* $v),* }
        impl $n {
            pub const ALL: &'static [$n] = &[$($n::$v),*];
            pub const fn as_str(self) -> &'static str {
                match self { $($n::$v => $s),* }
            }
            pub fn parse(s: &str) -> Option<Self> {
                match s { $($s => Some($n::$v),)* _ => None }
            }
        }
        impl std::fmt::Display for $n {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.as_str())
            }
        }
        impl $crate::json::JsonCodec for $n {
            fn to_json(&self) -> $crate::json::Json {
                $crate::json::Json::Str(self.as_str().to_owned())
            }
            fn from_json(j: &$crate::json::Json) -> Result<Self, $crate::json::JsonError> {
                j.as_str().and_then(Self::parse).ok_or_else(|| {
                    $crate::json::JsonError(format!(
                        "expected one of: {}",
                        Self::ALL.iter().map(|v| v.as_str()).collect::<Vec<_>>().join(", ")
                    ))
                })
            }
        }
    };
}
