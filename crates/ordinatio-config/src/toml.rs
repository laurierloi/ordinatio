//! A strict reader for the TOML that configuration files use: tables, arrays of
//! tables, inline tables, strings, integers, booleans and arrays. Dates, floats and
//! multi-line strings are errors.

use ordinatio_parser::yaml::Value;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TomlError {
    pub line: usize,
    pub message: String,
}

type Res<T> = Result<T, TomlError>;
type Map = Vec<(String, Value)>;

pub fn parse(text: &str) -> Res<Map> {
    let mut p = P { b: text.as_bytes(), s: text, i: 0 };
    let mut root: Map = Vec::new();
    let mut path: Vec<String> = Vec::new();
    let mut defined: Vec<Vec<String>> = Vec::new();
    loop {
        p.blank();
        if p.i >= p.b.len() {
            return Ok(root);
        }
        if p.eat("[[") {
            path = p.key_path()?;
            p.expect("]]")?;
            p.end_line()?;
            let (last, parent) = path.split_last().ok_or_else(|| p.err("empty table name"))?;
            let t = table(&mut root, parent, &p)?;
            match t.iter_mut().find(|(k, _)| k == last) {
                Some((_, Value::Seq(v))) => v.push(Value::Map(Vec::new())),
                Some(_) => return Err(p.err("this name is already used")),
                None => t.push((last.clone(), Value::Seq(vec![Value::Map(Vec::new())]))),
            }
            // Sub-tables of the new element may repeat names of an earlier one.
            defined.retain(|d| !d.starts_with(&path));
        } else if p.eat("[") {
            path = p.key_path()?;
            p.expect("]")?;
            p.end_line()?;
            if defined.contains(&path) {
                return Err(p.err("this table is already defined"));
            }
            defined.push(path.clone());
            table(&mut root, &path, &p)?;
        } else {
            let mut k = p.key_path()?;
            p.space();
            p.expect("=")?;
            p.space();
            let v = p.value(0)?;
            p.end_line()?;
            let last = k.pop().ok_or_else(|| p.err("empty key"))?;
            let mut full = path.clone();
            full.extend(k);
            let t = table(&mut root, &full, &p)?;
            if t.iter().any(|(x, _)| *x == last) {
                return Err(p.err(&format!("duplicate key `{last}`")));
            }
            t.push((last, v));
        }
    }
}

fn table<'a>(root: &'a mut Map, path: &[String], p: &P<'_>) -> Res<&'a mut Map> {
    let mut t = root;
    for k in path {
        let i = match t.iter().position(|(x, _)| x == k) {
            Some(i) => i,
            None => {
                t.push((k.clone(), Value::Map(Vec::new())));
                t.len() - 1
            }
        };
        t = match &mut t[i].1 {
            Value::Map(m) => m,
            Value::Seq(v) => match v.last_mut() {
                Some(Value::Map(m)) => m,
                _ => return Err(p.err("this name is already used")),
            },
            _ => return Err(p.err("this name is already used")),
        };
    }
    Ok(t)
}

struct P<'a> {
    b: &'a [u8],
    s: &'a str,
    i: usize,
}

impl P<'_> {
    fn err(&self, m: &str) -> TomlError {
        let end = self.i.min(self.b.len());
        TomlError { line: self.b[..end].iter().filter(|&&c| c == b'\n').count() + 1, message: m.into() }
    }
    fn eat(&mut self, t: &str) -> bool {
        let hit = self.b[self.i..].starts_with(t.as_bytes());
        if hit {
            self.i += t.len();
        }
        hit
    }
    fn expect(&mut self, t: &str) -> Res<()> {
        if self.eat(t) { Ok(()) } else { Err(self.err(&format!("expected `{t}`"))) }
    }
    fn space(&mut self) {
        while matches!(self.b.get(self.i), Some(b' ' | b'\t')) {
            self.i += 1;
        }
    }
    /// Skips spaces, line breaks and comments.
    fn blank(&mut self) {
        loop {
            while matches!(self.b.get(self.i), Some(b' ' | b'\t' | b'\n' | b'\r')) {
                self.i += 1;
            }
            if self.b.get(self.i) != Some(&b'#') {
                return;
            }
            while self.i < self.b.len() && self.b[self.i] != b'\n' {
                self.i += 1;
            }
        }
    }
    fn end_line(&mut self) -> Res<()> {
        self.space();
        match self.b.get(self.i) {
            None | Some(b'\n' | b'\r' | b'#') => Ok(()),
            _ => Err(self.err("unexpected text at the end of the line")),
        }
    }
    fn key_path(&mut self) -> Res<Vec<String>> {
        let mut out = Vec::new();
        loop {
            self.space();
            out.push(match self.b.get(self.i) {
                Some(b'"' | b'\'') => self.string()?,
                _ => {
                    let start = self.i;
                    while self.b.get(self.i).is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-')) {
                        self.i += 1;
                    }
                    if start == self.i {
                        return Err(self.err("expected a key"));
                    }
                    self.s[start..self.i].to_owned()
                }
            });
            self.space();
            if !self.eat(".") {
                return Ok(out);
            }
        }
    }
    fn string(&mut self) -> Res<String> {
        let q = self.b[self.i];
        if self.b[self.i..].starts_with(&[q, q, q]) {
            return Err(self.err("multi-line strings are not supported"));
        }
        self.i += 1;
        let mut out = String::new();
        let mut it = self.s[self.i..].char_indices();
        while let Some((k, c)) = it.next() {
            match c {
                '\n' => break,
                c if c as u32 == u32::from(q) => {
                    self.i += k + 1;
                    return Ok(out);
                }
                '\\' if q == b'"' => out.push(match it.next().map(|x| x.1) {
                    Some('n') => '\n',
                    Some('t') => '\t',
                    Some(c @ ('"' | '\\')) => c,
                    _ => return Err(self.err("unsupported escape")),
                }),
                c => out.push(c),
            }
        }
        Err(self.err("text is not closed"))
    }
    fn value(&mut self, depth: usize) -> Res<Value> {
        if depth > 16 {
            return Err(self.err("nesting too deep"));
        }
        match self.b.get(self.i) {
            Some(b'"' | b'\'') => Ok(Value::Str(self.string()?)),
            Some(b'[') => {
                self.i += 1;
                let mut v = Vec::new();
                loop {
                    self.blank();
                    if self.eat("]") {
                        return Ok(Value::Seq(v));
                    }
                    v.push(self.value(depth + 1)?);
                    self.blank();
                    if !self.eat(",") {
                        self.expect("]")?;
                        return Ok(Value::Seq(v));
                    }
                }
            }
            Some(b'{') => {
                self.i += 1;
                let mut m: Map = Vec::new();
                self.space();
                if self.eat("}") {
                    return Ok(Value::Map(m));
                }
                loop {
                    let mut k = self.key_path()?;
                    let k = if k.len() == 1 {
                        k.remove(0)
                    } else {
                        return Err(self.err("dotted keys are not supported here"));
                    };
                    self.expect("=")?;
                    self.space();
                    if m.iter().any(|(x, _)| *x == k) {
                        return Err(self.err(&format!("duplicate key `{k}`")));
                    }
                    m.push((k, self.value(depth + 1)?));
                    self.space();
                    if !self.eat(",") {
                        self.expect("}")?;
                        return Ok(Value::Map(m));
                    }
                    self.space();
                }
            }
            _ => {
                let start = self.i;
                while self.b.get(self.i).is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'+' | b'.' | b':')) {
                    self.i += 1;
                }
                match &self.s[start..self.i] {
                    "true" => Ok(Value::Bool(true)),
                    "false" => Ok(Value::Bool(false)),
                    t => t.replace('_', "").parse().map(Value::Int).map_err(|_| self.err("expected text in quotes, a whole number, true or false")),
                }
            }
        }
    }
}
