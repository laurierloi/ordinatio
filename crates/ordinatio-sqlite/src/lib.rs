//! A small safe wrapper around the system SQLite library.
//!
//! This is the only crate in the workspace that contains `unsafe` code. A
//! [`Connection`] owns its handle, and statements never outlive a call.

use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::fmt;
use std::path::Path;
use std::ptr;

#[allow(non_camel_case_types)]
enum sqlite3 {}
#[allow(non_camel_case_types)]
enum sqlite3_stmt {}

// macOS comes with this library, so it is never built in there.
#[cfg_attr(not(all(feature = "static", not(target_os = "macos"))), link(name = "sqlite3"))]
#[cfg_attr(all(feature = "static", not(target_os = "macos")), link(name = "sqlite3", kind = "static"))]
#[cfg_attr(all(feature = "static", target_os = "linux"), link(name = "m"))]
unsafe extern "C" {
    fn sqlite3_open_v2(f: *const c_char, db: *mut *mut sqlite3, flags: c_int, vfs: *const c_char) -> c_int;
    fn sqlite3_close_v2(db: *mut sqlite3) -> c_int;
    fn sqlite3_errmsg(db: *mut sqlite3) -> *const c_char;
    fn sqlite3_extended_errcode(db: *mut sqlite3) -> c_int;
    fn sqlite3_busy_timeout(db: *mut sqlite3, ms: c_int) -> c_int;
    fn sqlite3_changes(db: *mut sqlite3) -> c_int;
    fn sqlite3_last_insert_rowid(db: *mut sqlite3) -> i64;
    fn sqlite3_exec(db: *mut sqlite3, sql: *const c_char, cb: *const c_void, arg: *mut c_void, err: *mut *mut c_char) -> c_int;
    fn sqlite3_prepare_v2(db: *mut sqlite3, sql: *const c_char, n: c_int, st: *mut *mut sqlite3_stmt, tail: *mut *const c_char) -> c_int;
    fn sqlite3_finalize(st: *mut sqlite3_stmt) -> c_int;
    fn sqlite3_reset(st: *mut sqlite3_stmt) -> c_int;
    fn sqlite3_clear_bindings(st: *mut sqlite3_stmt) -> c_int;
    fn sqlite3_step(st: *mut sqlite3_stmt) -> c_int;
    fn sqlite3_bind_parameter_count(st: *mut sqlite3_stmt) -> c_int;
    fn sqlite3_bind_null(st: *mut sqlite3_stmt, i: c_int) -> c_int;
    fn sqlite3_bind_int64(st: *mut sqlite3_stmt, i: c_int, v: i64) -> c_int;
    fn sqlite3_bind_double(st: *mut sqlite3_stmt, i: c_int, v: f64) -> c_int;
    fn sqlite3_bind_text(st: *mut sqlite3_stmt, i: c_int, p: *const c_char, n: c_int, d: isize) -> c_int;
    fn sqlite3_column_count(st: *mut sqlite3_stmt) -> c_int;
    fn sqlite3_column_type(st: *mut sqlite3_stmt, i: c_int) -> c_int;
    fn sqlite3_column_int64(st: *mut sqlite3_stmt, i: c_int) -> i64;
    fn sqlite3_column_double(st: *mut sqlite3_stmt, i: c_int) -> f64;
    fn sqlite3_column_text(st: *mut sqlite3_stmt, i: c_int) -> *const u8;
    fn sqlite3_column_bytes(st: *mut sqlite3_stmt, i: c_int) -> c_int;
}

const OK: c_int = 0;
const ROW: c_int = 100;
const DONE: c_int = 101;
/// Tells SQLite to copy bound text before returning.
const TRANSIENT: isize = -1;
const STATEMENT_CACHE: usize = 128;

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Int(i64),
    Real(f64),
    Text(String),
}

impl Value {
    pub fn text(&self) -> Option<&str> {
        match self {
            Value::Text(s) => Some(s),
            _ => None,
        }
    }
    pub fn int(&self) -> Option<i64> {
        match self {
            Value::Int(i) => Some(*i),
            _ => None,
        }
    }
}
impl From<&str> for Value {
    fn from(s: &str) -> Self {
        Value::Text(s.to_owned())
    }
}
impl From<String> for Value {
    fn from(s: String) -> Self {
        Value::Text(s)
    }
}
impl From<i64> for Value {
    fn from(i: i64) -> Self {
        Value::Int(i)
    }
}
impl From<bool> for Value {
    fn from(b: bool) -> Self {
        Value::Int(b.into())
    }
}
impl<T: Into<Value>> From<Option<T>> for Value {
    fn from(o: Option<T>) -> Self {
        o.map_or(Value::Null, Into::into)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SqliteError {
    pub code: i32,
    pub message: String,
}

impl SqliteError {
    /// A UNIQUE or PRIMARY KEY violation.
    pub fn is_unique_violation(&self) -> bool {
        matches!(self.code, 2067 | 1555)
    }
}
impl fmt::Display for SqliteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (SQLite code {})", self.message, self.code)
    }
}
impl std::error::Error for SqliteError {}

pub type Row = Vec<Value>;
type Res<T> = Result<T, SqliteError>;

pub struct Connection {
    db: *mut sqlite3,
    /// Prepared statements by text. Every one is finalized before the handle closes.
    cache: Vec<(String, *mut sqlite3_stmt)>,
}

// SAFETY: the handle is opened in serialized mode (SQLITE_OPEN_FULLMUTEX), and all
// use goes through `&mut self`, so it may move between threads.
unsafe impl Send for Connection {}

fn cstring(s: &str) -> Res<CString> {
    CString::new(s).map_err(|_| SqliteError { code: 21, message: "text contains a NUL byte".into() })
}

impl Connection {
    pub fn open(path: &Path) -> Res<Self> {
        let p = path.to_str().ok_or_else(|| SqliteError { code: 14, message: "the database path is not valid Unicode".into() })?;
        Self::open_str(p)
    }

    pub fn open_in_memory() -> Res<Self> {
        Self::open_str(":memory:")
    }

    fn open_str(p: &str) -> Res<Self> {
        let c = cstring(p)?;
        let mut db = ptr::null_mut();
        // READWRITE | CREATE | FULLMUTEX
        // SAFETY: `c` is NUL-terminated and `db` is a valid out-pointer.
        let rc = unsafe { sqlite3_open_v2(c.as_ptr(), &mut db, 0x2 | 0x4 | 0x10000, ptr::null()) };
        let conn = Connection { db, cache: Vec::new() };
        if rc != OK {
            return Err(conn.error());
        }
        // SAFETY: `db` is an open handle.
        unsafe { sqlite3_busy_timeout(conn.db, 10_000) };
        Ok(conn)
    }

    fn error(&self) -> SqliteError {
        if self.db.is_null() {
            return SqliteError { code: 7, message: "out of memory".into() };
        }
        // SAFETY: `db` is a valid handle and errmsg returns a NUL-terminated string.
        unsafe { SqliteError { code: sqlite3_extended_errcode(self.db), message: CStr::from_ptr(sqlite3_errmsg(self.db)).to_string_lossy().into_owned() } }
    }

    /// Runs one or more statements without parameters or results.
    pub fn exec(&mut self, sql: &str) -> Res<()> {
        let c = cstring(sql)?;
        // SAFETY: valid handle and NUL-terminated SQL; no callback is given.
        let rc = unsafe { sqlite3_exec(self.db, c.as_ptr(), ptr::null(), ptr::null_mut(), ptr::null_mut()) };
        if rc == OK { Ok(()) } else { Err(self.error()) }
    }

    fn statement(&mut self, sql: &str) -> Res<*mut sqlite3_stmt> {
        if let Some(i) = self.cache.iter().position(|(s, _)| s == sql) {
            return Ok(self.cache[i].1);
        }
        let c = cstring(sql)?;
        let mut st = ptr::null_mut();
        // SAFETY: valid handle, NUL-terminated SQL and a valid out-pointer.
        let rc = unsafe { sqlite3_prepare_v2(self.db, c.as_ptr(), -1, &mut st, ptr::null_mut()) };
        if rc != OK {
            return Err(self.error());
        }
        if st.is_null() {
            return Err(SqliteError { code: 21, message: "empty statement".into() });
        }
        if self.cache.len() >= STATEMENT_CACHE {
            let (_, old) = self.cache.remove(0);
            // SAFETY: `old` came from prepare and leaves the cache for good.
            unsafe { sqlite3_finalize(old) };
        }
        self.cache.push((sql.to_owned(), st));
        Ok(st)
    }

    /// Runs a statement and returns all rows.
    pub fn query(&mut self, sql: &str, params: &[Value]) -> Res<Vec<Row>> {
        let st = self.statement(sql)?;
        // SAFETY: `st` is live in the cache for the whole block, and `&mut self`
        // prevents other use. Bound text is copied (TRANSIENT). Column pointers are
        // read before the next step, reset or type conversion can invalidate them.
        unsafe {
            sqlite3_reset(st);
            sqlite3_clear_bindings(st);
            if sqlite3_bind_parameter_count(st) as usize != params.len() {
                return Err(SqliteError { code: 25, message: format!("wrong number of parameters for: {sql}") });
            }
            for (i, p) in params.iter().enumerate() {
                let n = i as c_int + 1;
                let rc = match p {
                    Value::Null => sqlite3_bind_null(st, n),
                    Value::Int(v) => sqlite3_bind_int64(st, n, *v),
                    Value::Real(v) => sqlite3_bind_double(st, n, *v),
                    Value::Text(s) => match c_int::try_from(s.len()) {
                        Ok(len) => sqlite3_bind_text(st, n, s.as_ptr().cast(), len, TRANSIENT),
                        Err(_) => 18,
                    },
                };
                if rc != OK {
                    return Err(self.error());
                }
            }
            let mut rows = Vec::new();
            loop {
                match sqlite3_step(st) {
                    ROW => {
                        let row = (0..sqlite3_column_count(st)).map(|i| match sqlite3_column_type(st, i) {
                            1 => Value::Int(sqlite3_column_int64(st, i)),
                            2 => Value::Real(sqlite3_column_double(st, i)),
                            5 => Value::Null,
                            _ => {
                                let p = sqlite3_column_text(st, i);
                                let n = sqlite3_column_bytes(st, i) as usize;
                                if p.is_null() {
                                    Value::Null
                                } else {
                                    let b = std::slice::from_raw_parts(p, n);
                                    Value::Text(String::from_utf8_lossy(b).into_owned())
                                }
                            }
                        });
                        rows.push(row.collect());
                    }
                    DONE => {
                        sqlite3_reset(st);
                        return Ok(rows);
                    }
                    _ => {
                        let e = self.error();
                        sqlite3_reset(st);
                        return Err(e);
                    }
                }
            }
        }
    }

    /// Runs a statement and returns the number of changed rows.
    pub fn execute(&mut self, sql: &str, params: &[Value]) -> Res<usize> {
        self.query(sql, params)?;
        // SAFETY: valid handle.
        Ok(unsafe { sqlite3_changes(self.db) } as usize)
    }

    pub fn last_insert_rowid(&self) -> i64 {
        // SAFETY: valid handle.
        unsafe { sqlite3_last_insert_rowid(self.db) }
    }

    /// Runs `f` in a write transaction and rolls back when it fails.
    pub fn transaction<T, E: From<SqliteError>>(&mut self, f: impl FnOnce(&mut Self) -> Result<T, E>) -> Result<T, E> {
        self.exec("BEGIN IMMEDIATE")?;
        let done = f(self).and_then(|v| {
            self.exec("COMMIT")?;
            Ok(v)
        });
        if done.is_err() {
            let _ = self.exec("ROLLBACK");
        }
        done
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        // SAFETY: each statement is finalized once, then the handle is closed once.
        // Both calls accept a null pointer.
        unsafe {
            for (_, st) in self.cache.drain(..) {
                sqlite3_finalize(st);
            }
            sqlite3_close_v2(self.db);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_errors_and_rollback() {
        let mut c = Connection::open_in_memory().unwrap();
        c.exec("CREATE TABLE t(a UNIQUE, b, c)").unwrap();
        let row = vec![Value::from("é\0x"), Value::Int(i64::MIN), Value::Null];
        c.execute("INSERT INTO t VALUES (?,?,?)", &row).unwrap();
        assert_eq!(c.query("SELECT * FROM t", &[]).unwrap()[0], row);
        assert!(c.execute("INSERT INTO t VALUES (?,?,?)", &row).unwrap_err().is_unique_violation());
        assert_eq!(c.query("SELECT ?", &[]).unwrap_err().code, 25);
        assert!(c.query("SELEC", &[]).is_err());
        let r: Res<()> = c.transaction(|c| {
            c.execute("DELETE FROM t", &[])?;
            c.exec("bad sql")
        });
        assert!(r.is_err());
        assert_eq!(c.query("SELECT count(*) FROM t", &[]).unwrap()[0][0], Value::Int(1));
        for i in 0..300 {
            assert_eq!(c.query(&format!("SELECT {i}"), &[]).unwrap()[0][0], Value::Int(i));
        }
        assert!(Connection::open(Path::new("/nonexistent/x.db")).is_err());
    }
}
