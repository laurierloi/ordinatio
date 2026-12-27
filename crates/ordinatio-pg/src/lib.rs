//! A small safe wrapper around libpq. Parameters always travel apart from the SQL
//! text, in text format, so no value can change a statement.

use std::ffi::{CStr, CString, c_char, c_int};
use std::fmt;
use std::ptr;

#[allow(non_camel_case_types)]
enum PGconn {}
#[allow(non_camel_case_types)]
enum PGresult {}

#[cfg_attr(target_os = "linux", link(name = "libpq.so.5", kind = "dylib", modifiers = "+verbatim"))]
#[cfg_attr(not(target_os = "linux"), link(name = "pq"))]
unsafe extern "C" {
    fn PQconnectdb(info: *const c_char) -> *mut PGconn;
    fn PQstatus(c: *const PGconn) -> c_int;
    fn PQerrorMessage(c: *const PGconn) -> *const c_char;
    fn PQfinish(c: *mut PGconn);
    fn PQsetClientEncoding(c: *mut PGconn, e: *const c_char) -> c_int;
    fn PQexec(c: *mut PGconn, sql: *const c_char) -> *mut PGresult;
    fn PQexecParams(
        c: *mut PGconn,
        sql: *const c_char,
        n: c_int,
        types: *const u32,
        values: *const *const c_char,
        lens: *const c_int,
        formats: *const c_int,
        result: c_int,
    ) -> *mut PGresult;
    fn PQresultStatus(r: *const PGresult) -> c_int;
    fn PQresultErrorField(r: *const PGresult, code: c_int) -> *const c_char;
    fn PQntuples(r: *const PGresult) -> c_int;
    fn PQnfields(r: *const PGresult) -> c_int;
    fn PQgetisnull(r: *const PGresult, row: c_int, col: c_int) -> c_int;
    fn PQgetvalue(r: *const PGresult, row: c_int, col: c_int) -> *const c_char;
    fn PQcmdTuples(r: *mut PGresult) -> *const c_char;
    fn PQclear(r: *mut PGresult);
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PgError {
    /// Five-character SQLSTATE, or empty for connection problems.
    pub state: String,
    pub message: String,
}
impl fmt::Display for PgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.message, if self.state.is_empty() { "connection" } else { &self.state })
    }
}
impl std::error::Error for PgError {}

pub type Param = Option<String>;
pub type Row = Vec<Option<String>>;
type Res<T> = Result<T, PgError>;

pub struct Connection {
    c: *mut PGconn,
}
// SAFETY: libpq allows a connection to move between threads as long as only one uses it
// at a time, which `&mut self` guarantees.
unsafe impl Send for Connection {}

fn text(s: &str) -> Res<CString> {
    CString::new(s).map_err(|_| PgError { state: "22021".into(), message: "text contains a NUL byte".into() })
}

/// # Safety
/// `p` must be null or point to a NUL-terminated string.
unsafe fn string(p: *const c_char) -> String {
    if p.is_null() { String::new() } else { unsafe { CStr::from_ptr(p) }.to_string_lossy().trim_end().to_owned() }
}

impl Connection {
    pub fn connect(info: &str) -> Res<Self> {
        let i = text(info)?;
        let enc = text("UTF8")?;
        // SAFETY: valid NUL-terminated strings; the handle is owned by `conn`.
        unsafe {
            let conn = Connection { c: PQconnectdb(i.as_ptr()) };
            if conn.c.is_null() || PQstatus(conn.c) != 0 {
                return Err(conn.error());
            }
            PQsetClientEncoding(conn.c, enc.as_ptr());
            Ok(conn)
        }
    }

    fn error(&self) -> PgError {
        // SAFETY: errorMessage accepts null and returns a NUL-terminated string.
        PgError { state: String::new(), message: unsafe { string(PQerrorMessage(self.c)) } }
    }

    /// # Safety
    /// `r` must come from a libpq call on this connection. It is cleared here.
    unsafe fn finish(&self, r: *mut PGresult) -> Res<(Vec<Row>, u64)> {
        // SAFETY: indexes stay within the reported size, and values are copied before
        // the result is cleared.
        unsafe {
            if r.is_null() {
                return Err(self.error());
            }
            // 0 empty, 1 command ok, 2 rows
            let out = if matches!(PQresultStatus(r), 0..=2) {
                let rows = (0..PQntuples(r))
                    .map(|i| {
                        (0..PQnfields(r))
                            .map(|j| (PQgetisnull(r, i, j) == 0).then(|| CStr::from_ptr(PQgetvalue(r, i, j)).to_string_lossy().into_owned()))
                            .collect()
                    })
                    .collect();
                Ok((rows, string(PQcmdTuples(r)).parse().unwrap_or(0)))
            } else {
                Err(PgError { state: string(PQresultErrorField(r, 'C' as c_int)), message: string(PQresultErrorField(r, 'M' as c_int)) })
            };
            PQclear(r);
            out
        }
    }

    /// Runs statements without parameters.
    pub fn exec(&mut self, sql: &str) -> Res<()> {
        let s = text(sql)?;
        // SAFETY: valid connection and NUL-terminated SQL.
        unsafe { self.finish(PQexec(self.c, s.as_ptr())) }.map(|_| ())
    }

    /// Runs one statement and returns its rows and the number of affected rows.
    pub fn run(&mut self, sql: &str, params: &[Param]) -> Res<(Vec<Row>, u64)> {
        let s = text(sql)?;
        let owned: Vec<Option<CString>> = params.iter().map(|p| p.as_deref().map(text).transpose()).collect::<Res<_>>()?;
        let ptrs: Vec<*const c_char> = owned.iter().map(|p| p.as_ref().map_or(ptr::null(), |c| c.as_ptr())).collect();
        // SAFETY: `ptrs` has `len` entries that outlive the call; a null means NULL.
        unsafe { self.finish(PQexecParams(self.c, s.as_ptr(), ptrs.len() as c_int, ptr::null(), ptrs.as_ptr(), ptr::null(), ptr::null(), 0)) }
    }

    pub fn query(&mut self, sql: &str, params: &[Param]) -> Res<Vec<Row>> {
        self.run(sql, params).map(|r| r.0)
    }
    pub fn execute(&mut self, sql: &str, params: &[Param]) -> Res<u64> {
        self.run(sql, params).map(|r| r.1)
    }

    /// Whether the server can still be reached, as far as is known.
    pub fn is_alive(&self) -> bool {
        // SAFETY: status accepts any handle, also a broken one.
        unsafe { PQstatus(self.c) == 0 }
    }

    /// Like [`Self::transaction`], with settings that end together with it. They travel
    /// with BEGIN, so that a pooler in transaction mode cannot separate them.
    pub fn transaction_with<T, E: From<PgError>>(&mut self, settings: &str, f: impl FnOnce(&mut Self) -> Result<T, E>) -> Result<T, E> {
        self.exec(&format!("BEGIN; {settings}"))?;
        let done = f(self).and_then(|v| {
            self.exec("COMMIT")?;
            Ok(v)
        });
        if done.is_err() {
            let _ = self.exec("ROLLBACK");
        }
        done
    }

    pub fn transaction<T, E: From<PgError>>(&mut self, f: impl FnOnce(&mut Self) -> Result<T, E>) -> Result<T, E> {
        self.exec("BEGIN")?;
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
        // SAFETY: closed once; finish accepts null.
        unsafe { PQfinish(self.c) }
    }
}

/// Writes a list as a PostgreSQL array literal.
pub fn array<S: AsRef<str>>(items: impl IntoIterator<Item = S>) -> String {
    let q: Vec<String> = items.into_iter().map(|s| format!("\"{}\"", s.as_ref().replace('\\', "\\\\").replace('"', "\\\""))).collect();
    format!("{{{}}}", q.join(","))
}
