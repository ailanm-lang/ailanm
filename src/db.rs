use postgres::{Client as PgClient, NoTls};
use rusqlite::{params, Connection, OpenFlags};
use serde_json::{Map, Value};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const PG_POOL_DEFAULT_MAX: usize = 32;
const SQLITE_READ_POOL_DEFAULT_MAX: usize = 8;

fn configured_pg_pool_max() -> usize {
    std::env::var("AILANM_PG_POOL_MAX")
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .map(|n| n.clamp(4, 256))
        .unwrap_or(PG_POOL_DEFAULT_MAX)
}

fn configured_sqlite_read_pool_max() -> usize {
    std::env::var("AILANM_SQLITE_READ_POOL_MAX")
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .map(|n| n.clamp(1, 64))
        .unwrap_or(SQLITE_READ_POOL_DEFAULT_MAX)
}

fn pg_tls_connector() -> tokio_postgres_rustls::MakeRustlsConnect {
    let root_store =
        rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("rustls protocol versions")
    .with_root_certificates(root_store)
    .with_no_client_auth();
    tokio_postgres_rustls::MakeRustlsConnect::new(config)
}

fn parse_sslmode(dsn: &str) -> Option<String> {
    let trimmed = dsn.trim();
    if trimmed.starts_with("postgres://") || trimmed.starts_with("postgresql://") {
        if let Some((_, q)) = trimmed.split_once('?') {
            for pair in q.split('&') {
                if let Some((k, v)) = pair.split_once('=') {
                    if k.eq_ignore_ascii_case("sslmode") {
                        return Some(v.to_ascii_lowercase());
                    }
                }
            }
        }
        return None;
    }
    for tok in trimmed.split_whitespace() {
        if let Some((k, v)) = tok.split_once('=') {
            if k.eq_ignore_ascii_case("sslmode") {
                return Some(v.trim_matches('\'').to_ascii_lowercase());
            }
        }
    }
    None
}

fn connect_pg(dsn: &str) -> Result<PgClient, String> {
    match parse_sslmode(dsn).as_deref() {
        Some("disable") => {
            PgClient::connect(dsn, NoTls).map_err(|e| format!("Postgres connect error: {}", e))
        }
        _ => PgClient::connect(dsn, pg_tls_connector())
            .map_err(|e| format!("Postgres TLS connect error: {}", e)),
    }
}

struct PgPoolState {
    idle: Vec<(PgClient, Instant)>,
    active: usize,
}

#[derive(Clone)]
pub struct PgPool {
    dsn: String,
    max_conns: usize,
    inner: Arc<(Mutex<PgPoolState>, Condvar)>,
}

struct PgConnGuard<'a> {
    pool: &'a PgPool,
    client: Option<PgClient>,
}

impl<'a> Drop for PgConnGuard<'a> {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.pool.inner;
        if let Ok(mut st) = lock.lock() {
            if let Some(c) = self.client.take() {
                if !c.is_closed() && st.idle.len() < self.pool.max_conns {
                    st.idle.push((c, Instant::now()));
                }
            }
            st.active = st.active.saturating_sub(1);
            cvar.notify_one();
        }
    }
}

impl PgPool {
    fn new(dsn: String, initial: PgClient) -> Self {
        Self {
            dsn,
            max_conns: configured_pg_pool_max(),
            inner: Arc::new((
                Mutex::new(PgPoolState {
                    idle: vec![(initial, Instant::now())],
                    active: 0,
                }),
                Condvar::new(),
            )),
        }
    }

    fn checkout(&self) -> Result<PgConnGuard<'_>, String> {
        let (lock, cvar) = &*self.inner;
        const PG_POOL_WAIT_TIMEOUT: Duration = Duration::from_secs(10);
        const PG_IDLE_PING_SECS: u64 = 30;
        let deadline = Instant::now() + PG_POOL_WAIT_TIMEOUT;
        let maybe_client = {
            let mut st = lock.lock().map_err(|_| "DB pool lock poisoned".to_string())?;
            loop {
                if let Some(entry) = st.idle.pop() {
                    st.active += 1;
                    break Some(entry);
                }
                if st.active < self.max_conns {
                    st.active += 1;
                    break None;
                }
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return Err("Postgres connection pool timed out after 10s".to_string());
                }
                let (next_st, wait_res) = cvar
                    .wait_timeout(st, rem)
                    .map_err(|_| "DB pool lock poisoned".to_string())?;
                st = next_st;
                if wait_res.timed_out() && st.idle.is_empty() && st.active >= self.max_conns {
                    return Err("Postgres connection pool timed out after 10s".to_string());
                }
            }
        };

        let mut guard = PgConnGuard {
            pool: self,
            client: None,
        };

        let client = match maybe_client {
            Some((mut c, returned_at)) if !c.is_closed() => {
                if returned_at.elapsed() < Duration::from_secs(PG_IDLE_PING_SECS)
                    || c.simple_query("").is_ok()
                {
                    c
                } else {
                    connect_pg(&self.dsn)?
                }
            }
            _ => connect_pg(&self.dsn)?,
        };

        guard.client = Some(client);
        Ok(guard)
    }

    fn with_pg<F, R>(&self, f: F) -> Result<R, String>
    where
        F: FnOnce(&mut PgClient) -> Result<R, String>,
    {
        let mut guard = self.checkout()?;
        let client = guard.client.as_mut().ok_or("Missing pooled PgClient")?;
        f(client)
    }
}

struct SqliteReadPoolState {
    idle: Vec<Connection>,
    active: usize,
}

#[derive(Clone)]
pub struct SqliteReadPool {
    path: PathBuf,
    max_conns: usize,
    inner: Arc<(Mutex<SqliteReadPoolState>, Condvar)>,
}

struct SqliteReadGuard<'a> {
    pool: &'a SqliteReadPool,
    conn: Option<Connection>,
}

impl<'a> Drop for SqliteReadGuard<'a> {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.pool.inner;
        if let Ok(mut st) = lock.lock() {
            if let Some(c) = self.conn.take() {
                if st.idle.len() < self.pool.max_conns {
                    st.idle.push(c);
                }
            }
            st.active = st.active.saturating_sub(1);
            cvar.notify_one();
        }
    }
}

impl SqliteReadPool {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            max_conns: configured_sqlite_read_pool_max(),
            inner: Arc::new((
                Mutex::new(SqliteReadPoolState {
                    idle: Vec::new(),
                    active: 0,
                }),
                Condvar::new(),
            )),
        }
    }

    fn open_readonly(&self) -> Result<Connection, String> {
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(&self.path, flags)
            .map_err(|e| format!("SQLite reader open error: {}", e))?;
        conn.execute_batch("PRAGMA query_only=ON; PRAGMA busy_timeout=5000;")
            .map_err(|e| format!("SQLite reader pragma error: {}", e))?;
        Ok(conn)
    }

    fn checkout(&self) -> Result<SqliteReadGuard<'_>, String> {
        let (lock, cvar) = &*self.inner;
        const READ_WAIT_TIMEOUT: Duration = Duration::from_secs(5);
        let deadline = Instant::now() + READ_WAIT_TIMEOUT;
        let maybe_conn = {
            let mut st = lock
                .lock()
                .map_err(|_| "SQLite read pool lock poisoned".to_string())?;
            loop {
                if let Some(c) = st.idle.pop() {
                    st.active += 1;
                    break Some(c);
                }
                if st.active < self.max_conns {
                    st.active += 1;
                    break None;
                }
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return Err("SQLite read pool timed out after 5s".to_string());
                }
                let (next_st, wait_res) = cvar
                    .wait_timeout(st, rem)
                    .map_err(|_| "SQLite read pool lock poisoned".to_string())?;
                st = next_st;
                if wait_res.timed_out() && st.idle.is_empty() && st.active >= self.max_conns {
                    return Err("SQLite read pool timed out after 5s".to_string());
                }
            }
        };

        let mut guard = SqliteReadGuard {
            pool: self,
            conn: None,
        };
        let conn = match maybe_conn {
            Some(c) => c,
            None => self.open_readonly()?,
        };
        guard.conn = Some(conn);
        Ok(guard)
    }

    fn with_conn<F, R>(&self, f: F) -> Result<R, String>
    where
        F: FnOnce(&Connection) -> Result<R, String>,
    {
        let guard = self.checkout()?;
        let conn = guard.conn.as_ref().ok_or("Missing pooled SQLite reader")?;
        f(conn)
    }
}

#[derive(Clone)]
pub struct SqlitePool {
    writer: Arc<Mutex<Connection>>,
    readers: Option<SqliteReadPool>,
}

impl SqlitePool {
    fn lock(&self) -> std::sync::LockResult<std::sync::MutexGuard<'_, Connection>> {
        self.writer.lock()
    }

    fn with_read<F, R>(&self, f: F) -> Result<R, String>
    where
        F: FnOnce(&Connection) -> Result<R, String>,
    {
        if let Some(ref pool) = self.readers {
            pool.with_conn(f)
        } else {
            let conn = self
                .writer
                .lock()
                .map_err(|_| "DB lock poisoned".to_string())?;
            f(&conn)
        }
    }
}

#[derive(Clone)]
pub enum DbBackend {
    Sqlite(SqlitePool),
    Postgres(PgPool),
}

#[derive(Clone)]
pub struct Database {
    backend: DbBackend,
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn valid_ident(s: &str) -> bool {
    let mut chars = s.chars();
    match chars.next() {
        Some(first) if first.is_ascii_alphabetic() || first == '_' => {
            s.len() <= 64 && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
        }
        _ => false,
    }
}

impl Database {
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self, String> {
        let path_ref = path.as_ref();
        let conn = Connection::open(path_ref).map_err(|e| format!("DB open error: {}", e))?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA busy_timeout=5000;
             PRAGMA foreign_keys=ON;
             CREATE TABLE IF NOT EXISTS _ailanm_records (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 tbl TEXT NOT NULL,
                 data TEXT NOT NULL,
                 created_at INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_ailanm_tbl ON _ailanm_records(tbl);
             CREATE TABLE IF NOT EXISTS _ailanm_resets (
                 token_hash TEXT PRIMARY KEY,
                 email TEXT NOT NULL,
                 expires_at INTEGER NOT NULL,
                 used INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE IF NOT EXISTS _ailanm_audit (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 ts INTEGER NOT NULL,
                 actor TEXT NOT NULL,
                 action TEXT NOT NULL,
                 detail TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_ailanm_audit_ts ON _ailanm_audit(ts);
             CREATE TABLE IF NOT EXISTS _ailanm_otps (
                 target TEXT PRIMARY KEY,
                 otp_hash TEXT NOT NULL,
                 expires_at INTEGER NOT NULL,
                 attempts INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE IF NOT EXISTS _ailanm_kv (
                 k TEXT PRIMARY KEY,
                 v TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS _ailanm_revoked (
                 jti TEXT PRIMARY KEY,
                 exp INTEGER NOT NULL
             );",
        )
        .map_err(|e| format!("DB schema error: {}", e))?;

        let path_str = path_ref.to_string_lossy();
        let is_memory = path_ref == Path::new(":memory:") || path_str.starts_with("file::memory:");
        let readers = if is_memory {
            None
        } else {
            Some(SqliteReadPool::new(path_ref.to_path_buf()))
        };
        Ok(Self {
            backend: DbBackend::Sqlite(SqlitePool {
                writer: Arc::new(Mutex::new(conn)),
                readers,
            }),
        })
    }

    pub fn open_postgres(dsn: &str) -> Result<Self, String> {
        let mut client = connect_pg(dsn)?;
        client
            .batch_execute(
                "CREATE TABLE IF NOT EXISTS _ailanm_records (
                     id BIGSERIAL PRIMARY KEY,
                     tbl TEXT NOT NULL,
                     data JSONB NOT NULL,
                     created_at BIGINT NOT NULL
                 );
                 CREATE INDEX IF NOT EXISTS idx_ailanm_tbl ON _ailanm_records(tbl);
                 CREATE INDEX IF NOT EXISTS idx_ailanm_data_gin ON _ailanm_records USING GIN (data);
                 CREATE TABLE IF NOT EXISTS _ailanm_resets (
                     token_hash TEXT PRIMARY KEY,
                     email TEXT NOT NULL,
                     expires_at BIGINT NOT NULL,
                     used INTEGER NOT NULL DEFAULT 0
                 );
                 CREATE TABLE IF NOT EXISTS _ailanm_audit (
                     id BIGSERIAL PRIMARY KEY,
                     ts BIGINT NOT NULL,
                     actor TEXT NOT NULL,
                     action TEXT NOT NULL,
                     detail TEXT NOT NULL
                 );
                 CREATE INDEX IF NOT EXISTS idx_ailanm_audit_ts ON _ailanm_audit(ts);
                 CREATE TABLE IF NOT EXISTS _ailanm_otps (
                     target TEXT PRIMARY KEY,
                     otp_hash TEXT NOT NULL,
                     expires_at BIGINT NOT NULL,
                     attempts INTEGER NOT NULL DEFAULT 0
                 );
                 CREATE TABLE IF NOT EXISTS _ailanm_kv (
                     k TEXT PRIMARY KEY,
                     v TEXT NOT NULL
                 );
                 CREATE TABLE IF NOT EXISTS _ailanm_revoked (
                     jti TEXT PRIMARY KEY,
                     exp BIGINT NOT NULL
                 );",
            )
            .map_err(|e| format!("Postgres schema error: {}", e))?;

        Ok(Self {
            backend: DbBackend::Postgres(PgPool::new(dsn.to_string(), client)),
        })
    }

    pub fn insert(&self, table: &str, fields: Map<String, Value>) -> Result<i64, String> {
        if !valid_ident(table) {
            return Err(format!("Invalid table identifier: {}", table));
        }
        let ts = now_secs();

        match &self.backend {
            DbBackend::Sqlite(c) => {
                let json_str = serde_json::to_string(&Value::Object(fields))
                    .map_err(|e| format!("JSON serialize error: {}", e))?;
                let conn = c.lock().map_err(|_| "DB lock poisoned".to_string())?;
                conn.execute(
                    "INSERT INTO _ailanm_records (tbl, data, created_at) VALUES (?1, ?2, ?3)",
                    params![table, json_str, ts],
                )
                .map_err(|e| format!("DB insert error: {}", e))?;
                Ok(conn.last_insert_rowid())
            }
            DbBackend::Postgres(pool) => pool.with_pg(|pg| {
                let json_val = Value::Object(fields);
                let row = pg
                    .query_one(
                        "INSERT INTO _ailanm_records (tbl, data, created_at) VALUES ($1, $2, $3) RETURNING id",
                        &[&table, &json_val, &ts],
                    )
                    .map_err(|e| format!("Postgres insert error: {}", e))?;
                Ok(row.get(0))
            }),
        }
    }

    pub fn select(&self, table: &str, filter: &Map<String, Value>) -> Result<Vec<Value>, String> {
        if !valid_ident(table) {
            return Err(format!("Invalid table identifier: {}", table));
        }

        let search_q = filter
            .get("_search")
            .and_then(|v| v.as_str())
            .map(|s| s.to_lowercase())
            .filter(|s| !s.is_empty());
        let limit = filter.get("_limit").and_then(|v| v.as_i64()).map(|n| n.max(0) as usize);
        let offset = filter
            .get("_offset")
            .and_then(|v| v.as_i64())
            .map(|n| n.max(0) as usize)
            .unwrap_or(0);
        let asc = filter.get("_asc").and_then(|v| v.as_i64()).unwrap_or(0) == 1;
        let order_dir = if asc { "ASC" } else { "DESC" };
        let max_needed = limit.map(|l| offset.saturating_add(l));

        let mut results = Vec::new();
        match &self.backend {
            DbBackend::Sqlite(c) => {
                let pushed = c.with_read(|conn| {
                let mut where_clauses = vec!["tbl = ?1".to_string()];
                let mut bind_vals: Vec<rusqlite::types::Value> =
                    vec![rusqlite::types::Value::Text(table.to_string())];
                let mut can_push_limit = search_q.is_none();

                for (k, fv) in filter {
                    if matches!(k.as_str(), "_search" | "_limit" | "_offset" | "_asc") {
                        continue;
                    }
                    if k == "id" {
                        if let Some(id_num) = fv.as_i64().or_else(|| {
                            fv.as_str().and_then(|s| {
                                let p = s.parse::<i64>().ok()?;
                                if p.to_string() == s { Some(p) } else { None }
                            })
                        }) {
                            let idx = bind_vals.len() + 1;
                            where_clauses.push(format!("id = ?{}", idx));
                            bind_vals.push(rusqlite::types::Value::Integer(id_num));
                        } else {
                            can_push_limit = false;
                        }
                    } else if k == "created_at" {
                        if let Some(ts_num) = fv.as_i64().or_else(|| {
                            fv.as_str().and_then(|s| {
                                let p = s.parse::<i64>().ok()?;
                                if p.to_string() == s { Some(p) } else { None }
                            })
                        }) {
                            let idx = bind_vals.len() + 1;
                            where_clauses.push(format!("created_at = ?{}", idx));
                            bind_vals.push(rusqlite::types::Value::Integer(ts_num));
                        } else {
                            can_push_limit = false;
                        }
                    } else if valid_ident(k) {
                        can_push_limit = false;
                        match fv {
                            Value::String(s)
                                if !matches!(s.as_str(), "true" | "false" | "null")
                                    && s.parse::<f64>().is_err() =>
                            {
                                let idx = bind_vals.len() + 1;
                                where_clauses.push(format!("CAST(json_extract(data, '$.\"{}\"') AS TEXT) = ?{}", k, idx));
                                bind_vals.push(rusqlite::types::Value::Text(s.clone()));
                            }
                            _ => {}
                        }
                    } else {
                        can_push_limit = false;
                    }
                }

                let push_sql_pag = can_push_limit && (limit.is_some() || offset > 0);
                let mut sql = format!(
                    "SELECT id, data, created_at FROM _ailanm_records WHERE {} ORDER BY id {}",
                    where_clauses.join(" AND "),
                    order_dir
                );
                if push_sql_pag {
                    let lim_idx = bind_vals.len() + 1;
                    let off_idx = bind_vals.len() + 2;
                    sql.push_str(&format!(" LIMIT ?{} OFFSET ?{}", lim_idx, off_idx));
                    bind_vals.push(rusqlite::types::Value::Integer(limit.map(|l| l as i64).unwrap_or(-1)));
                    bind_vals.push(rusqlite::types::Value::Integer(offset as i64));
                }

                let mut stmt = conn
                    .prepare(&sql)
                    .map_err(|e| format!("DB prepare error: {}", e))?;
                let mut rows = stmt
                    .query(rusqlite::params_from_iter(bind_vals.iter()))
                    .map_err(|e| format!("DB query error: {}", e))?;

                while let Some(row) = rows.next().map_err(|e| format!("DB row error: {}", e))? {
                    let id: i64 = row.get(0).map_err(|e| e.to_string())?;
                    let data_str: String = row.get(1).map_err(|e| e.to_string())?;
                    let created_at: i64 = row.get(2).map_err(|e| e.to_string())?;
                    if let Ok(Value::Object(mut obj)) = serde_json::from_str::<Value>(&data_str) {
                        obj.insert("id".to_string(), Value::from(id));
                        obj.entry("created_at".to_string())
                            .or_insert_with(|| Value::from(created_at));
                        if matches_filter(&obj, filter) {
                            if let Some(ref q) = search_q {
                                if !obj.values().any(|v| v.to_string().to_lowercase().contains(q)) {
                                    continue;
                                }
                            }
                            results.push(Value::Object(obj));
                            if !push_sql_pag {
                                if let Some(cap) = max_needed {
                                    if results.len() >= cap {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
                Ok(push_sql_pag)
                })?;
                if pushed {
                    return Ok(results);
                }
            }
            DbBackend::Postgres(pool) => {
                let sql_lim: Option<i64> = limit.map(|l| l as i64);
                let sql_off: i64 = offset as i64;
                let mut pg_filter = Map::new();
                let mut id_filter: Option<i64> = None;
                let mut created_filter: Option<i64> = None;
                let mut can_push_all = search_q.is_none();

                for (k, fv) in filter {
                    if matches!(k.as_str(), "_search" | "_limit" | "_offset" | "_asc") {
                        continue;
                    }
                    if k == "id" {
                        if let Some(id_num) = fv.as_i64().or_else(|| {
                            fv.as_str().and_then(|s| {
                                let p = s.parse::<i64>().ok()?;
                                if p.to_string() == s { Some(p) } else { None }
                            })
                        }) {
                            id_filter = Some(id_num);
                        } else {
                            can_push_all = false;
                        }
                    } else if k == "created_at" {
                        if let Some(ts_num) = fv.as_i64().or_else(|| {
                            fv.as_str().and_then(|s| {
                                let p = s.parse::<i64>().ok()?;
                                if p.to_string() == s { Some(p) } else { None }
                            })
                        }) {
                            created_filter = Some(ts_num);
                        } else {
                            can_push_all = false;
                        }
                    } else if valid_ident(k) {
                        match fv {
                            Value::String(s)
                                if !matches!(s.as_str(), "true" | "false" | "null")
                                    && s.parse::<f64>().is_err() =>
                            {
                                pg_filter.insert(k.clone(), Value::String(s.clone()));
                            }
                            _ => {
                                can_push_all = false;
                            }
                        }
                    } else {
                        can_push_all = false;
                    }
                }

                let push_pg_pag = can_push_all && (limit.is_some() || offset > 0);
                let pg_filter_val = Value::Object(pg_filter);
                let has_json_filter = !pg_filter_val.as_object().map(|m| m.is_empty()).unwrap_or(true);

                let raw_rows: Vec<(i64, Value, i64)> = pool.with_pg(|pg| {
                    let mut conds = vec!["tbl = $1".to_string()];
                    let mut params_dyn: Vec<&(dyn postgres::types::ToSql + Sync)> = vec![&table];
                    if let Some(ref id_n) = id_filter {
                        params_dyn.push(id_n);
                        conds.push(format!("id = ${}", params_dyn.len()));
                    }
                    if let Some(ref cr_n) = created_filter {
                        params_dyn.push(cr_n);
                        conds.push(format!("created_at = ${}", params_dyn.len()));
                    }
                    if has_json_filter {
                        params_dyn.push(&pg_filter_val);
                        conds.push(format!("data @> ${}", params_dyn.len()));
                    }
                    let mut q = format!(
                        "SELECT id, data, created_at FROM _ailanm_records WHERE {} ORDER BY id {}",
                        conds.join(" AND "),
                        order_dir
                    );
                    if push_pg_pag {
                        params_dyn.push(&sql_lim);
                        let lim_idx = params_dyn.len();
                        params_dyn.push(&sql_off);
                        let off_idx = params_dyn.len();
                        q.push_str(&format!(" LIMIT ${} OFFSET ${}", lim_idx, off_idx));
                    }
                    let rows = pg
                        .query(&q, &params_dyn)
                        .map_err(|e| format!("Postgres query error: {}", e))?;
                    Ok(rows
                        .into_iter()
                        .map(|r| (r.get(0), r.get(1), r.get(2)))
                        .collect())
                })?;

                for (id, data_val, created_at) in raw_rows {
                    if let Value::Object(mut obj) = data_val {
                        obj.insert("id".to_string(), Value::from(id));
                        obj.entry("created_at".to_string())
                            .or_insert_with(|| Value::from(created_at));
                        if matches_filter(&obj, filter) {
                            if let Some(ref q) = search_q {
                                if !obj.values().any(|v| v.to_string().to_lowercase().contains(q)) {
                                    continue;
                                }
                            }
                            results.push(Value::Object(obj));
                            if !push_pg_pag {
                                if let Some(cap) = max_needed {
                                    if results.len() >= cap {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
                if push_pg_pag {
                    return Ok(results);
                }
            }
        }

        if offset > 0 {
            if offset >= results.len() {
                return Ok(Vec::new());
            }
            results = results.split_off(offset);
        }
        if let Some(lim) = limit {
            results.truncate(lim);
        }
        Ok(results)
    }

    pub fn count(&self, table: &str, filter: &Map<String, Value>) -> Result<i64, String> {
        if !valid_ident(table) {
            return Err(format!("Invalid table identifier: {}", table));
        }
        let has_field_filter = filter
            .keys()
            .any(|k| !matches!(k.as_str(), "_search" | "_limit" | "_offset" | "_asc"));
        let has_search = filter
            .get("_search")
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.is_empty());
        if !has_field_filter && !has_search {
            return match &self.backend {
                DbBackend::Sqlite(c) => c.with_read(|conn| {
                    conn.query_row(
                        "SELECT COUNT(*) FROM _ailanm_records WHERE tbl = ?1",
                        params![table],
                        |r| r.get::<_, i64>(0),
                    )
                    .map_err(|e| format!("DB count error: {}", e))
                }),
                DbBackend::Postgres(pool) => pool.with_pg(|pg| {
                    let row = pg
                        .query_one(
                            "SELECT COUNT(*) FROM _ailanm_records WHERE tbl = $1",
                            &[&table],
                        )
                        .map_err(|e| format!("Postgres count error: {}", e))?;
                    Ok(row.get::<_, i64>(0))
                }),
            };
        }
        let mut clean = filter.clone();
        clean.remove("_limit");
        clean.remove("_offset");
        Ok(self.select(table, &clean)?.len() as i64)
    }

    pub fn update(
        &self,
        table: &str,
        filter: &Map<String, Value>,
        updates: &Map<String, Value>,
    ) -> Result<usize, String> {
        if !valid_ident(table) {
            return Err(format!("Invalid table identifier: {}", table));
        }

        match &self.backend {
            DbBackend::Sqlite(c) => {
                let conn = c.lock().map_err(|_| "DB lock poisoned".to_string())?;
                conn.execute("BEGIN IMMEDIATE", [])
                    .map_err(|e| format!("DB begin transaction error: {}", e))?;
                let res: Result<usize, String> = (|| {
                    let mut where_clauses = vec!["tbl = ?1".to_string()];
                    let mut bind_vals: Vec<rusqlite::types::Value> =
                        vec![rusqlite::types::Value::Text(table.to_string())];
                    for (k, fv) in filter {
                        if matches!(k.as_str(), "_search" | "_limit" | "_offset" | "_asc") {
                            continue;
                        }
                        if k == "id" {
                            if let Some(id_num) = fv.as_i64().or_else(|| {
                                fv.as_str().and_then(|s| {
                                    let p = s.parse::<i64>().ok()?;
                                    if p.to_string() == s { Some(p) } else { None }
                                })
                            }) {
                                let idx = bind_vals.len() + 1;
                                where_clauses.push(format!("id = ?{}", idx));
                                bind_vals.push(rusqlite::types::Value::Integer(id_num));
                            }
                        } else if k == "created_at" {
                            if let Some(ts_num) = fv.as_i64().or_else(|| {
                                fv.as_str().and_then(|s| {
                                    let p = s.parse::<i64>().ok()?;
                                    if p.to_string() == s { Some(p) } else { None }
                                })
                            }) {
                                let idx = bind_vals.len() + 1;
                                where_clauses.push(format!("created_at = ?{}", idx));
                                bind_vals.push(rusqlite::types::Value::Integer(ts_num));
                            }
                        } else if valid_ident(k) {
                            if let Value::String(s) = fv {
                                if !matches!(s.as_str(), "true" | "false" | "null")
                                    && s.parse::<f64>().is_err()
                                {
                                    let idx = bind_vals.len() + 1;
                                    where_clauses.push(format!(
                                        "CAST(json_extract(data, '$.\"{}\"') AS TEXT) = ?{}",
                                        k, idx
                                    ));
                                    bind_vals.push(rusqlite::types::Value::Text(s.clone()));
                                }
                            }
                        }
                    }
                    let sql = format!(
                        "SELECT id, data, created_at FROM _ailanm_records WHERE {}",
                        where_clauses.join(" AND ")
                    );
                    let rows: Vec<(i64, String, i64)> = {
                        let mut stmt = conn
                            .prepare(&sql)
                            .map_err(|e| format!("DB prepare error: {}", e))?;
                        let collected = stmt
                            .query_map(rusqlite::params_from_iter(bind_vals.iter()), |row| {
                                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                            })
                            .map_err(|e| format!("DB query error: {}", e))?
                            .collect::<Result<Vec<_>, _>>()
                            .map_err(|e| format!("DB row error: {}", e))?;
                        collected
                    };

                    let mut count = 0usize;
                    for (id, data_str, created_at) in rows {
                        if let Ok(Value::Object(mut obj)) = serde_json::from_str::<Value>(&data_str) {
                            let mut with_id = obj.clone();
                            with_id.insert("id".to_string(), Value::from(id));
                            with_id.entry("created_at".to_string()).or_insert_with(|| Value::from(created_at));
                            if matches_filter(&with_id, filter) {
                                for (k, v) in updates {
                                    obj.insert(k.clone(), v.clone());
                                }
                                let new_str = serde_json::to_string(&Value::Object(obj))
                                    .map_err(|e| format!("JSON serialize error: {}", e))?;
                                conn.execute(
                                    "UPDATE _ailanm_records SET data = ?1 WHERE id = ?2",
                                    params![new_str, id],
                                )
                                .map_err(|e| format!("DB update error: {}", e))?;
                                count += 1;
                            }
                        }
                    }
                    Ok(count)
                })();
                match res {
                    Ok(cnt) => {
                        conn.execute("COMMIT", [])
                            .map_err(|e| format!("DB commit error: {}", e))?;
                        Ok(cnt)
                    }
                    Err(e) => {
                        let _ = conn.execute("ROLLBACK", []);
                        Err(e)
                    }
                }
            }
            DbBackend::Postgres(pool) => pool.with_pg(|pg| {
                let mut tx = pg
                    .transaction()
                    .map_err(|e| format!("Postgres transaction error: {}", e))?;
                let mut pg_filter = Map::new();
                let mut id_filter: Option<i64> = None;
                let mut created_filter: Option<i64> = None;
                for (k, fv) in filter {
                    if matches!(k.as_str(), "_search" | "_limit" | "_offset" | "_asc") {
                        continue;
                    }
                    if k == "id" {
                        if let Some(id_num) = fv.as_i64().or_else(|| {
                            fv.as_str().and_then(|s| {
                                let p = s.parse::<i64>().ok()?;
                                if p.to_string() == s { Some(p) } else { None }
                            })
                        }) {
                            id_filter = Some(id_num);
                        }
                    } else if k == "created_at" {
                        if let Some(ts_num) = fv.as_i64().or_else(|| {
                            fv.as_str().and_then(|s| {
                                let p = s.parse::<i64>().ok()?;
                                if p.to_string() == s { Some(p) } else { None }
                            })
                        }) {
                            created_filter = Some(ts_num);
                        }
                    } else if valid_ident(k) {
                        if let Value::String(s) = fv {
                            if !matches!(s.as_str(), "true" | "false" | "null")
                                && s.parse::<f64>().is_err()
                            {
                                pg_filter.insert(k.clone(), Value::String(s.clone()));
                            }
                        }
                    }
                }
                let pg_filter_val = Value::Object(pg_filter);
                let has_json_filter = !pg_filter_val.as_object().map(|m| m.is_empty()).unwrap_or(true);
                let mut conds = vec!["tbl = $1".to_string()];
                let mut params_dyn: Vec<&(dyn postgres::types::ToSql + Sync)> = vec![&table];
                if let Some(ref id_n) = id_filter {
                    params_dyn.push(id_n);
                    conds.push(format!("id = ${}", params_dyn.len()));
                }
                if let Some(ref cr_n) = created_filter {
                    params_dyn.push(cr_n);
                    conds.push(format!("created_at = ${}", params_dyn.len()));
                }
                if has_json_filter {
                    params_dyn.push(&pg_filter_val);
                    conds.push(format!("data @> ${}", params_dyn.len()));
                }
                let q = format!(
                    "SELECT id, data, created_at FROM _ailanm_records WHERE {} FOR UPDATE",
                    conds.join(" AND ")
                );
                let rows = tx
                    .query(&q, &params_dyn)
                    .map_err(|e| format!("Postgres query error: {}", e))?;
                let mut count = 0usize;
                for row in rows {
                    let id: i64 = row.get(0);
                    let data_val: Value = row.get(1);
                    let created_at: i64 = row.get(2);
                    if let Value::Object(mut obj) = data_val {
                        let mut with_id = obj.clone();
                        with_id.insert("id".to_string(), Value::from(id));
                        with_id.entry("created_at".to_string()).or_insert_with(|| Value::from(created_at));
                        if matches_filter(&with_id, filter) {
                            for (k, v) in updates {
                                obj.insert(k.clone(), v.clone());
                            }
                            let new_val = Value::Object(obj);
                            tx.execute(
                                "UPDATE _ailanm_records SET data = $1 WHERE id = $2",
                                &[&new_val, &id],
                            )
                            .map_err(|e| format!("Postgres update error: {}", e))?;
                            count += 1;
                        }
                    }
                }
                tx.commit()
                    .map_err(|e| format!("Postgres commit error: {}", e))?;
                Ok(count)
            }),
        }
    }

    pub fn delete(&self, table: &str, filter: &Map<String, Value>) -> Result<usize, String> {
        if !valid_ident(table) {
            return Err(format!("Invalid table identifier: {}", table));
        }

        match &self.backend {
            DbBackend::Sqlite(c) => {
                let conn = c.lock().map_err(|_| "DB lock poisoned".to_string())?;
                conn.execute("BEGIN IMMEDIATE", [])
                    .map_err(|e| format!("DB begin transaction error: {}", e))?;
                let res: Result<usize, String> = (|| {
                    let mut where_clauses = vec!["tbl = ?1".to_string()];
                    let mut bind_vals: Vec<rusqlite::types::Value> =
                        vec![rusqlite::types::Value::Text(table.to_string())];
                    for (k, fv) in filter {
                        if matches!(k.as_str(), "_search" | "_limit" | "_offset" | "_asc") {
                            continue;
                        }
                        if k == "id" {
                            if let Some(id_num) = fv.as_i64().or_else(|| {
                                fv.as_str().and_then(|s| {
                                    let p = s.parse::<i64>().ok()?;
                                    if p.to_string() == s { Some(p) } else { None }
                                })
                            }) {
                                let idx = bind_vals.len() + 1;
                                where_clauses.push(format!("id = ?{}", idx));
                                bind_vals.push(rusqlite::types::Value::Integer(id_num));
                            }
                        } else if k == "created_at" {
                            if let Some(ts_num) = fv.as_i64().or_else(|| {
                                fv.as_str().and_then(|s| {
                                    let p = s.parse::<i64>().ok()?;
                                    if p.to_string() == s { Some(p) } else { None }
                                })
                            }) {
                                let idx = bind_vals.len() + 1;
                                where_clauses.push(format!("created_at = ?{}", idx));
                                bind_vals.push(rusqlite::types::Value::Integer(ts_num));
                            }
                        } else if valid_ident(k) {
                            if let Value::String(s) = fv {
                                if !matches!(s.as_str(), "true" | "false" | "null")
                                    && s.parse::<f64>().is_err()
                                {
                                    let idx = bind_vals.len() + 1;
                                    where_clauses.push(format!(
                                        "CAST(json_extract(data, '$.\"{}\"') AS TEXT) = ?{}",
                                        k, idx
                                    ));
                                    bind_vals.push(rusqlite::types::Value::Text(s.clone()));
                                }
                            }
                        }
                    }
                    let sql = format!(
                        "SELECT id, data, created_at FROM _ailanm_records WHERE {}",
                        where_clauses.join(" AND ")
                    );
                    let rows: Vec<(i64, String, i64)> = {
                        let mut stmt = conn
                            .prepare(&sql)
                            .map_err(|e| format!("DB prepare error: {}", e))?;
                        let collected = stmt
                            .query_map(rusqlite::params_from_iter(bind_vals.iter()), |row| {
                                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                            })
                            .map_err(|e| format!("DB query error: {}", e))?
                            .collect::<Result<Vec<_>, _>>()
                            .map_err(|e| format!("DB row error: {}", e))?;
                        collected
                    };

                    let mut count = 0usize;
                    for (id, data_str, created_at) in rows {
                        if let Ok(Value::Object(mut obj)) = serde_json::from_str::<Value>(&data_str) {
                            obj.insert("id".to_string(), Value::from(id));
                            obj.entry("created_at".to_string()).or_insert_with(|| Value::from(created_at));
                            if matches_filter(&obj, filter) {
                                conn.execute("DELETE FROM _ailanm_records WHERE id = ?1", params![id])
                                    .map_err(|e| format!("DB delete error: {}", e))?;
                                count += 1;
                            }
                        }
                    }
                    Ok(count)
                })();
                match res {
                    Ok(cnt) => {
                        conn.execute("COMMIT", [])
                            .map_err(|e| format!("DB commit error: {}", e))?;
                        Ok(cnt)
                    }
                    Err(e) => {
                        let _ = conn.execute("ROLLBACK", []);
                        Err(e)
                    }
                }
            }
            DbBackend::Postgres(pool) => pool.with_pg(|pg| {
                let mut tx = pg
                    .transaction()
                    .map_err(|e| format!("Postgres transaction error: {}", e))?;
                let mut pg_filter = Map::new();
                let mut id_filter: Option<i64> = None;
                let mut created_filter: Option<i64> = None;
                for (k, fv) in filter {
                    if matches!(k.as_str(), "_search" | "_limit" | "_offset" | "_asc") {
                        continue;
                    }
                    if k == "id" {
                        if let Some(id_num) = fv.as_i64().or_else(|| {
                            fv.as_str().and_then(|s| {
                                let p = s.parse::<i64>().ok()?;
                                if p.to_string() == s { Some(p) } else { None }
                            })
                        }) {
                            id_filter = Some(id_num);
                        }
                    } else if k == "created_at" {
                        if let Some(ts_num) = fv.as_i64().or_else(|| {
                            fv.as_str().and_then(|s| {
                                let p = s.parse::<i64>().ok()?;
                                if p.to_string() == s { Some(p) } else { None }
                            })
                        }) {
                            created_filter = Some(ts_num);
                        }
                    } else if valid_ident(k) {
                        if let Value::String(s) = fv {
                            if !matches!(s.as_str(), "true" | "false" | "null")
                                && s.parse::<f64>().is_err()
                            {
                                pg_filter.insert(k.clone(), Value::String(s.clone()));
                            }
                        }
                    }
                }
                let pg_filter_val = Value::Object(pg_filter);
                let has_json_filter = !pg_filter_val.as_object().map(|m| m.is_empty()).unwrap_or(true);
                let mut conds = vec!["tbl = $1".to_string()];
                let mut params_dyn: Vec<&(dyn postgres::types::ToSql + Sync)> = vec![&table];
                if let Some(ref id_n) = id_filter {
                    params_dyn.push(id_n);
                    conds.push(format!("id = ${}", params_dyn.len()));
                }
                if let Some(ref cr_n) = created_filter {
                    params_dyn.push(cr_n);
                    conds.push(format!("created_at = ${}", params_dyn.len()));
                }
                if has_json_filter {
                    params_dyn.push(&pg_filter_val);
                    conds.push(format!("data @> ${}", params_dyn.len()));
                }
                let q = format!(
                    "SELECT id, data, created_at FROM _ailanm_records WHERE {} FOR UPDATE",
                    conds.join(" AND ")
                );
                let rows = tx
                    .query(&q, &params_dyn)
                    .map_err(|e| format!("Postgres query error: {}", e))?;
                let mut count = 0usize;
                for row in rows {
                    let id: i64 = row.get(0);
                    let data_val: Value = row.get(1);
                    let created_at: i64 = row.get(2);
                    if let Value::Object(mut obj) = data_val {
                        obj.insert("id".to_string(), Value::from(id));
                        obj.entry("created_at".to_string()).or_insert_with(|| Value::from(created_at));
                        if matches_filter(&obj, filter) {
                            tx.execute("DELETE FROM _ailanm_records WHERE id = $1", &[&id])
                                .map_err(|e| format!("Postgres delete error: {}", e))?;
                            count += 1;
                        }
                    }
                }
                tx.commit()
                    .map_err(|e| format!("Postgres commit error: {}", e))?;
                Ok(count)
            }),
        }
    }

    pub fn create_reset_token(&self, email: &str, ttl_secs: i64) -> Result<String, String> {
        use rand::{rngs::OsRng, RngCore};
        let mut raw = [0u8; 24];
        OsRng.fill_bytes(&mut raw);
        let token = hex::encode(raw);
        let hash = blake3::hash(token.as_bytes()).to_hex().to_string();
        let expires = now_secs().saturating_add(ttl_secs.max(1));

        match &self.backend {
            DbBackend::Sqlite(c) => {
                let conn = c.lock().map_err(|_| "DB lock poisoned".to_string())?;
                conn.execute(
                    "UPDATE _ailanm_resets SET used = 1 WHERE LOWER(email) = LOWER(?1) AND used = 0",
                    params![email],
                )
                .map_err(|e| format!("Reset token invalidate error: {}", e))?;
                conn.execute(
                    "INSERT INTO _ailanm_resets (token_hash, email, expires_at, used) VALUES (?1, ?2, ?3, 0)",
                    params![hash, email, expires],
                )
                .map_err(|e| format!("Reset token insert error: {}", e))?;
            }
            DbBackend::Postgres(pool) => pool.with_pg(|pg| {
                pg.execute(
                    "UPDATE _ailanm_resets SET used = 1 WHERE LOWER(email) = LOWER($1) AND used = 0",
                    &[&email],
                )
                .map_err(|e| format!("Reset token invalidate error: {}", e))?;
                pg.execute(
                    "INSERT INTO _ailanm_resets (token_hash, email, expires_at, used) VALUES ($1, $2, $3, 0)",
                    &[&hash, &email, &expires],
                )
                .map_err(|e| format!("Reset token insert error: {}", e))?;
                Ok(())
            })?,
        }
        Ok(token)
    }

    pub fn consume_reset_token(&self, token: &str) -> Result<Option<String>, String> {
        let hash = blake3::hash(token.trim().as_bytes()).to_hex().to_string();
        let now = now_secs();

        match &self.backend {
            DbBackend::Sqlite(c) => {
                let conn = c.lock().map_err(|_| "DB lock poisoned".to_string())?;
                match conn.query_row(
                    "UPDATE _ailanm_resets SET used = 1 WHERE token_hash = ?1 AND used = 0 AND expires_at >= ?2 RETURNING email",
                    params![hash, now],
                    |row| row.get::<_, String>(0),
                ) {
                    Ok(email) => Ok(Some(email)),
                    Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
                    Err(e) => Err(format!("Reset token update error: {}", e)),
                }
            }
            DbBackend::Postgres(pool) => pool.with_pg(|pg| {
                let found = pg
                    .query_opt(
                        "UPDATE _ailanm_resets SET used = 1 WHERE token_hash = $1 AND used = 0 AND expires_at >= $2 RETURNING email",
                        &[&hash, &now],
                    )
                    .map_err(|e| format!("Reset token update error: {}", e))?;
                Ok(found.map(|row| row.get::<_, String>(0)))
            }),
        }
    }

    pub fn create_otp_keyed(
        &self,
        target: &str,
        ttl_secs: i64,
        hash: &str,
        code: String,
    ) -> Result<String, String> {
        let expires = now_secs().saturating_add(ttl_secs.max(1));
        let t = target.trim().to_lowercase();

        match &self.backend {
            DbBackend::Sqlite(c) => {
                let conn = c.lock().map_err(|_| "DB lock poisoned".to_string())?;
                conn.execute(
                    "INSERT INTO _ailanm_otps (target, otp_hash, expires_at, attempts) VALUES (?1, ?2, ?3, 0)
                     ON CONFLICT(target) DO UPDATE SET otp_hash=excluded.otp_hash, expires_at=excluded.expires_at, attempts=0",
                    params![t, hash, expires],
                )
                .map_err(|e| format!("OTP insert error: {}", e))?;
            }
            DbBackend::Postgres(pool) => pool.with_pg(|pg| {
                pg.execute(
                    "INSERT INTO _ailanm_otps (target, otp_hash, expires_at, attempts) VALUES ($1, $2, $3, 0)
                     ON CONFLICT(target) DO UPDATE SET otp_hash=EXCLUDED.otp_hash, expires_at=EXCLUDED.expires_at, attempts=0",
                    &[&t, &hash, &expires],
                )
                .map_err(|e| format!("OTP insert error: {}", e))?;
                Ok(())
            })?,
        }
        Ok(code)
    }

    pub fn generate_otp_code() -> String {
        use rand::{rngs::OsRng, RngCore};
        let num = loop {
            let mut buf = [0u8; 4];
            OsRng.fill_bytes(&mut buf);
            let r = u32::from_le_bytes(buf);
            if r < 4_294_000_000 {
                break r % 1_000_000;
            }
        };
        format!("{:06}", num)
    }

    pub fn verify_otp_hash(&self, target: &str, candidate: &str) -> Result<bool, String> {
        let t = target.trim().to_lowercase();
        let now = now_secs();

        match &self.backend {
            DbBackend::Sqlite(conn_m) => {
                let conn = conn_m.lock().map_err(|_| "DB lock poisoned".to_string())?;
                conn.execute("BEGIN IMMEDIATE", [])
                    .map_err(|e| format!("OTP transaction error: {}", e))?;
                let res: Result<bool, String> = (|| {
                    let found: Option<(String, i64, i64)> = match conn.query_row(
                        "SELECT otp_hash, expires_at, attempts FROM _ailanm_otps WHERE target = ?1",
                        params![t],
                        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                    ) {
                        Ok(row) => Some(row),
                        Err(rusqlite::Error::QueryReturnedNoRows) => None,
                        Err(e) => return Err(format!("OTP query error: {}", e)),
                    };
                    match found {
                        Some((otp_hash, exp, attempts)) if exp >= now && attempts < 5 => {
                            if crate::auth::constant_time_eq(candidate.as_bytes(), otp_hash.as_bytes()) {
                                let deleted = conn
                                    .execute("DELETE FROM _ailanm_otps WHERE target = ?1", params![t])
                                    .map_err(|e| format!("OTP delete error: {}", e))?;
                                Ok(deleted > 0)
                            } else {
                                conn.execute(
                                    "UPDATE _ailanm_otps SET attempts = attempts + 1 WHERE target = ?1",
                                    params![t],
                                )
                                .map_err(|e| format!("OTP attempts update error: {}", e))?;
                                Ok(false)
                            }
                        }
                        _ => Ok(false),
                    }
                })();
                if res.is_ok() {
                    conn.execute("COMMIT", [])
                        .map_err(|e| format!("OTP commit error: {}", e))?;
                } else {
                    let _ = conn.execute("ROLLBACK", []);
                }
                res
            }
            DbBackend::Postgres(pool) => pool.with_pg(|pg| {
                let mut tx = pg
                    .transaction()
                    .map_err(|e| format!("OTP transaction error: {}", e))?;
                let found = tx
                    .query_opt(
                        "SELECT otp_hash, expires_at, attempts FROM _ailanm_otps WHERE target = $1 FOR UPDATE",
                        &[&t],
                    )
                    .map_err(|e| format!("OTP query error: {}", e))?;
                let res = match found {
                    Some(row) => {
                        let otp_hash: String = row.get(0);
                        let exp: i64 = row.get(1);
                        let attempts: i32 = row.get(2);
                        if exp >= now && attempts < 5 {
                            if crate::auth::constant_time_eq(candidate.as_bytes(), otp_hash.as_bytes()) {
                                let deleted = tx
                                    .execute("DELETE FROM _ailanm_otps WHERE target = $1", &[&t])
                                    .map_err(|e| format!("OTP delete error: {}", e))?;
                                Ok(deleted > 0)
                            } else {
                                tx.execute(
                                    "UPDATE _ailanm_otps SET attempts = attempts + 1 WHERE target = $1",
                                    &[&t],
                                )
                                .map_err(|e| format!("OTP attempts update error: {}", e))?;
                                Ok(false)
                            }
                        } else {
                            Ok(false)
                        }
                    }
                    None => Ok(false),
                };
                if res.is_ok() {
                    tx.commit()
                        .map_err(|e| format!("OTP commit error: {}", e))?;
                }
                res
            }),
        }
    }

    pub fn log_audit(&self, actor: &str, action: &str, detail: &str) {
        let ts = now_secs();
        match &self.backend {
            DbBackend::Sqlite(c) => {
                if let Ok(conn) = c.lock() {
                    if let Err(e) = conn.execute(
                        "INSERT INTO _ailanm_audit (ts, actor, action, detail) VALUES (?1, ?2, ?3, ?4)",
                        params![ts, actor, action, detail],
                    ) {
                        eprintln!("[AUDIT WARN] SQLite audit log failed: {}", e);
                    }
                }
            }
            DbBackend::Postgres(pool) => {
                if let Err(e) = pool.with_pg(|pg| {
                    pg.execute(
                        "INSERT INTO _ailanm_audit (ts, actor, action, detail) VALUES ($1, $2, $3, $4)",
                        &[&ts, &actor, &action, &detail],
                    )
                    .map_err(|e| format!("Postgres audit log failed: {}", e))?;
                    Ok(())
                }) {
                    eprintln!("[AUDIT WARN] {}", e);
                }
            }
        }
    }

    pub fn kv_get(&self, key: &str) -> Result<Option<String>, String> {
        match &self.backend {
            DbBackend::Sqlite(c) => c.with_read(|conn| {
                match conn.query_row("SELECT v FROM _ailanm_kv WHERE k = ?1", params![key], |r| {
                    r.get(0)
                }) {
                    Ok(v) => Ok(Some(v)),
                    Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
                    Err(e) => Err(format!("SQLite kv_get error: {}", e)),
                }
            }),
            DbBackend::Postgres(pool) => pool.with_pg(|pg| {
                let row = pg
                    .query_opt("SELECT v FROM _ailanm_kv WHERE k = $1", &[&key])
                    .map_err(|e| format!("Postgres kv_get error: {}", e))?;
                Ok(row.map(|r| r.get(0)))
            }),
        }
    }

    pub fn kv_set(&self, key: &str, val: &str) -> Result<(), String> {
        match &self.backend {
            DbBackend::Sqlite(c) => {
                let conn = c.lock().map_err(|_| "DB lock poisoned".to_string())?;
                conn.execute(
                    "INSERT INTO _ailanm_kv (k, v) VALUES (?1, ?2) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                    params![key, val],
                )
                .map_err(|e| format!("DB kv_set error: {}", e))?;
                Ok(())
            }
            DbBackend::Postgres(pool) => pool.with_pg(|pg| {
                pg.execute(
                    "INSERT INTO _ailanm_kv (k, v) VALUES ($1, $2) ON CONFLICT(k) DO UPDATE SET v=EXCLUDED.v",
                    &[&key, &val],
                )
                .map_err(|e| format!("Postgres kv_set error: {}", e))?;
                Ok(())
            }),
        }
    }

    pub fn revoke_jti(&self, jti: &str, exp: i64) -> Result<(), String> {
        match &self.backend {
            DbBackend::Sqlite(c) => {
                let conn = c.lock().map_err(|_| "DB lock poisoned".to_string())?;
                conn.execute(
                    "INSERT INTO _ailanm_revoked (jti, exp) VALUES (?1, ?2) ON CONFLICT(jti) DO UPDATE SET exp=excluded.exp",
                    params![jti, exp],
                )
                .map_err(|e| format!("DB revoke_jti error: {}", e))?;
                Ok(())
            }
            DbBackend::Postgres(pool) => pool.with_pg(|pg| {
                pg.execute(
                    "INSERT INTO _ailanm_revoked (jti, exp) VALUES ($1, $2) ON CONFLICT(jti) DO UPDATE SET exp=EXCLUDED.exp",
                    &[&jti, &exp],
                )
                .map_err(|e| format!("Postgres revoke_jti error: {}", e))?;
                Ok(())
            }),
        }
    }

    pub fn is_jti_revoked(&self, jti: &str) -> Result<bool, String> {
        let now = now_secs();
        match &self.backend {
            DbBackend::Sqlite(c) => c.with_read(|conn| {
                match conn.query_row(
                    "SELECT 1 FROM _ailanm_revoked WHERE jti = ?1 AND exp >= ?2",
                    params![jti, now],
                    |_| Ok(()),
                ) {
                    Ok(()) => Ok(true),
                    Err(rusqlite::Error::QueryReturnedNoRows) => Ok(false),
                    Err(e) => Err(format!("SQLite revocation check error: {}", e)),
                }
            }),
            DbBackend::Postgres(pool) => pool.with_pg(|pg| {
                let row = pg
                    .query_opt(
                        "SELECT 1 FROM _ailanm_revoked WHERE jti = $1 AND exp >= $2",
                        &[&jti, &now],
                    )
                    .map_err(|e| e.to_string())?;
                Ok(row.is_some())
            }),
        }
    }

    pub fn purge_expired_resets(&self) {
        let now = now_secs();
        match &self.backend {
            DbBackend::Sqlite(c) => {
                if let Ok(conn) = c.lock() {
                    let _ = conn.execute(
                        "DELETE FROM _ailanm_resets WHERE used = 1 OR expires_at < ?1",
                        params![now],
                    );
                    let _ = conn.execute(
                        "DELETE FROM _ailanm_otps WHERE expires_at < ?1 OR attempts >= 5",
                        params![now],
                    );
                    let _ = conn.execute(
                        "DELETE FROM _ailanm_revoked WHERE exp < ?1",
                        params![now],
                    );
                }
            }
            DbBackend::Postgres(pool) => {
                let _ = pool.with_pg(|pg| {
                    let _ = pg.execute(
                        "DELETE FROM _ailanm_resets WHERE used = 1 OR expires_at < $1",
                        &[&now],
                    );
                    let _ = pg.execute(
                        "DELETE FROM _ailanm_otps WHERE expires_at < $1 OR attempts >= 5",
                        &[&now],
                    );
                    let _ = pg.execute(
                        "DELETE FROM _ailanm_revoked WHERE exp < $1",
                        &[&now],
                    );
                    Ok(())
                });
            }
        }
    }

    pub fn checkpoint(&self) {
        if let DbBackend::Sqlite(c) = &self.backend {
            if let Ok(conn) = c.lock() {
                let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
            }
        }
    }

    /// Re-encrypt all `◈VAULT1` fields in `_ailanm_records` from `old_sk` to `new_pk` in-place.
    /// Safe & idempotent on live WAL databases: fields already sealed under `new_pk` are skipped.
    pub fn rekey_vault_records(&self, old_sk: &str, new_pk: &str) -> Result<(usize, usize), String> {
        let old_sk_hex = old_sk
            .trim()
            .strip_prefix(crate::crypto::SK_PREFIX)
            .ok_or_else(|| "Invalid old Vault Private Key (expected ailanm_sk_ prefix)".to_string())?;
        let old_sk_bytes = zeroize::Zeroizing::new(
            hex::decode(old_sk_hex)
                .map_err(|_| "Invalid old Vault Private Key hex".to_string())?,
        );
        if old_sk_bytes.len() != 32 {
            return Err("Invalid old Vault Private Key length (must be 32 bytes)".into());
        }
        crate::crypto::vault_seal(new_pk, b"check")
            .map_err(|e| format!("Invalid new Vault Public Key: {}", e))?;

        let mut rows_updated = 0usize;
        let mut fields_rekeyed = 0usize;
        let mut fields_skipped = 0usize;

        match &self.backend {
            DbBackend::Sqlite(c) => {
                let conn = c.lock().map_err(|_| "DB lock poisoned".to_string())?;
                conn.execute("BEGIN IMMEDIATE", [])
                    .map_err(|e| format!("DB begin transaction error: {}", e))?;
                let res: Result<(), String> = (|| {
                    let rows: Vec<(i64, String)> = {
                        let mut stmt = conn
                            .prepare("SELECT id, data FROM _ailanm_records")
                            .map_err(|e| format!("DB prepare error: {}", e))?;
                        let collected = stmt
                            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                            .map_err(|e| format!("DB query error: {}", e))?
                            .collect::<Result<Vec<_>, _>>()
                            .map_err(|e| format!("DB row error: {}", e))?;
                        collected
                    };

                    for (id, data_str) in rows {
                        if let Ok(mut val) = serde_json::from_str::<Value>(&data_str) {
                            let mut changed = false;
                            rekey_json_val(
                                &mut val,
                                old_sk,
                                new_pk,
                                &mut fields_rekeyed,
                                &mut fields_skipped,
                                &mut changed,
                            )?;
                            if changed {
                                let new_str = serde_json::to_string(&val)
                                    .map_err(|e| format!("JSON serialize error: {}", e))?;
                                conn.execute(
                                    "UPDATE _ailanm_records SET data = ?1 WHERE id = ?2",
                                    params![new_str, id],
                                )
                                .map_err(|e| format!("DB update error: {}", e))?;
                                rows_updated += 1;
                            }
                        }
                    }
                    Ok(())
                })();
                if res.is_ok() {
                    conn.execute("COMMIT", [])
                        .map_err(|e| format!("DB commit error: {}", e))?;
                } else {
                    let _ = conn.execute("ROLLBACK", []);
                    res?;
                }
            }
            DbBackend::Postgres(pool) => pool.with_pg(|pg| {
                let mut tx = pg
                    .transaction()
                    .map_err(|e| format!("Postgres transaction error: {}", e))?;
                let rows = tx
                    .query("SELECT id, data FROM _ailanm_records FOR UPDATE", &[])
                    .map_err(|e| format!("Postgres query error: {}", e))?;
                for row in rows {
                    let id: i64 = row.get(0);
                    let mut val: Value = row.get(1);
                    let mut changed = false;
                    rekey_json_val(
                        &mut val,
                        old_sk,
                        new_pk,
                        &mut fields_rekeyed,
                        &mut fields_skipped,
                        &mut changed,
                    )?;
                    if changed {
                        tx.execute(
                            "UPDATE _ailanm_records SET data = $1 WHERE id = $2",
                            &[&val, &id],
                        )
                        .map_err(|e| format!("Postgres update error: {}", e))?;
                        rows_updated += 1;
                    }
                }
                tx.commit()
                    .map_err(|e| format!("Postgres commit error: {}", e))?;
                Ok(())
            })?,
        }
        if fields_skipped > 0 {
            eprintln!(
                "[REKEY-VAULT WARN] {} ◈VAULT1 field(s) could not be opened with the old key and were left unchanged.",
                fields_skipped
            );
        }
        Ok((rows_updated, fields_rekeyed))
    }
}

fn rekey_json_val(
    v: &mut Value,
    old_sk: &str,
    new_pk: &str,
    fields_rekeyed: &mut usize,
    fields_skipped: &mut usize,
    changed: &mut bool,
) -> Result<(), String> {
    match v {
        Value::String(s) => {
            if s.starts_with(crate::crypto::VAULT_MAGIC) {
                match crate::crypto::vault_open(old_sk, s) {
                    Ok(pt) => {
                        let new_ct = crate::crypto::vault_seal(new_pk, &pt)
                            .map_err(|e| format!("Vault re-seal error: {}", e))?;
                        *s = new_ct;
                        *fields_rekeyed += 1;
                        *changed = true;
                    }
                    Err(e) => {
                        *fields_skipped += 1;
                        eprintln!("[REKEY-VAULT WARN] Skipped ◈VAULT1 field that failed to open with old SK: {}", e);
                    }
                }
            }
        }
        Value::Array(arr) => {
            for item in arr {
                rekey_json_val(item, old_sk, new_pk, fields_rekeyed, fields_skipped, changed)?;
            }
        }
        Value::Object(map) => {
            for (_, val) in map.iter_mut() {
                rekey_json_val(val, old_sk, new_pk, fields_rekeyed, fields_skipped, changed)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn scalar_eq(a: &Value, b: &Value) -> bool {
    if a == b {
        return true;
    }
    match (a, b) {
        (Value::String(s), Value::Number(n)) | (Value::Number(n), Value::String(s)) => {
            *s == n.to_string()
        }
        (Value::String(s), Value::Bool(bv)) | (Value::Bool(bv), Value::String(s)) => {
            (*bv && s == "true") || (!*bv && s == "false")
        }
        _ => false,
    }
}

fn matches_filter(obj: &Map<String, Value>, filter: &Map<String, Value>) -> bool {
    for (k, fv) in filter {
        if matches!(k.as_str(), "_search" | "_limit" | "_offset" | "_asc") {
            continue;
        }
        match obj.get(k) {
            Some(ov) if scalar_eq(ov, fv) => {}
            _ => return false,
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_db_crud_and_reset_token() {
        let db = Database::open(":memory:").unwrap();
        let mut row = Map::new();
        row.insert("email".into(), Value::String("alice@example.com".into()));
        row.insert("role".into(), Value::String("user".into()));
        let id = db.insert("users", row).unwrap();
        assert!(id > 0);

        let mut filter = Map::new();
        filter.insert("email".into(), Value::String("alice@example.com".into()));
        let found = db.select("users", &filter).unwrap();
        assert_eq!(found.len(), 1);

        let mut upd = Map::new();
        upd.insert("role".into(), Value::String("admin".into()));
        assert_eq!(db.update("users", &filter, &upd).unwrap(), 1);

        let found2 = db.select("users", &filter).unwrap();
        assert_eq!(found2[0]["role"], "admin");

        let tok = db.create_reset_token("alice@example.com", 900).unwrap();
        assert_eq!(db.consume_reset_token(&tok).unwrap(), Some("alice@example.com".into()));
        assert_eq!(db.consume_reset_token(&tok).unwrap(), None);

        let auth = crate::auth::AuthEngine::new_ephemeral();
        let otp = Database::generate_otp_code();
        assert_eq!(otp.len(), 6);
        let otp_mac = auth.otp_mac("alice@example.com", &otp);
        db.create_otp_keyed("alice@example.com", 300, &otp_mac, otp.clone()).unwrap();
        assert!(db.verify_otp_hash("alice@example.com", &auth.otp_mac("alice@example.com", &otp)).unwrap());
        assert!(!db.verify_otp_hash("alice@example.com", &auth.otp_mac("alice@example.com", &otp)).unwrap());

        let otp2 = Database::generate_otp_code();
        let otp2_mac = auth.otp_mac("bob@example.com", &otp2);
        db.create_otp_keyed("bob@example.com", 300, &otp2_mac, otp2.clone()).unwrap();
        let bad_mac = auth.otp_mac("bob@example.com", "000000");
        for _ in 0..5 {
            assert!(!db.verify_otp_hash("bob@example.com", &bad_mac).unwrap());
        }
        assert!(!db.verify_otp_hash("bob@example.com", &otp2_mac).unwrap());
    }

    #[test]
    fn test_rekey_vault_records() {
        let db = Database::open(":memory:").unwrap();
        let (old_pk, old_sk) = crate::crypto::generate_vault_keypair();
        let (new_pk, new_sk) = crate::crypto::generate_vault_keypair();

        let mut r1 = Map::new();
        r1.insert("secret".into(), Value::String(crate::crypto::vault_seal(&old_pk, b"alpha").unwrap()));
        db.insert("vault_items", r1).unwrap();

        let mut r2 = Map::new();
        r2.insert("secret".into(), Value::String(crate::crypto::vault_seal(&new_pk, b"already_new").unwrap()));
        db.insert("vault_items", r2).unwrap();

        let (rows_upd, fields_upd) = db.rekey_vault_records(&old_sk, &new_pk).unwrap();
        assert_eq!(rows_upd, 1);
        assert_eq!(fields_upd, 1);

        let all = db.select("vault_items", &Map::new()).unwrap();
        for row in all {
            let ct = row["secret"].as_str().unwrap();
            assert!(crate::crypto::vault_open(&new_sk, ct).is_ok());
            assert!(crate::crypto::vault_open(&old_sk, ct).is_err());
        }
    }

    #[test]
    fn postgres_tls_connector_and_sslmode_parse() {
        let _connector = pg_tls_connector();
        assert_eq!(
            parse_sslmode("postgres://user:pass@localhost/db?sslmode=disable").as_deref(),
            Some("disable")
        );
        assert_eq!(
            parse_sslmode("postgres://user:sslmode=disable@prod/db?sslmode=require").as_deref(),
            Some("require")
        );
        assert_eq!(
            parse_sslmode("host=localhost dbname=app sslmode=disable").as_deref(),
            Some("disable")
        );
        assert_eq!(parse_sslmode("postgres://user:sslmode=disable@prod/db"), None);
    }
}
