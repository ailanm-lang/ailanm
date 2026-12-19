use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use postgres::fallible_iterator::FallibleIterator;
use postgres::{Client as PgClient, NoTls};
use rand::{rngs::OsRng, RngCore};
use rusqlite::{params, Connection, OpenFlags};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::ThreadId;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

pub(crate) fn zeroize_json_value(v: &mut Value) {
    match v {
        Value::String(s) => s.zeroize(),
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                zeroize_json_value(item);
            }
            arr.clear();
        }
        Value::Object(map) => {
            for (_, val) in map.iter_mut() {
                zeroize_json_value(val);
            }
            map.clear();
        }
        _ => {}
    }
}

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

    fn checkout_raw(&self) -> Result<PgClient, String> {
        let mut guard = self.checkout()?;
        guard
            .client
            .take()
            .ok_or_else(|| "Missing pooled Postgres connection".to_string())
    }

    fn return_client(&self, client: PgClient) {
        let (lock, cvar) = &*self.inner;
        if let Ok(mut st) = lock.lock() {
            if !client.is_closed() && st.idle.len() < self.max_conns {
                st.idle.push((client, Instant::now()));
            }
            cvar.notify_one();
        }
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


const DB_ENC_PREFIX: &str = "◈ENC1:";

#[derive(Clone)]
pub struct DbCryptoConfig {
    pub mac_key: Zeroizing<[u8; 32]>,
    pub enc_key: Zeroizing<[u8; 32]>,
    pub audit_key: Zeroizing<[u8; 32]>,
    pub encrypt_rows: bool,
    pub allow_unsigned: bool,
}

fn canonicalize_value(v: &Value) -> Value {
    match v {
        Value::Object(map) => {
            let mut sorted: BTreeMap<String, Value> = BTreeMap::new();
            for (k, val) in map {
                sorted.insert(k.clone(), canonicalize_value(val));
            }
            let mut out = Map::new();
            for (k, val) in sorted {
                out.insert(k, val);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_value).collect()),
        other => other.clone(),
    }
}

pub fn canonical_json_string(v: &Value) -> Result<String, String> {
    serde_json::to_string(&canonicalize_value(v))
        .map_err(|e| format!("Canonical JSON serialize error: {}", e))
}

fn compute_row_mac(mac_key: &[u8; 32], table: &str, id: i64, canonical_json: &str) -> String {
    let mut msg = Vec::with_capacity(32 + table.len() + canonical_json.len());
    msg.extend_from_slice(b"ailanm_rec_v1\0");
    msg.extend_from_slice(table.as_bytes());
    msg.push(0);
    msg.extend_from_slice(id.to_string().as_bytes());
    msg.push(0);
    msg.extend_from_slice(canonical_json.as_bytes());
    blake3::keyed_hash(mac_key, &msg).to_hex().to_string()
}

fn verify_row_mac(
    mac_key: &[u8; 32],
    table: &str,
    id: i64,
    canonical_json: &str,
    stored_mac: &str,
) -> bool {
    if stored_mac.is_empty() {
        return false;
    }
    let expected = compute_row_mac(mac_key, table, id, canonical_json);
    expected.len() == stored_mac.len()
        && bool::from(expected.as_bytes().ct_eq(stored_mac.as_bytes()))
}

fn encrypt_row_envelope(
    enc_key: &[u8; 32],
    table: &str,
    id: i64,
    plaintext_canonical: &str,
) -> Result<Value, String> {
    let cipher = XChaCha20Poly1305::new(enc_key.into());
    let mut nonce_bytes = [0u8; 24];
    OsRng.fill_bytes(&mut nonce_bytes);
    let aad = format!("ailanm_enc1\0{}\0{}", table, id);
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext_canonical.as_bytes(),
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| "DB row encryption failed".to_string())?;
    let mut raw = Vec::with_capacity(24 + ct.len());
    raw.extend_from_slice(&nonce_bytes);
    raw.extend_from_slice(&ct);
    let mut env = Map::new();
    env.insert(
        "_enc".to_string(),
        Value::String(format!("{}{}", DB_ENC_PREFIX, hex::encode(raw))),
    );
    Ok(Value::Object(env))
}

fn decrypt_row_envelope(
    enc_key: &[u8; 32],
    table: &str,
    id: i64,
    stored_val: &Value,
) -> Result<Option<Value>, String> {
    let Some(enc_str) = stored_val
        .as_object()
        .and_then(|m| m.get("_enc"))
        .and_then(|v| v.as_str())
    else {
        return Ok(None);
    };
    let Some(hex_body) = enc_str.strip_prefix(DB_ENC_PREFIX) else {
        return Ok(None);
    };
    let raw = Zeroizing::new(
        hex::decode(hex_body).map_err(|_| "Corrupt ◈ENC1 hex payload".to_string())?,
    );
    if raw.len() <= 24 {
        return Err("Truncated ◈ENC1 payload".to_string());
    }
    let (nonce_bytes, ct) = raw.split_at(24);
    let cipher = XChaCha20Poly1305::new(enc_key.into());
    let aad = format!("ailanm_enc1\0{}\0{}", table, id);
    let pt = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(nonce_bytes),
                Payload {
                    msg: ct,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| "◈ENC1 decryption/auth failed (tampered or wrong key)".to_string())?,
    );
    let val: Value = serde_json::from_slice(&pt)
        .map_err(|_| "Decrypted ◈ENC1 payload is not valid JSON".to_string())?;
    Ok(Some(val))
}

fn encrypt_audit_detail(
    enc_key: &[u8; 32],
    ts: i64,
    action: &str,
    detail: &str,
) -> Result<String, String> {
    let cipher = XChaCha20Poly1305::new(enc_key.into());
    let mut nonce_bytes = [0u8; 24];
    OsRng.fill_bytes(&mut nonce_bytes);
    let aad = format!("ailanm_audit1\0{}\0{}", ts, action);
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: detail.as_bytes(),
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| "Audit detail encryption failed".to_string())?;
    let mut raw = Zeroizing::new(Vec::with_capacity(24 + ct.len()));
    raw.extend_from_slice(&nonce_bytes);
    raw.extend_from_slice(&ct);
    Ok(format!("{}{}", DB_ENC_PREFIX, hex::encode(&*raw)))
}

fn decrypt_audit_detail(
    enc_key: &[u8; 32],
    ts: i64,
    action: &str,
    stored: &str,
) -> Result<String, String> {
    let Some(hex_body) = stored.strip_prefix(DB_ENC_PREFIX) else {
        return Ok(stored.to_string());
    };
    let raw = Zeroizing::new(
        hex::decode(hex_body).map_err(|_| "Corrupt ◈ENC1 audit hex payload".to_string())?,
    );
    if raw.len() <= 24 {
        return Err("Truncated ◈ENC1 audit payload".to_string());
    }
    let (nonce_bytes, ct) = raw.split_at(24);
    let cipher = XChaCha20Poly1305::new(enc_key.into());
    let aad = format!("ailanm_audit1\0{}\0{}", ts, action);
    let pt = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(nonce_bytes),
                Payload {
                    msg: ct,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| "◈ENC1 audit decryption/auth failed (tampered or wrong key)".to_string())?,
    );
    String::from_utf8(pt.to_vec())
        .map_err(|_| "Decrypted ◈ENC1 audit detail is not valid UTF-8".to_string())
}

fn compute_audit_chain_mac(
    audit_key: &[u8; 32],
    prev_mac: &str,
    ts: i64,
    actor: &str,
    action: &str,
    detail: &str,
) -> String {
    let msg = format!("{}\0{}\0{}\0{}\0{}", prev_mac, ts, actor, action, detail);
    blake3::keyed_hash(audit_key, msg.as_bytes())
        .to_hex()
        .to_string()
}

fn decode_verified_row(
    crypto: Option<&DbCryptoConfig>,
    table: &str,
    id: i64,
    stored_val: Value,
    stored_mac: &str,
) -> Option<Map<String, Value>> {
    if let Some(cfg) = crypto {
        let canon = Zeroizing::new(canonical_json_string(&stored_val).ok()?);
        if stored_mac.is_empty() {
            if !cfg.allow_unsigned {
                eprintln!(
                    "[SECURITY] Rejected unsigned DB row tbl={} id={} (run `ailanm sign-db` to sign legacy rows)",
                    table, id
                );
                return None;
            }
        } else if !verify_row_mac(&cfg.mac_key, table, id, &canon, stored_mac) {
            eprintln!(
                "[SECURITY] TAMPER DETECTED: DB row MAC mismatch on tbl={} id={}; row rejected",
                table, id
            );
            return None;
        }
        match decrypt_row_envelope(&cfg.enc_key, table, id, &stored_val) {
            Ok(Some(Value::Object(obj))) => return Some(obj),
            Ok(Some(_)) => return None,
            Ok(None) => {}
            Err(e) => {
                eprintln!(
                    "[SECURITY] TAMPER DETECTED: {} on tbl={} id={}; row rejected",
                    e, table, id
                );
                return None;
            }
        }
    }
    match stored_val {
        Value::Object(obj) => Some(obj),
        _ => None,
    }
}

#[derive(Clone)]
struct SqliteWriteGate {
    inner: Arc<(Mutex<Option<ThreadId>>, Condvar)>,
}

impl SqliteWriteGate {
    fn new() -> Self {
        Self {
            inner: Arc::new((Mutex::new(None), Condvar::new())),
        }
    }

    fn is_owner(&self) -> bool {
        let me = std::thread::current().id();
        self.inner
            .0
            .lock()
            .map(|g| *g == Some(me))
            .unwrap_or(false)
    }

    fn acquire_tx(&self) -> Result<(), String> {
        let me = std::thread::current().id();
        let mut g = self
            .inner
            .0
            .lock()
            .map_err(|_| "SQLite tx gate poisoned".to_string())?;
        while let Some(owner) = *g {
            if owner == me {
                return Err("Nested tx { ... } is not supported".to_string());
            }
            g = self
                .inner
                .1
                .wait(g)
                .map_err(|_| "SQLite tx gate poisoned".to_string())?;
        }
        *g = Some(me);
        Ok(())
    }

    fn release_tx(&self) {
        if let Ok(mut g) = self.inner.0.lock() {
            if *g == Some(std::thread::current().id()) {
                *g = None;
                self.inner.1.notify_all();
            }
        }
    }

    fn wait_non_tx(&self) -> Result<(), String> {
        let me = std::thread::current().id();
        let mut g = self
            .inner
            .0
            .lock()
            .map_err(|_| "SQLite tx gate poisoned".to_string())?;
        while let Some(owner) = *g {
            if owner == me {
                return Ok(());
            }
            g = self
                .inner
                .1
                .wait(g)
                .map_err(|_| "SQLite tx gate poisoned".to_string())?;
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct SqlitePool {
    writer: Arc<Mutex<Connection>>,
    readers: Option<SqliteReadPool>,
    tx_gate: SqliteWriteGate,
}

impl SqlitePool {
    fn lock(&self) -> std::sync::LockResult<std::sync::MutexGuard<'_, Connection>> {
        let _ = self.tx_gate.wait_non_tx();
        self.writer.lock()
    }

    fn in_tx(&self) -> bool {
        self.tx_gate.is_owner()
    }

    fn with_read<F, R>(&self, f: F) -> Result<R, String>
    where
        F: FnOnce(&Connection) -> Result<R, String>,
    {
        if self.tx_gate.is_owner() {
            let conn = self
                .writer
                .lock()
                .map_err(|_| "DB lock poisoned".to_string())?;
            return f(&conn);
        }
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
    PgTx(Arc<Mutex<Option<PgClient>>>),
}

impl DbBackend {
    fn with_pg_conn<F, R>(&self, f: F) -> Result<R, String>
    where
        F: FnOnce(&mut PgClient, bool) -> Result<R, String>,
    {
        match self {
            DbBackend::Postgres(pool) => pool.with_pg(|pg| f(pg, false)),
            DbBackend::PgTx(cell) => {
                let mut g = cell
                    .lock()
                    .map_err(|_| "Postgres tx lock poisoned".to_string())?;
                let pg = g
                    .as_mut()
                    .ok_or_else(|| "Postgres transaction already closed".to_string())?;
                f(pg, true)
            }
            DbBackend::Sqlite(_) => Err("Not a Postgres backend".to_string()),
        }
    }
}

pub enum DbTxGuard {
    Sqlite {
        pool: SqlitePool,
        committed: bool,
    },
    Pg {
        pool: PgPool,
        cell: Arc<Mutex<Option<PgClient>>>,
        committed: bool,
    },
}

impl DbTxGuard {
    pub fn commit(mut self) -> Result<(), String> {
        match &mut self {
            DbTxGuard::Sqlite { pool, committed } => {
                let conn = pool
                    .writer
                    .lock()
                    .map_err(|_| "DB lock poisoned".to_string())?;
                conn.execute("COMMIT", [])
                    .map_err(|e| format!("DB tx commit error: {}", e))?;
                *committed = true;
                drop(conn);
                pool.tx_gate.release_tx();
                Ok(())
            }
            DbTxGuard::Pg {
                pool,
                cell,
                committed,
            } => {
                let mut guard = cell
                    .lock()
                    .map_err(|_| "Postgres tx lock poisoned".to_string())?;
                if let Some(mut c) = guard.take() {
                    c.batch_execute("COMMIT")
                        .map_err(|e| format!("Postgres tx commit error: {}", e))?;
                    *committed = true;
                    pool.return_client(c);
                }
                Ok(())
            }
        }
    }
}

impl Drop for DbTxGuard {
    fn drop(&mut self) {
        match self {
            DbTxGuard::Sqlite { pool, committed } => {
                if !*committed {
                    if let Ok(conn) = pool.writer.lock() {
                        let _ = conn.execute("ROLLBACK", []);
                    }
                    pool.tx_gate.release_tx();
                }
            }
            DbTxGuard::Pg {
                pool,
                cell,
                committed,
            } => {
                if *committed {
                    return;
                }
                let Ok(mut guard) = cell.lock() else {
                    return;
                };
                if let Some(mut c) = guard.take() {
                    let _ = c.batch_execute("ROLLBACK");
                    pool.return_client(c);
                }
            }
        }
    }
}

#[derive(Clone)]
pub struct Database {
    backend: DbBackend,
    crypto: Option<DbCryptoConfig>,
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

pub type AuditLogEntry = (i64, i64, String, String, String);

pub struct VerifyDbReport {
    pub records_ok: usize,
    pub audits_ok: usize,
    pub audit_rows: Vec<AuditLogEntry>,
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

        let _ = conn.execute(
            "ALTER TABLE _ailanm_records ADD COLUMN row_mac TEXT NOT NULL DEFAULT ''",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE _ailanm_audit ADD COLUMN chain_mac TEXT NOT NULL DEFAULT ''",
            [],
        );

        let path_str = path_ref.to_string_lossy();
        let is_memory = path_ref == Path::new(":memory:") || path_str.starts_with("file::memory:");
        #[cfg(unix)]
        if !is_memory {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path_ref, std::fs::Permissions::from_mode(0o600));
            for suffix in ["-wal", "-shm"] {
                let sidecar = PathBuf::from(format!("{}{}", path_str, suffix));
                if sidecar.exists() {
                    let _ = std::fs::set_permissions(&sidecar, std::fs::Permissions::from_mode(0o600));
                }
            }
        }
        let readers = if is_memory {
            None
        } else {
            Some(SqliteReadPool::new(path_ref.to_path_buf()))
        };
        Ok(Self {
            backend: DbBackend::Sqlite(SqlitePool {
                writer: Arc::new(Mutex::new(conn)),
                readers,
                tx_gate: SqliteWriteGate::new(),
            }),
            crypto: None,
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

        client
            .batch_execute(
                "ALTER TABLE _ailanm_records ADD COLUMN IF NOT EXISTS row_mac TEXT NOT NULL DEFAULT '';
                 ALTER TABLE _ailanm_audit ADD COLUMN IF NOT EXISTS chain_mac TEXT NOT NULL DEFAULT '';",
            )
            .map_err(|e| format!("Postgres migration error: {}", e))?;

        Ok(Self {
            backend: DbBackend::Postgres(PgPool::new(dsn.to_string(), client)),
            crypto: None,
        })
    }

    pub fn with_crypto(mut self, cfg: DbCryptoConfig) -> Self {
        self.crypto = Some(cfg);
        self
    }

    pub fn pg_dsn(&self) -> Option<&str> {
        match &self.backend {
            DbBackend::Postgres(pool) => Some(&pool.dsn),
            _ => None,
        }
    }

    pub fn pg_notify(&self, channel: &str, payload: &str) -> Result<(), String> {
        match &self.backend {
            DbBackend::Postgres(pool) => pool.with_pg(|pg| {
                pg.execute("SELECT pg_notify($1, $2)", &[&channel, &payload])
                    .map_err(|e| format!("Postgres NOTIFY error: {}", e))?;
                Ok(())
            }),
            _ => Ok(()),
        }
    }

    pub fn spawn_pg_listener<F>(dsn: String, channel: String, on_msg: F)
    where
        F: Fn(String) + Send + 'static,
    {
        if !valid_ident(&channel) {
            return;
        }
        std::thread::spawn(move || {
            let listen_sql = format!("LISTEN {}", channel);
            loop {
                match connect_pg(&dsn) {
                    Ok(mut client) => {
                        if let Err(e) = client.batch_execute(&listen_sql) {
                            eprintln!("[WS BUS WARN] Postgres LISTEN failed: {}", e);
                            std::thread::sleep(Duration::from_secs(2));
                            continue;
                        }
                        let mut iter = client.notifications();
                        loop {
                            match iter.blocking_iter().next() {
                                Ok(Some(note)) => {
                                    on_msg(note.payload().to_string());
                                }
                                Ok(None) => break,
                                Err(e) => {
                                    eprintln!("[WS BUS WARN] Postgres listener error: {}", e);
                                    break;
                                }
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("[WS BUS WARN] Postgres listener connect error: {}", e);
                    }
                }
                std::thread::sleep(Duration::from_secs(2));
            }
        });
    }

    pub fn begin_tx(&self) -> Result<(Database, DbTxGuard), String> {
        match &self.backend {
            DbBackend::Sqlite(pool) => {
                pool.tx_gate.acquire_tx()?;
                let conn = match pool.writer.lock() {
                    Ok(c) => c,
                    Err(_) => {
                        pool.tx_gate.release_tx();
                        return Err("DB lock poisoned".to_string());
                    }
                };
                if let Err(e) = conn.execute("BEGIN IMMEDIATE", []) {
                    drop(conn);
                    pool.tx_gate.release_tx();
                    return Err(format!("DB begin tx error: {}", e));
                }
                Ok((
                    self.clone(),
                    DbTxGuard::Sqlite {
                        pool: pool.clone(),
                        committed: false,
                    },
                ))
            }
            DbBackend::Postgres(pool) => {
                let mut client = pool.checkout_raw()?;
                if let Err(e) = client.batch_execute("BEGIN") {
                    pool.return_client(client);
                    return Err(format!("Postgres begin tx error: {}", e));
                }
                let cell = Arc::new(Mutex::new(Some(client)));
                Ok((
                    Database {
                        backend: DbBackend::PgTx(Arc::clone(&cell)),
                        crypto: self.crypto.clone(),
                    },
                    DbTxGuard::Pg {
                        pool: pool.clone(),
                        cell,
                        committed: false,
                    },
                ))
            }
            DbBackend::PgTx(_) => Err("Nested tx { ... } is not supported".to_string()),
        }
    }

    pub fn insert(&self, table: &str, fields: Map<String, Value>) -> Result<i64, String> {
        if !valid_ident(table) {
            return Err(format!("Invalid table identifier: {}", table));
        }
        let ts = now_secs();
        let mut plain_val = Value::Object(fields);
        let plain_canon = Zeroizing::new(canonical_json_string(&plain_val)?);
        let res = match &self.backend {
            DbBackend::Sqlite(c) => {
                let conn = c.lock().map_err(|_| "DB lock poisoned".to_string())?;
                let in_outer = c.in_tx();
                if self.crypto.is_some() {
                    if in_outer {
                        conn.execute("SAVEPOINT ailanm_ins_sp", [])
                            .map_err(|e| format!("DB savepoint error: {}", e))?;
                    } else {
                        conn.execute("BEGIN IMMEDIATE", [])
                            .map_err(|e| format!("DB begin tx error: {}", e))?;
                    }
                }
                let res: Result<i64, String> = (|| {
                    let initial_data = if self.crypto.as_ref().is_some_and(|cfg| cfg.encrypt_rows) {
                        "{}".to_string()
                    } else {
                        plain_canon.as_str().to_string()
                    };
                    conn.execute(
                        "INSERT INTO _ailanm_records (tbl, data, created_at, row_mac) VALUES (?1, ?2, ?3, '')",
                        params![table, initial_data, ts],
                    )
                    .map_err(|e| format!("DB insert error: {}", e))?;
                    let id = conn.last_insert_rowid();
                    if let Some(ref cfg) = self.crypto {
                        let stored_str = if cfg.encrypt_rows {
                            let env = encrypt_row_envelope(&cfg.enc_key, table, id, &plain_canon)?;
                            canonical_json_string(&env)?
                        } else {
                            plain_canon.as_str().to_string()
                        };
                        let mac = compute_row_mac(&cfg.mac_key, table, id, &stored_str);
                        conn.execute(
                            "UPDATE _ailanm_records SET data = ?1, row_mac = ?2 WHERE id = ?3",
                            params![stored_str, mac, id],
                        )
                        .map_err(|e| format!("DB mac update error: {}", e))?;
                    }
                    Ok(id)
                })();
                if self.crypto.is_some() {
                    match res {
                        Ok(id) => {
                            if in_outer {
                                conn.execute("RELEASE SAVEPOINT ailanm_ins_sp", [])
                                    .map_err(|e| format!("DB release savepoint error: {}", e))?;
                            } else {
                                conn.execute("COMMIT", [])
                                    .map_err(|e| format!("DB commit error: {}", e))?;
                            }
                            Ok(id)
                        }
                        Err(e) => {
                            if in_outer {
                                let _ = conn.execute("ROLLBACK TO SAVEPOINT ailanm_ins_sp", []);
                                let _ = conn.execute("RELEASE SAVEPOINT ailanm_ins_sp", []);
                            } else {
                                let _ = conn.execute("ROLLBACK", []);
                            }
                            Err(e)
                        }
                    }
                } else {
                    res
                }
            }
            DbBackend::Postgres(_) | DbBackend::PgTx(_) => self.backend.with_pg_conn(|pg, _in_tx| {
                let initial_val = if self.crypto.as_ref().is_some_and(|cfg| cfg.encrypt_rows) {
                    Value::Object(Map::new())
                } else {
                    plain_val.clone()
                };
                let row = pg
                    .query_one(
                        "INSERT INTO _ailanm_records (tbl, data, created_at, row_mac) VALUES ($1, $2, $3, '') RETURNING id",
                        &[&table, &initial_val, &ts],
                    )
                    .map_err(|e| format!("Postgres insert error: {}", e))?;
                let id: i64 = row.get(0);
                if let Some(ref cfg) = self.crypto {
                    let stored_val = if cfg.encrypt_rows {
                        encrypt_row_envelope(&cfg.enc_key, table, id, &plain_canon)?
                    } else {
                        plain_val.clone()
                    };
                    let stored_canon = canonical_json_string(&stored_val)?;
                    let mac = compute_row_mac(&cfg.mac_key, table, id, &stored_canon);
                    pg.execute(
                        "UPDATE _ailanm_records SET data = $1, row_mac = $2 WHERE id = $3",
                        &[&stored_val, &mac, &id],
                    )
                    .map_err(|e| format!("Postgres mac update error: {}", e))?;
                }
                Ok(id)
            }),
        };
        zeroize_json_value(&mut plain_val);
        res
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
                let encrypt_active = self.crypto.as_ref().is_some_and(|cfg| cfg.encrypt_rows);
                let mut can_push_limit = search_q.is_none() && self.crypto.is_none();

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
                    } else if valid_ident(k) && !encrypt_active {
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
                    "SELECT id, data, created_at, row_mac FROM _ailanm_records WHERE {} ORDER BY id {}",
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
                    let data_str: Zeroizing<String> = Zeroizing::new(row.get(1).map_err(|e| e.to_string())?);
                    let created_at: i64 = row.get(2).map_err(|e| e.to_string())?;
                    let row_mac: String = row.get(3).unwrap_or_default();
                    if let Ok(stored_val) = serde_json::from_str::<Value>(&data_str) {
                        let Some(mut obj) = decode_verified_row(
                            self.crypto.as_ref(),
                            table,
                            id,
                            stored_val,
                            &row_mac,
                        ) else {
                            continue;
                        };
                        obj.insert("id".to_string(), Value::from(id));
                        obj.entry("created_at".to_string())
                            .or_insert_with(|| Value::from(created_at));
                        let matched = matches_filter(&obj, filter)
                            && match search_q {
                                Some(ref q) => obj.values().any(|v| v.to_string().to_lowercase().contains(q)),
                                None => true,
                            };
                        if !matched {
                            for (_, mut v) in obj {
                                zeroize_json_value(&mut v);
                            }
                            continue;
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
                Ok(push_sql_pag)
                })?;
                if pushed {
                    return Ok(results);
                }
            }
            DbBackend::Postgres(_) | DbBackend::PgTx(_) => {
                let encrypt_active = self.crypto.as_ref().is_some_and(|cfg| cfg.encrypt_rows);
                let sql_lim: Option<i64> = limit.map(|l| l as i64);
                let sql_off: i64 = offset as i64;
                let mut pg_filter = Map::new();
                let mut id_filter: Option<i64> = None;
                let mut created_filter: Option<i64> = None;
                let mut can_push_all = search_q.is_none() && self.crypto.is_none();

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
                    } else if valid_ident(k) && !encrypt_active {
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

                let raw_rows: Vec<(i64, Value, i64, String)> = self.backend.with_pg_conn(|pg, _| {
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
                        "SELECT id, data, created_at, row_mac FROM _ailanm_records WHERE {} ORDER BY id {}",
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
                        .map(|r| (r.get(0), r.get(1), r.get(2), r.get::<_, String>(3)))
                        .collect())
                })?;

                for (id, data_val, created_at, row_mac) in raw_rows {
                    if let Some(mut obj) = decode_verified_row(
                        self.crypto.as_ref(),
                        table,
                        id,
                        data_val,
                        &row_mac,
                    ) {
                        obj.insert("id".to_string(), Value::from(id));
                        obj.entry("created_at".to_string())
                            .or_insert_with(|| Value::from(created_at));
                        let matched = matches_filter(&obj, filter)
                            && match search_q {
                                Some(ref q) => obj.values().any(|v| v.to_string().to_lowercase().contains(q)),
                                None => true,
                            };
                        if !matched {
                            for (_, mut v) in obj {
                                zeroize_json_value(&mut v);
                            }
                            continue;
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
                if push_pg_pag {
                    return Ok(results);
                }
            }
        }

        if offset > 0 {
            if offset >= results.len() {
                for mut r in results {
                    zeroize_json_value(&mut r);
                }
                return Ok(Vec::new());
            }
            let kept = results.split_off(offset);
            for mut dropped in results {
                zeroize_json_value(&mut dropped);
            }
            results = kept;
        }
        if let Some(lim) = limit {
            if results.len() > lim {
                let tail = results.split_off(lim);
                for mut dropped in tail {
                    zeroize_json_value(&mut dropped);
                }
            }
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
        if !has_field_filter && !has_search && self.crypto.is_none() {
            return match &self.backend {
                DbBackend::Sqlite(c) => c.with_read(|conn| {
                    conn.query_row(
                        "SELECT COUNT(*) FROM _ailanm_records WHERE tbl = ?1",
                        params![table],
                        |r| r.get::<_, i64>(0),
                    )
                    .map_err(|e| format!("DB count error: {}", e))
                }),
                DbBackend::Postgres(_) | DbBackend::PgTx(_) => self.backend.with_pg_conn(|pg, _| {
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
        let encrypt_active = self.crypto.as_ref().is_some_and(|cfg| cfg.encrypt_rows);

        match &self.backend {
            DbBackend::Sqlite(c) => {
                let conn = c.lock().map_err(|_| "DB lock poisoned".to_string())?;
                let in_outer = c.in_tx();
                if in_outer {
                    conn.execute("SAVEPOINT ailanm_upd_sp", [])
                        .map_err(|e| format!("DB savepoint error: {}", e))?;
                } else {
                    conn.execute("BEGIN IMMEDIATE", [])
                        .map_err(|e| format!("DB begin transaction error: {}", e))?;
                }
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
                        } else if valid_ident(k) && !encrypt_active {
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
                        "SELECT id, data, created_at, row_mac FROM _ailanm_records WHERE {}",
                        where_clauses.join(" AND ")
                    );
                    let rows: Vec<(i64, String, i64, String)> = {
                        let mut stmt = conn
                            .prepare(&sql)
                            .map_err(|e| format!("DB prepare error: {}", e))?;
                        let collected = stmt
                            .query_map(rusqlite::params_from_iter(bind_vals.iter()), |row| {
                                Ok((
                                    row.get(0)?,
                                    row.get(1)?,
                                    row.get(2)?,
                                    row.get::<_, String>(3).unwrap_or_default(),
                                ))
                            })
                            .map_err(|e| format!("DB query error: {}", e))?
                            .collect::<Result<Vec<_>, _>>()
                            .map_err(|e| format!("DB row error: {}", e))?;
                        collected
                    };

                    let mut count = 0usize;
                    for (id, data_str, created_at, row_mac) in rows {
                        if let Ok(stored_val) = serde_json::from_str::<Value>(&data_str) {
                            let Some(mut obj) = decode_verified_row(
                                self.crypto.as_ref(),
                                table,
                                id,
                                stored_val,
                                &row_mac,
                            ) else {
                                continue;
                            };
                            let mut with_id = obj.clone();
                            with_id.insert("id".to_string(), Value::from(id));
                            with_id
                                .entry("created_at".to_string())
                                .or_insert_with(|| Value::from(created_at));
                            if matches_filter(&with_id, filter) {
                                for (k, v) in updates {
                                    obj.insert(k.clone(), v.clone());
                                }
                                let plain_canon = canonical_json_string(&Value::Object(obj))?;
                                let (new_str, new_mac) = if let Some(ref cfg) = self.crypto {
                                    let stored = if cfg.encrypt_rows {
                                        let env = encrypt_row_envelope(
                                            &cfg.enc_key,
                                            table,
                                            id,
                                            &plain_canon,
                                        )?;
                                        canonical_json_string(&env)?
                                    } else {
                                        plain_canon
                                    };
                                    let mac = compute_row_mac(&cfg.mac_key, table, id, &stored);
                                    (stored, mac)
                                } else {
                                    (plain_canon, String::new())
                                };
                                conn.execute(
                                    "UPDATE _ailanm_records SET data = ?1, row_mac = ?2 WHERE id = ?3",
                                    params![new_str, new_mac, id],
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
                        if in_outer {
                            conn.execute("RELEASE SAVEPOINT ailanm_upd_sp", [])
                                .map_err(|e| format!("DB release savepoint error: {}", e))?;
                        } else {
                            conn.execute("COMMIT", [])
                                .map_err(|e| format!("DB commit error: {}", e))?;
                        }
                        Ok(cnt)
                    }
                    Err(e) => {
                        if in_outer {
                            let _ = conn.execute("ROLLBACK TO SAVEPOINT ailanm_upd_sp", []);
                            let _ = conn.execute("RELEASE SAVEPOINT ailanm_upd_sp", []);
                        } else {
                            let _ = conn.execute("ROLLBACK", []);
                        }
                        Err(e)
                    }
                }
            }
            DbBackend::Postgres(_) | DbBackend::PgTx(_) => self.backend.with_pg_conn(|pg, in_tx| {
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
                    } else if valid_ident(k) && !encrypt_active {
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
                    "SELECT id, data, created_at, row_mac FROM _ailanm_records WHERE {} FOR UPDATE",
                    conds.join(" AND ")
                );
                if !in_tx {
                    pg.batch_execute("BEGIN")
                        .map_err(|e| format!("Postgres begin error: {}", e))?;
                }
                let run_res: Result<usize, String> = (|| {
                    let rows = pg
                        .query(&q, &params_dyn)
                        .map_err(|e| format!("Postgres query error: {}", e))?;
                    let mut count = 0usize;
                    for row in rows {
                        let id: i64 = row.get(0);
                        let data_val: Value = row.get(1);
                        let created_at: i64 = row.get(2);
                        let row_mac: String = row.get(3);
                        let Some(mut obj) = decode_verified_row(
                            self.crypto.as_ref(),
                            table,
                            id,
                            data_val,
                            &row_mac,
                        ) else {
                            continue;
                        };
                        let mut with_id = obj.clone();
                        with_id.insert("id".to_string(), Value::from(id));
                        with_id
                            .entry("created_at".to_string())
                            .or_insert_with(|| Value::from(created_at));
                        if matches_filter(&with_id, filter) {
                            for (k, v) in updates {
                                obj.insert(k.clone(), v.clone());
                            }
                            let plain_val = Value::Object(obj);
                            let plain_canon = canonical_json_string(&plain_val)?;
                            let (new_val, new_mac) = if let Some(ref cfg) = self.crypto {
                                let stored_val = if cfg.encrypt_rows {
                                    encrypt_row_envelope(&cfg.enc_key, table, id, &plain_canon)?
                                } else {
                                    plain_val
                                };
                                let stored_canon = canonical_json_string(&stored_val)?;
                                let mac = compute_row_mac(&cfg.mac_key, table, id, &stored_canon);
                                (stored_val, mac)
                            } else {
                                (plain_val, String::new())
                            };
                            pg.execute(
                                "UPDATE _ailanm_records SET data = $1, row_mac = $2 WHERE id = $3",
                                &[&new_val, &new_mac, &id],
                            )
                            .map_err(|e| format!("Postgres update error: {}", e))?;
                            count += 1;
                        }
                    }
                    Ok(count)
                })();
                if !in_tx {
                    match run_res {
                        Ok(cnt) => {
                            pg.batch_execute("COMMIT")
                                .map_err(|e| format!("Postgres commit error: {}", e))?;
                            Ok(cnt)
                        }
                        Err(e) => {
                            let _ = pg.batch_execute("ROLLBACK");
                            Err(e)
                        }
                    }
                } else {
                    run_res
                }
            }),
        }
    }

    pub fn delete(&self, table: &str, filter: &Map<String, Value>) -> Result<usize, String> {
        if !valid_ident(table) {
            return Err(format!("Invalid table identifier: {}", table));
        }
        let encrypt_active = self.crypto.as_ref().is_some_and(|cfg| cfg.encrypt_rows);

        match &self.backend {
            DbBackend::Sqlite(c) => {
                let conn = c.lock().map_err(|_| "DB lock poisoned".to_string())?;
                let in_outer = c.in_tx();
                if in_outer {
                    conn.execute("SAVEPOINT ailanm_del_sp", [])
                        .map_err(|e| format!("DB savepoint error: {}", e))?;
                } else {
                    conn.execute("BEGIN IMMEDIATE", [])
                        .map_err(|e| format!("DB begin transaction error: {}", e))?;
                }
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
                        } else if valid_ident(k) && !encrypt_active {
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
                        "SELECT id, data, created_at, row_mac FROM _ailanm_records WHERE {}",
                        where_clauses.join(" AND ")
                    );
                    let rows: Vec<(i64, String, i64, String)> = {
                        let mut stmt = conn
                            .prepare(&sql)
                            .map_err(|e| format!("DB prepare error: {}", e))?;
                        let collected = stmt
                            .query_map(rusqlite::params_from_iter(bind_vals.iter()), |row| {
                                Ok((
                                    row.get(0)?,
                                    row.get(1)?,
                                    row.get(2)?,
                                    row.get::<_, String>(3).unwrap_or_default(),
                                ))
                            })
                            .map_err(|e| format!("DB query error: {}", e))?
                            .collect::<Result<Vec<_>, _>>()
                            .map_err(|e| format!("DB row error: {}", e))?;
                        collected
                    };

                    let mut count = 0usize;
                    for (id, data_str, created_at, row_mac) in rows {
                        if let Ok(stored_val) = serde_json::from_str::<Value>(&data_str) {
                            let Some(mut obj) = decode_verified_row(
                                self.crypto.as_ref(),
                                table,
                                id,
                                stored_val,
                                &row_mac,
                            ) else {
                                continue;
                            };
                            obj.insert("id".to_string(), Value::from(id));
                            obj.entry("created_at".to_string())
                                .or_insert_with(|| Value::from(created_at));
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
                        if in_outer {
                            conn.execute("RELEASE SAVEPOINT ailanm_del_sp", [])
                                .map_err(|e| format!("DB release savepoint error: {}", e))?;
                        } else {
                            conn.execute("COMMIT", [])
                                .map_err(|e| format!("DB commit error: {}", e))?;
                        }
                        Ok(cnt)
                    }
                    Err(e) => {
                        if in_outer {
                            let _ = conn.execute("ROLLBACK TO SAVEPOINT ailanm_del_sp", []);
                            let _ = conn.execute("RELEASE SAVEPOINT ailanm_del_sp", []);
                        } else {
                            let _ = conn.execute("ROLLBACK", []);
                        }
                        Err(e)
                    }
                }
            }
            DbBackend::Postgres(_) | DbBackend::PgTx(_) => self.backend.with_pg_conn(|pg, in_tx| {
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
                    } else if valid_ident(k) && !encrypt_active {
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
                    "SELECT id, data, created_at, row_mac FROM _ailanm_records WHERE {} FOR UPDATE",
                    conds.join(" AND ")
                );
                if !in_tx {
                    pg.batch_execute("BEGIN")
                        .map_err(|e| format!("Postgres begin error: {}", e))?;
                }
                let run_res: Result<usize, String> = (|| {
                    let rows = pg
                        .query(&q, &params_dyn)
                        .map_err(|e| format!("Postgres query error: {}", e))?;
                    let mut count = 0usize;
                    for row in rows {
                        let id: i64 = row.get(0);
                        let data_val: Value = row.get(1);
                        let created_at: i64 = row.get(2);
                        let row_mac: String = row.get(3);
                        let Some(mut obj) = decode_verified_row(
                            self.crypto.as_ref(),
                            table,
                            id,
                            data_val,
                            &row_mac,
                        ) else {
                            continue;
                        };
                        obj.insert("id".to_string(), Value::from(id));
                        obj.entry("created_at".to_string())
                            .or_insert_with(|| Value::from(created_at));
                        if matches_filter(&obj, filter) {
                            pg.execute("DELETE FROM _ailanm_records WHERE id = $1", &[&id])
                                .map_err(|e| format!("Postgres delete error: {}", e))?;
                            count += 1;
                        }
                    }
                    Ok(count)
                })();
                if !in_tx {
                    match run_res {
                        Ok(cnt) => {
                            pg.batch_execute("COMMIT")
                                .map_err(|e| format!("Postgres commit error: {}", e))?;
                            Ok(cnt)
                        }
                        Err(e) => {
                            let _ = pg.batch_execute("ROLLBACK");
                            Err(e)
                        }
                    }
                } else {
                    run_res
                }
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
            DbBackend::Postgres(_) | DbBackend::PgTx(_) => self.backend.with_pg_conn(|pg, _| {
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
            DbBackend::Postgres(_) | DbBackend::PgTx(_) => self.backend.with_pg_conn(|pg, _| {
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
            DbBackend::Postgres(_) | DbBackend::PgTx(_) => self.backend.with_pg_conn(|pg, _| {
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
            DbBackend::Postgres(_) | DbBackend::PgTx(_) => self.backend.with_pg_conn(|pg, _| {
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
        let stored_detail: String = if let Some(ref cfg) = self.crypto {
            if cfg.encrypt_rows {
                match encrypt_audit_detail(&cfg.enc_key, ts, action, detail) {
                    Ok(enc) => enc,
                    Err(e) => {
                        eprintln!("[AUDIT WARN] Failed to encrypt audit detail: {}", e);
                        "[enc-error]".to_string()
                    }
                }
            } else {
                detail.to_string()
            }
        } else {
            detail.to_string()
        };
        match &self.backend {
            DbBackend::Sqlite(c) => {
                if let Ok(conn) = c.lock() {
                    let chain_mac = if let Some(ref cfg) = self.crypto {
                        let prev: String = conn
                            .query_row(
                                "SELECT chain_mac FROM _ailanm_audit ORDER BY id DESC LIMIT 1",
                                [],
                                |r| r.get(0),
                            )
                            .unwrap_or_else(|_| "GENESIS".to_string());
                        let prev_ref = if prev.is_empty() { "GENESIS" } else { &prev };
                        compute_audit_chain_mac(&cfg.audit_key, prev_ref, ts, actor, action, &stored_detail)
                    } else {
                        String::new()
                    };
                    if let Err(e) = conn.execute(
                        "INSERT INTO _ailanm_audit (ts, actor, action, detail, chain_mac) VALUES (?1, ?2, ?3, ?4, ?5)",
                        params![ts, actor, action, stored_detail, chain_mac],
                    ) {
                        eprintln!("[AUDIT WARN] SQLite audit log failed: {}", e);
                    }
                }
            }
            DbBackend::Postgres(_) | DbBackend::PgTx(_) => {
                if let Err(e) = self.backend.with_pg_conn(|pg, _| {
                    let chain_mac = if let Some(ref cfg) = self.crypto {
                        let prev: String = pg
                            .query_opt(
                                "SELECT chain_mac FROM _ailanm_audit ORDER BY id DESC LIMIT 1",
                                &[],
                            )
                            .ok()
                            .flatten()
                            .map(|r| r.get::<_, String>(0))
                            .unwrap_or_else(|| "GENESIS".to_string());
                        let prev_ref = if prev.is_empty() { "GENESIS" } else { &prev };
                        compute_audit_chain_mac(&cfg.audit_key, prev_ref, ts, actor, action, &stored_detail)
                    } else {
                        String::new()
                    };
                    pg.execute(
                        "INSERT INTO _ailanm_audit (ts, actor, action, detail, chain_mac) VALUES ($1, $2, $3, $4, $5)",
                        &[&ts, &actor, &action, &stored_detail, &chain_mac],
                    )
                    .map_err(|e| format!("Postgres audit log failed: {}", e))?;
                    Ok(())
                }) {
                    eprintln!("[AUDIT WARN] {}", e);
                }
            }
        }
    }

    /// Sign all unsigned rows in `_ailanm_records` (and optionally encrypt plaintext rows into `◈ENC1`)
    /// and chain any unchained entries in `_ailanm_audit`. Requires `with_crypto(...)` to be configured.
    pub fn sign_db(&self, encrypt_rows: bool) -> Result<(usize, usize, usize), String> {
        let cfg = self
            .crypto
            .as_ref()
            .ok_or_else(|| "DB crypto key is not initialized".to_string())?;
        let mut rows_signed = 0usize;
        let mut rows_encrypted = 0usize;
        let mut audit_chained = 0usize;

        match &self.backend {
            DbBackend::Sqlite(c) => {
                let conn = c.lock().map_err(|_| "DB lock poisoned".to_string())?;
                conn.execute("BEGIN IMMEDIATE", [])
                    .map_err(|e| format!("DB begin tx error: {}", e))?;
                let res: Result<(), String> = (|| {
                    let rows: Vec<(i64, String, String, String)> = {
                        let mut stmt = conn
                            .prepare("SELECT id, tbl, data, row_mac FROM _ailanm_records ORDER BY id ASC")
                            .map_err(|e| format!("DB prepare error: {}", e))?;
                        let collected = stmt
                            .query_map([], |r| {
                                Ok((
                                    r.get(0)?,
                                    r.get(1)?,
                                    r.get(2)?,
                                    r.get::<_, String>(3).unwrap_or_default(),
                                ))
                            })
                            .map_err(|e| format!("DB query error: {}", e))?
                            .collect::<Result<Vec<_>, _>>()
                            .map_err(|e| format!("DB row error: {}", e))?;
                        collected
                    };
                    for (id, tbl, data_str, row_mac) in rows {
                        let stored_val: Value = serde_json::from_str(&data_str)
                            .map_err(|e| format!("Corrupt JSON on row {}: {}", id, e))?;
                        let is_enc = stored_val
                            .as_object()
                            .and_then(|m| m.get("_enc"))
                            .and_then(|v| v.as_str())
                            .is_some_and(|s| s.starts_with(DB_ENC_PREFIX));
                        let stored_canon = canonical_json_string(&stored_val)?;
                        if !row_mac.is_empty()
                            && !verify_row_mac(&cfg.mac_key, &tbl, id, &stored_canon, &row_mac)
                        {
                            return Err(format!(
                                "Refusing to sign tampered row tbl={} id={} (existing MAC mismatch)",
                                tbl, id
                            ));
                        }
                        if encrypt_rows && !is_enc {
                            let env = encrypt_row_envelope(&cfg.enc_key, &tbl, id, &stored_canon)?;
                            let env_str = canonical_json_string(&env)?;
                            let mac = compute_row_mac(&cfg.mac_key, &tbl, id, &env_str);
                            conn.execute(
                                "UPDATE _ailanm_records SET data = ?1, row_mac = ?2 WHERE id = ?3",
                                params![env_str, mac, id],
                            )
                            .map_err(|e| format!("DB encrypt/sign update error: {}", e))?;
                            rows_encrypted += 1;
                            rows_signed += 1;
                        } else if row_mac.is_empty() {
                            let mac = compute_row_mac(&cfg.mac_key, &tbl, id, &stored_canon);
                            conn.execute(
                                "UPDATE _ailanm_records SET data = ?1, row_mac = ?2 WHERE id = ?3",
                                params![stored_canon, mac, id],
                            )
                            .map_err(|e| format!("DB sign update error: {}", e))?;
                            rows_signed += 1;
                        }
                    }

                    let audits: Vec<(i64, i64, String, String, String, String)> = {
                        let mut stmt = conn
                            .prepare("SELECT id, ts, actor, action, detail, chain_mac FROM _ailanm_audit ORDER BY id ASC")
                            .map_err(|e| format!("Audit prepare error: {}", e))?;
                        let collected = stmt
                            .query_map([], |r| {
                                Ok((
                                    r.get(0)?,
                                    r.get(1)?,
                                    r.get(2)?,
                                    r.get(3)?,
                                    r.get(4)?,
                                    r.get::<_, String>(5).unwrap_or_default(),
                                ))
                            })
                            .map_err(|e| format!("Audit query error: {}", e))?
                            .collect::<Result<Vec<_>, _>>()
                            .map_err(|e| format!("Audit row error: {}", e))?;
                        collected
                    };
                    let mut prev = "GENESIS".to_string();
                    let mut chain_dirty = false;
                    for (id, ts, actor, action, detail, cm) in audits {
                        let needs_enc = encrypt_rows && !detail.starts_with(DB_ENC_PREFIX);
                        if cm.is_empty() || needs_enc || chain_dirty {
                            let new_detail = if needs_enc {
                                encrypt_audit_detail(&cfg.enc_key, ts, &action, &detail)?
                            } else {
                                detail.clone()
                            };
                            let expected = compute_audit_chain_mac(
                                &cfg.audit_key,
                                &prev,
                                ts,
                                &actor,
                                &action,
                                &new_detail,
                            );
                            if cm != expected || new_detail != detail {
                                conn.execute(
                                    "UPDATE _ailanm_audit SET detail = ?1, chain_mac = ?2 WHERE id = ?3",
                                    params![new_detail, expected, id],
                                )
                                .map_err(|e| format!("Audit chain update error: {}", e))?;
                                audit_chained += 1;
                                chain_dirty = true;
                            }
                            prev = expected;
                        } else {
                            prev = cm;
                        }
                    }
                    Ok(())
                })();
                match res {
                    Ok(()) => {
                        conn.execute("COMMIT", [])
                            .map_err(|e| format!("DB commit error: {}", e))?;
                        Ok((rows_signed, rows_encrypted, audit_chained))
                    }
                    Err(e) => {
                        let _ = conn.execute("ROLLBACK", []);
                        Err(e)
                    }
                }
            }
            DbBackend::Postgres(_) | DbBackend::PgTx(_) => self.backend.with_pg_conn(|pg, in_tx| {
                if !in_tx {
                    pg.batch_execute("BEGIN")
                        .map_err(|e| format!("Postgres begin error: {}", e))?;
                }
                let res: Result<(), String> = (|| {
                    let rows = pg
                        .query(
                            "SELECT id, tbl, data, row_mac FROM _ailanm_records ORDER BY id ASC FOR UPDATE",
                            &[],
                        )
                        .map_err(|e| format!("Postgres query error: {}", e))?;
                    for row in rows {
                        let id: i64 = row.get(0);
                        let tbl: String = row.get(1);
                        let stored_val: Value = row.get(2);
                        let row_mac: String = row.get(3);
                        let is_enc = stored_val
                            .as_object()
                            .and_then(|m| m.get("_enc"))
                            .and_then(|v| v.as_str())
                            .is_some_and(|s| s.starts_with(DB_ENC_PREFIX));
                        let stored_canon = canonical_json_string(&stored_val)?;
                        if !row_mac.is_empty()
                            && !verify_row_mac(&cfg.mac_key, &tbl, id, &stored_canon, &row_mac)
                        {
                            return Err(format!(
                                "Refusing to sign tampered row tbl={} id={} (existing MAC mismatch)",
                                tbl, id
                            ));
                        }
                        if encrypt_rows && !is_enc {
                            let env = encrypt_row_envelope(&cfg.enc_key, &tbl, id, &stored_canon)?;
                            let env_canon = canonical_json_string(&env)?;
                            let mac = compute_row_mac(&cfg.mac_key, &tbl, id, &env_canon);
                            pg.execute(
                                "UPDATE _ailanm_records SET data = $1, row_mac = $2 WHERE id = $3",
                                &[&env, &mac, &id],
                            )
                            .map_err(|e| format!("Postgres encrypt/sign error: {}", e))?;
                            rows_encrypted += 1;
                            rows_signed += 1;
                        } else if row_mac.is_empty() {
                            let mac = compute_row_mac(&cfg.mac_key, &tbl, id, &stored_canon);
                            pg.execute(
                                "UPDATE _ailanm_records SET row_mac = $1 WHERE id = $2",
                                &[&mac, &id],
                            )
                            .map_err(|e| format!("Postgres sign error: {}", e))?;
                            rows_signed += 1;
                        }
                    }

                    let audits = pg
                        .query(
                            "SELECT id, ts, actor, action, detail, chain_mac FROM _ailanm_audit ORDER BY id ASC FOR UPDATE",
                            &[],
                        )
                        .map_err(|e| format!("Postgres audit query error: {}", e))?;
                    let mut prev = "GENESIS".to_string();
                    let mut chain_dirty = false;
                    for row in audits {
                        let id: i64 = row.get(0);
                        let ts: i64 = row.get(1);
                        let actor: String = row.get(2);
                        let action: String = row.get(3);
                        let detail: String = row.get(4);
                        let cm: String = row.get(5);
                        let needs_enc = encrypt_rows && !detail.starts_with(DB_ENC_PREFIX);
                        if cm.is_empty() || needs_enc || chain_dirty {
                            let new_detail = if needs_enc {
                                encrypt_audit_detail(&cfg.enc_key, ts, &action, &detail)?
                            } else {
                                detail.clone()
                            };
                            let expected = compute_audit_chain_mac(
                                &cfg.audit_key,
                                &prev,
                                ts,
                                &actor,
                                &action,
                                &new_detail,
                            );
                            if cm != expected || new_detail != detail {
                                pg.execute(
                                    "UPDATE _ailanm_audit SET detail = $1, chain_mac = $2 WHERE id = $3",
                                    &[&new_detail, &expected, &id],
                                )
                                .map_err(|e| format!("Postgres audit chain error: {}", e))?;
                                audit_chained += 1;
                                chain_dirty = true;
                            }
                            prev = expected;
                        } else {
                            prev = cm;
                        }
                    }
                    Ok(())
                })();
                if !in_tx {
                    match res {
                        Ok(()) => {
                            pg.batch_execute("COMMIT")
                                .map_err(|e| format!("Postgres commit error: {}", e))?;
                            Ok((rows_signed, rows_encrypted, audit_chained))
                        }
                        Err(e) => {
                            let _ = pg.batch_execute("ROLLBACK");
                            Err(e)
                        }
                    }
                } else {
                    res.map(|()| (rows_signed, rows_encrypted, audit_chained))
                }
            }),
        }
    }

    pub fn verify_db(&self, decrypt_audit: bool) -> Result<VerifyDbReport, String> {
        let cfg = self
            .crypto
            .as_ref()
            .ok_or_else(|| "DB crypto key is not initialized".to_string())?;
        let mut records_ok = 0usize;
        let mut audits_ok = 0usize;
        let mut audit_rows = Vec::new();

        match &self.backend {
            DbBackend::Sqlite(c) => {
                let conn = c.lock().map_err(|_| "DB lock poisoned".to_string())?;
                {
                    let mut stmt = conn
                        .prepare("SELECT id, tbl, data, row_mac FROM _ailanm_records ORDER BY id ASC")
                        .map_err(|e| format!("DB prepare error: {}", e))?;
                    let rows = stmt
                        .query_map([], |r| {
                            Ok((
                                r.get::<_, i64>(0)?,
                                r.get::<_, String>(1)?,
                                r.get::<_, String>(2)?,
                                r.get::<_, String>(3).unwrap_or_default(),
                            ))
                        })
                        .map_err(|e| format!("DB query error: {}", e))?;
                    for row in rows {
                        let (id, tbl, data_str, row_mac) =
                            row.map_err(|e| format!("DB row error: {}", e))?;
                        let stored_val: Value = serde_json::from_str(&data_str)
                            .map_err(|e| format!("Corrupt JSON on tbl={} id={}: {}", tbl, id, e))?;
                        let stored_canon = Zeroizing::new(canonical_json_string(&stored_val)?);
                        if row_mac.is_empty() {
                            return Err(format!("Unsigned record tbl={} id={}", tbl, id));
                        }
                        if !verify_row_mac(&cfg.mac_key, &tbl, id, &stored_canon, &row_mac) {
                            return Err(format!("MAC mismatch on record tbl={} id={}", tbl, id));
                        }
                        if let Some(mut pt) =
                            decrypt_row_envelope(&cfg.enc_key, &tbl, id, &stored_val)?
                        {
                            zeroize_json_value(&mut pt);
                        }
                        records_ok += 1;
                    }
                }
                {
                    let mut stmt = conn
                        .prepare("SELECT id, ts, actor, action, detail, chain_mac FROM _ailanm_audit ORDER BY id ASC")
                        .map_err(|e| format!("Audit prepare error: {}", e))?;
                    let rows = stmt
                        .query_map([], |r| {
                            Ok((
                                r.get::<_, i64>(0)?,
                                r.get::<_, i64>(1)?,
                                r.get::<_, String>(2)?,
                                r.get::<_, String>(3)?,
                                r.get::<_, String>(4)?,
                                r.get::<_, String>(5).unwrap_or_default(),
                            ))
                        })
                        .map_err(|e| format!("Audit query error: {}", e))?;
                    let mut prev = "GENESIS".to_string();
                    for row in rows {
                        let (id, ts, actor, action, detail, cm) =
                            row.map_err(|e| format!("Audit row error: {}", e))?;
                        if cm.is_empty() {
                            return Err(format!("Unchained audit row id={}", id));
                        }
                        let expected = compute_audit_chain_mac(
                            &cfg.audit_key,
                            &prev,
                            ts,
                            &actor,
                            &action,
                            &detail,
                        );
                        if !bool::from(expected.as_bytes().ct_eq(cm.as_bytes())) {
                            return Err(format!("Audit chain_mac mismatch at id={}", id));
                        }
                        let out_detail = if decrypt_audit {
                            decrypt_audit_detail(&cfg.enc_key, ts, &action, &detail)?
                        } else {
                            detail
                        };
                        audit_rows.push((id, ts, actor, action, out_detail));
                        audits_ok += 1;
                        prev = expected;
                    }
                }
            }
            DbBackend::Postgres(_) | DbBackend::PgTx(_) => {
                self.backend.with_pg_conn(|pg, _| {
                    let rows = pg
                        .query(
                            "SELECT id, tbl, data, row_mac FROM _ailanm_records ORDER BY id ASC",
                            &[],
                        )
                        .map_err(|e| format!("Postgres query error: {}", e))?;
                    for row in rows {
                        let id: i64 = row.get(0);
                        let tbl: String = row.get(1);
                        let stored_val: Value = row.get(2);
                        let row_mac: String = row.get(3);
                        let stored_canon = Zeroizing::new(canonical_json_string(&stored_val)?);
                        if row_mac.is_empty() {
                            return Err(format!("Unsigned record tbl={} id={}", tbl, id));
                        }
                        if !verify_row_mac(&cfg.mac_key, &tbl, id, &stored_canon, &row_mac) {
                            return Err(format!("MAC mismatch on record tbl={} id={}", tbl, id));
                        }
                        if let Some(mut pt) =
                            decrypt_row_envelope(&cfg.enc_key, &tbl, id, &stored_val)?
                        {
                            zeroize_json_value(&mut pt);
                        }
                        records_ok += 1;
                    }

                    let audits = pg
                        .query(
                            "SELECT id, ts, actor, action, detail, chain_mac FROM _ailanm_audit ORDER BY id ASC",
                            &[],
                        )
                        .map_err(|e| format!("Postgres audit query error: {}", e))?;
                    let mut prev = "GENESIS".to_string();
                    for row in audits {
                        let id: i64 = row.get(0);
                        let ts: i64 = row.get(1);
                        let actor: String = row.get(2);
                        let action: String = row.get(3);
                        let detail: String = row.get(4);
                        let cm: String = row.get(5);
                        if cm.is_empty() {
                            return Err(format!("Unchained audit row id={}", id));
                        }
                        let expected = compute_audit_chain_mac(
                            &cfg.audit_key,
                            &prev,
                            ts,
                            &actor,
                            &action,
                            &detail,
                        );
                        if !bool::from(expected.as_bytes().ct_eq(cm.as_bytes())) {
                            return Err(format!("Audit chain_mac mismatch at id={}", id));
                        }
                        let out_detail = if decrypt_audit {
                            decrypt_audit_detail(&cfg.enc_key, ts, &action, &detail)?
                        } else {
                            detail
                        };
                        audit_rows.push((id, ts, actor, action, out_detail));
                        audits_ok += 1;
                        prev = expected;
                    }
                    Ok(())
                })?;
            }
        }
        Ok(VerifyDbReport {
            records_ok,
            audits_ok,
            audit_rows,
        })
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
            DbBackend::Postgres(_) | DbBackend::PgTx(_) => self.backend.with_pg_conn(|pg, _| {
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
            DbBackend::Postgres(_) | DbBackend::PgTx(_) => self.backend.with_pg_conn(|pg, _| {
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
            DbBackend::Postgres(_) | DbBackend::PgTx(_) => self.backend.with_pg_conn(|pg, _| {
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
            DbBackend::Postgres(_) | DbBackend::PgTx(_) => self.backend.with_pg_conn(|pg, _| {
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
            DbBackend::Postgres(_) | DbBackend::PgTx(_) => {
                let _ = self.backend.with_pg_conn(|pg, _| {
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
            DbBackend::Postgres(_) | DbBackend::PgTx(_) => self.backend.with_pg_conn(|pg, _| {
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

    #[test]
    fn test_row_mac_detects_role_tampering() {
        let mut cfg = DbCryptoConfig {
            mac_key: Zeroizing::new([0x11; 32]),
            enc_key: Zeroizing::new([0x22; 32]),
            audit_key: Zeroizing::new([0x33; 32]),
            encrypt_rows: false,
            allow_unsigned: false,
        };
        let db = Database::open(":memory:").unwrap().with_crypto(cfg.clone());
        let mut row = Map::new();
        row.insert("email".into(), Value::String("alice@example.com".into()));
        row.insert("role".into(), Value::String("member".into()));
        let id = db.insert("users", row).unwrap();

        let found = db.select("users", &Map::new()).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0]["role"], "member");

        // Attacker tampers role directly in SQLite without the token
        if let DbBackend::Sqlite(ref pool) = db.backend {
            let conn = pool.writer.lock().unwrap();
            conn.execute(
                "UPDATE _ailanm_records SET data = '{\"email\":\"alice@example.com\",\"role\":\"admin\"}' WHERE id = ?1",
                params![id],
            )
            .unwrap();
        }
        // Runtime MUST reject the tampered row!
        let after = db.select("users", &Map::new()).unwrap();
        assert_eq!(after.len(), 0);
        cfg.allow_unsigned = true;
        let _ = cfg;
    }

    #[test]
    fn test_encrypt_db_full_row_encryption_and_sign_db() {
        let legacy = Database::open(":memory:").unwrap();
        let mut r1 = Map::new();
        r1.insert("name".into(), Value::String("SecretAlice".into()));
        r1.insert("role".into(), Value::String("admin".into()));
        legacy.insert("users", r1).unwrap();
        legacy.log_audit("admin", "init", "created");

        let cfg = DbCryptoConfig {
            mac_key: Zeroizing::new([0x44; 32]),
            enc_key: Zeroizing::new([0x55; 32]),
            audit_key: Zeroizing::new([0x66; 32]),
            encrypt_rows: true,
            allow_unsigned: false,
        };
        let secured = legacy.with_crypto(cfg);
        // Before sign_db, unsigned legacy row is rejected (fail-closed)
        assert_eq!(secured.select("users", &Map::new()).unwrap().len(), 0);

        // Migrate with sign_db(true) -> encrypts & signs legacy row + chains audit
        let (signed, enc, chained) = secured.sign_db(true).unwrap();
        assert_eq!((signed, enc, chained), (1, 1, 1));

        // Verify raw SQLite data has zero plaintext
        if let DbBackend::Sqlite(ref pool) = secured.backend {
            let conn = pool.writer.lock().unwrap();
            let raw: String = conn
                .query_row("SELECT data FROM _ailanm_records LIMIT 1", [], |r| r.get(0))
                .unwrap();
            assert!(raw.contains("◈ENC1:"), "expected ◈ENC1 envelope, got {}", raw);
            assert!(!raw.contains("SecretAlice"));
            assert!(!raw.contains("admin"));

            let audit_detail: String = conn
                .query_row("SELECT detail FROM _ailanm_audit LIMIT 1", [], |r| r.get(0))
                .unwrap();
            assert!(
                audit_detail.starts_with("◈ENC1:"),
                "expected encrypted audit detail, got {}",
                audit_detail
            );
            assert!(!audit_detail.contains("created"));
        }

        // New audit entry in encrypt_rows mode is encrypted immediately
        secured.log_audit("1", "admin.login", "uid=1 role=admin");
        if let DbBackend::Sqlite(ref pool) = secured.backend {
            let conn = pool.writer.lock().unwrap();
            let audit_detail: String = conn
                .query_row(
                    "SELECT detail FROM _ailanm_audit ORDER BY id DESC LIMIT 1",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(audit_detail.starts_with("◈ENC1:"));
            assert!(!audit_detail.contains("uid=1"));
        }

        // Verified select decrypts and filters cleanly
        let mut flt = Map::new();
        flt.insert("role".into(), Value::String("admin".into()));
        let rows = secured.select("users", &flt).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["name"], "SecretAlice");

        // Pre-chained plaintext audit row (e.g. from v0.3.0 without --encrypt-db) is also encrypted & re-chained
        let legacy_chained = Database::open(":memory:").unwrap().with_crypto(DbCryptoConfig {
            mac_key: Zeroizing::new([0x44; 32]),
            enc_key: Zeroizing::new([0x55; 32]),
            audit_key: Zeroizing::new([0x66; 32]),
            encrypt_rows: false,
            allow_unsigned: false,
        });
        legacy_chained.log_audit("1", "v030.login", "uid=1 role=admin");
        let upgraded = legacy_chained.with_crypto(DbCryptoConfig {
            mac_key: Zeroizing::new([0x44; 32]),
            enc_key: Zeroizing::new([0x55; 32]),
            audit_key: Zeroizing::new([0x66; 32]),
            encrypt_rows: true,
            allow_unsigned: false,
        });
        let (_, _, chained2) = upgraded.sign_db(true).unwrap();
        assert_eq!(chained2, 1);
        let VerifyDbReport {
            records_ok: rec_ok,
            audits_ok: aud_ok,
            audit_rows: aud_rows,
        } = upgraded.verify_db(true).unwrap();
        assert_eq!(rec_ok, 0);
        assert_eq!(aud_ok, 1);
        assert_eq!(aud_rows[0].4, "uid=1 role=admin");
        if let DbBackend::Sqlite(ref pool) = upgraded.backend {
            let conn = pool.writer.lock().unwrap();
            let detail: String = conn
                .query_row("SELECT detail FROM _ailanm_audit LIMIT 1", [], |r| r.get(0))
                .unwrap();
            assert!(detail.starts_with("◈ENC1:"));
            assert!(!detail.contains("uid=1"));
        }
    }

    #[test]
    fn test_atomic_db_tx_commit_and_rollback() {
        let db = Database::open(":memory:").unwrap();
        // Rolled back transaction
        {
            let (tx_db, _guard) = db.begin_tx().unwrap();
            let mut m = Map::new();
            m.insert("k".into(), Value::String("rolled_back".into()));
            tx_db.insert("items", m).unwrap();
            // drop _guard without commit -> automatic ROLLBACK
        }
        assert_eq!(db.select("items", &Map::new()).unwrap().len(), 0);

        // Committed transaction with insert + update
        {
            let (tx_db, guard) = db.begin_tx().unwrap();
            let mut m = Map::new();
            m.insert("k".into(), Value::String("v1".into()));
            tx_db.insert("items", m).unwrap();
            let mut flt = Map::new();
            flt.insert("k".into(), Value::String("v1".into()));
            let mut upd = Map::new();
            upd.insert("k".into(), Value::String("v2".into()));
            tx_db.update("items", &flt, &upd).unwrap();
            guard.commit().unwrap();
        }
        let rows = db.select("items", &Map::new()).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["k"], "v2");
    }
}
