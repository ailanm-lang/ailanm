use crate::crypto;
use crate::db::Database;
use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const RATE_SHARDS: usize = 16;
const RATE_SHARD_PRUNE_THRESHOLD: usize = 1_250;
const RATE_SHARD_HARD_CAP: usize = 1_563;

type RateBucketMap = HashMap<String, (Vec<i64>, i64)>;
type RateMap = Arc<Vec<Mutex<RateBucketMap>>>;

fn new_rate_map() -> RateMap {
    Arc::new((0..RATE_SHARDS).map(|_| Mutex::new(HashMap::new())).collect())
}

fn rate_shard_idx(key: &str) -> usize {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in key.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    (h as usize) % RATE_SHARDS
}

#[derive(Clone)]
pub struct AuthEngine {
    session_key: Zeroizing<[u8; 32]>,
    csrf_key: Zeroizing<[u8; 32]>,
    blind_key: Zeroizing<[u8; 32]>,
    otp_key: Zeroizing<[u8; 32]>,
    rate_map: RateMap,
    revoked_jtis: Arc<Mutex<HashMap<String, i64>>>,
    revoked_users: Arc<Mutex<HashMap<String, i64>>>,
    db: Option<Database>,
}

#[derive(Debug, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SessionClaims {
    pub sub: String,
    pub role: String,
    pub exp: i64,
    #[serde(default)]
    pub iat: i64,
    #[serde(default)]
    pub jti: String,
}

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn monotonic_now_ms() -> i64 {
    use std::sync::atomic::{AtomicI64, Ordering};
    static LAST_MS: AtomicI64 = AtomicI64::new(0);
    let now = now_millis();
    let mut prev = LAST_MS.load(Ordering::Relaxed);
    loop {
        let next = if now > prev {
            now
        } else {
            prev.saturating_add(1)
        };
        match LAST_MS.compare_exchange_weak(prev, next, Ordering::SeqCst, Ordering::Relaxed) {
            Ok(_) => return next,
            Err(actual) => prev = actual,
        }
    }
}
fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

impl AuthEngine {
    /// Create an AuthEngine with a fresh ephemeral 256-bit runtime key (never saved to disk).
    pub fn new_ephemeral() -> Self {
        let mut key = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *key);
        let csrf_key = Zeroizing::new(blake3::derive_key("AILanm::CSRF::v1", &*key));
        let blind_key = Zeroizing::new(blake3::derive_key("AILanm::BlindIndex::v1", &*key));
        let otp_key = Zeroizing::new(blake3::derive_key("AILanm::OTP::v1", &*key));
        Self {
            session_key: key,
            csrf_key,
            blind_key,
            otp_key,
            rate_map: new_rate_map(),
            revoked_jtis: Arc::new(Mutex::new(HashMap::new())),
            revoked_users: Arc::new(Mutex::new(HashMap::new())),
            db: None,
        }
    }

    /// Create an AuthEngine whose 256-bit session key is encrypted & persisted in DB.
    /// Allows zero-logout restarts and Blue-Green deployments while keeping disk state encrypted.
    pub fn new_persistent(wrap_key: &[u8; 32], db: Database) -> Result<Self, String> {
        let key = if let Some(wrapped) = db.kv_get("session_key_v1")? {
            let pt = crypto::unwrap_secret_with_aad(wrap_key, &wrapped, b"session_key_v1")
                .or_else(|_| crypto::unwrap_secret_with_key(wrap_key, &wrapped))
                .map_err(|e| format!("Failed to unwrap persistent session key: {}", e))?;
            if pt.len() != 32 {
                return Err("Corrupt persistent session key length".into());
            }
            let mut arr = Zeroizing::new([0u8; 32]);
            arr.copy_from_slice(&pt);
            arr
        } else {
            let mut fresh = Zeroizing::new([0u8; 32]);
            OsRng.fill_bytes(&mut *fresh);
            let wrapped = crypto::wrap_secret_with_aad(wrap_key, &*fresh, b"session_key_v1")
                .map_err(|e| format!("Failed to wrap persistent session key: {}", e))?;
            db.kv_set("session_key_v1", &wrapped)?;
            fresh
        };

        let csrf_key = Zeroizing::new(blake3::derive_key("AILanm::CSRF::v1", &*key));
        let blind_key = Zeroizing::new(blake3::derive_key("AILanm::BlindIndex::v1", &*key));
        let otp_key = Zeroizing::new(blake3::derive_key("AILanm::OTP::v1", &*key));
        Ok(Self {
            session_key: key,
            csrf_key,
            blind_key,
            otp_key,
            rate_map: new_rate_map(),
            revoked_jtis: Arc::new(Mutex::new(HashMap::new())),
            revoked_users: Arc::new(Mutex::new(HashMap::new())),
            db: Some(db),
        })
    }

    /// Re-wrap persisted `session_key_v1` in DB from `old_wrap` to `new_wrap` without changing
    /// the underlying session/blind keys (zero user logout, zero blind-index breakage).
    pub fn rewrap_persistent_key(
        db: &Database,
        old_wrap: &[u8; 32],
        new_wrap: &[u8; 32],
    ) -> Result<bool, String> {
        let Some(wrapped) = db.kv_get("session_key_v1")? else {
            return Ok(false);
        };
        let pt = crypto::unwrap_secret_with_aad(old_wrap, &wrapped, b"session_key_v1")
            .or_else(|_| crypto::unwrap_secret_with_key(old_wrap, &wrapped))
            .map_err(|e| format!("Failed to unwrap session_key_v1 with old key: {}", e))?;
        let rewrapped = crypto::wrap_secret_with_aad(new_wrap, &pt, b"session_key_v1")
            .map_err(|e| format!("Failed to re-wrap session_key_v1 with new key: {}", e))?;
        db.kv_set("session_key_v1", &rewrapped)?;
        Ok(true)
    }

    /// Compute a server-keyed BLAKE3 MAC for 6-digit OTPs so DB dumps cannot brute-force active codes.
    pub fn otp_mac(&self, target: &str, code: &str) -> String {
        let msg = format!("{}:{}", target.trim().to_lowercase(), code.trim());
        blake3::keyed_hash(&self.otp_key, msg.as_bytes())
            .to_hex()
            .to_string()
    }

    /// Compute a deterministic, dictionary-proof 128-bit keyed blind index (`bi_<32 hex>`).
    pub fn blind_index(&self, input: &str) -> String {
        let norm = input.trim().to_lowercase();
        let mac = blake3::keyed_hash(&self.blind_key, norm.as_bytes());
        format!("bi_{}", &mac.to_hex()[..32])
    }

    /// Derive domain-separated 256-bit key for `_ailanm_records` row-level BLAKE3 MACs.
    pub fn derive_db_mac_key(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(blake3::derive_key("AILanm::DbRowMac::v1", &*self.session_key))
    }

    /// Derive domain-separated 256-bit key for full-row `--encrypt-db` (`◈ENC1`) XChaCha20-Poly1305.
    pub fn derive_db_enc_key(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(blake3::derive_key("AILanm::DbRowEnc::v1", &*self.session_key))
    }

    /// Derive domain-separated 256-bit key for `_ailanm_audit` tamper-evident hash chain.
    pub fn derive_audit_chain_key(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(blake3::derive_key("AILanm::AuditChain::v1", &*self.session_key))
    }

    /// Derive domain-separated 256-bit key for encrypted PostgreSQL `LISTEN/NOTIFY` WebSocket bus.
    pub fn derive_ws_bus_key(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(blake3::derive_key("AILanm::WsBus::v1", &*self.session_key))
    }

    pub fn issue_csp_nonce() -> String {
        let mut b = [0u8; 16];
        OsRng.fill_bytes(&mut b);
        B64.encode(b)
    }

    /// Sharded sliding-window IP rate limiter. Returns true if allowed, false if rate-limited.
    pub fn check_rate_limit(&self, key: &str, max_hits: usize, window_secs: i64) -> bool {
        let now = now_secs();
        let cutoff = now - window_secs;
        let shard = &self.rate_map[rate_shard_idx(key)];
        let mut map = match shard.lock() {
            Ok(m) => m,
            Err(_) => return false,
        };
        if map.len() > RATE_SHARD_PRUNE_THRESHOLD {
            map.retain(|_, (v, win)| {
                let bucket_cutoff = now - *win;
                v.last().map(|&t| t >= bucket_cutoff).unwrap_or(false)
            });
            if map.len() > RATE_SHARD_HARD_CAP {
                // Evict oldest half of buckets instead of wiping active attacker limits.
                let mut by_ts: Vec<(String, i64)> = map
                    .iter()
                    .map(|(k, (v, _))| (k.clone(), v.last().copied().unwrap_or(0)))
                    .collect();
                by_ts.sort_unstable_by_key(|(_, ts)| *ts);
                let drop_count = by_ts.len() / 2;
                for (k, _) in by_ts.into_iter().take(drop_count) {
                    map.remove(&k);
                }
            }
        }
        let (entries, stored_win) = map
            .entry(key.to_string())
            .or_insert_with(|| (Vec::new(), window_secs));
        *stored_win = window_secs;
        entries.retain(|&t| t >= cutoff);
        if entries.len() >= max_hits {
            return false;
        }
        entries.push(now);
        true
    }

    pub fn hash_password(password: &str) -> Result<String, String> {
        if password.len() > 1024 {
            return Err("Password exceeds maximum 1024-byte limit".into());
        }
        let mut salt_bytes = [0u8; 16];
        OsRng.fill_bytes(&mut salt_bytes);
        let salt = SaltString::encode_b64(&salt_bytes)
            .map_err(|e| format!("Salt error: {}", e));
        salt_bytes.zeroize();
        let salt = salt?;
        let argon2 = Argon2::default();
        argon2
            .hash_password(password.as_bytes(), &salt)
            .map(|h| h.to_string())
            .map_err(|e| format!("Password hash error: {}", e))
    }

    pub fn verify_password(password: &str, hash_str: &str) -> bool {
        if password.len() > 1024 {
            return false;
        }
        let parsed = match PasswordHash::new(hash_str) {
            Ok(h) => h,
            Err(_) => return false,
        };
        Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok()
    }

    #[allow(dead_code)]
    pub fn issue_session(&self, user_id: &str, role: &str, ttl_secs: i64) -> String {
        self.issue_session_with_jti(user_id, role, ttl_secs).0
    }

    pub fn issue_session_with_jti(
        &self,
        user_id: &str,
        role: &str,
        ttl_secs: i64,
    ) -> (String, String) {
        let mut jti_raw = [0u8; 16];
        OsRng.fill_bytes(&mut jti_raw);
        let jti = hex::encode(jti_raw);
        let now = now_secs();
        let now_ms = monotonic_now_ms();
        let claims = SessionClaims {
            sub: user_id.to_string(),
            role: role.to_string(),
            exp: now.saturating_add(ttl_secs.max(0)),
            iat: now_ms,
            jti: jti.clone(),
        };
        let payload = Zeroizing::new(serde_json::to_vec(&claims).unwrap_or_default());
        let payload_hex = Zeroizing::new(hex::encode(&*payload));
        let mac = blake3::keyed_hash(&self.session_key, payload_hex.as_bytes());
        (format!("{}.{}", payload_hex.as_str(), mac.to_hex()), jti)
    }

    pub fn verify_session(&self, token: &str) -> Option<SessionClaims> {
        let (payload_hex, sig_hex) = token.trim().split_once('.')?;
        let expected = blake3::keyed_hash(&self.session_key, payload_hex.as_bytes());
        if !constant_time_eq(expected.to_hex().as_bytes(), sig_hex.as_bytes()) {
            return None;
        }
        let raw = Zeroizing::new(hex::decode(payload_hex).ok()?);
        let claims: SessionClaims = serde_json::from_slice(&raw).ok()?;
        let now = now_secs();
        if now <= 0 || claims.exp <= now || claims.jti.is_empty() {
            return None;
        }
        match self.revoked_jtis.lock() {
            Ok(rev) => {
                if rev.contains_key(&claims.jti) {
                    return None;
                }
            }
            Err(_) => return None,
        }
        if let Some(ref db) = self.db {
            match db.is_jti_revoked(&claims.jti) {
                Ok(false) => {}
                Ok(true) | Err(_) => return None,
            }
            match db.kv_get(&format!("revoked_user:{}", claims.sub)) {
                Ok(Some(ts_s)) => {
                    if let Ok(rev_ts) = ts_s.parse::<i64>() {
                        if claims.iat <= rev_ts {
                            return None;
                        }
                    }
                }
                Ok(None) => {}
                Err(_) => return None,
            }
        }
        match self.revoked_users.lock() {
            Ok(ru) => {
                if let Some(&rev_ts) = ru.get(&claims.sub) {
                    if claims.iat <= rev_ts {
                        return None;
                    }
                }
            }
            Err(_) => return None,
        }
        Some(claims)
    }

    /// Revoke all active sessions for a given user ID (`sub`) issued at or before now.
    pub fn revoke_user_sessions(&self, user_id: &str) {
        let uid = user_id.trim();
        if uid.is_empty() {
            return;
        }
        let now_ms = monotonic_now_ms();
        if let Ok(mut ru) = self.revoked_users.lock() {
            if ru.len() > 10_000 {
                let mut by_ts: Vec<(String, i64)> =
                    ru.iter().map(|(k, &ts)| (k.clone(), ts)).collect();
                by_ts.sort_unstable_by_key(|(_, ts)| *ts);
                let drop_count = by_ts.len() / 2;
                for (k, _) in by_ts.into_iter().take(drop_count) {
                    ru.remove(&k);
                }
            }
            ru.insert(uid.to_string(), now_ms);
        }
        if let Some(ref db) = self.db {
            let _ = db.kv_set(&format!("revoked_user:{}", uid), &now_ms.to_string());
        }
    }

    pub fn revoke_session(&self, token: &str) {
        if let Some(claims) = self.verify_session(token) {
            if !claims.jti.is_empty() {
                if let Ok(mut rev) = self.revoked_jtis.lock() {
                    let now = now_secs();
                    if rev.len() > 10_000 {
                        rev.retain(|_, &mut exp| exp >= now);
                    }
                    if self.db.is_some() && rev.len() > 25_000 {
                        let mut by_exp: Vec<(String, i64)> =
                            rev.iter().map(|(k, &e)| (k.clone(), e)).collect();
                        by_exp.sort_unstable_by_key(|(_, e)| *e);
                        let drop_count = by_exp.len() / 2;
                        for (k, _) in by_exp.into_iter().take(drop_count) {
                            rev.remove(&k);
                        }
                    }
                    rev.insert(claims.jti.clone(), claims.exp);
                }
                if let Some(ref db) = self.db {
                    let _ = db.revoke_jti(&claims.jti, claims.exp);
                }
            }
        }
    }

    fn csrf_scope_tag(&self, session_sub: Option<&str>) -> String {
        match session_sub.map(str::trim).filter(|s| !s.is_empty()) {
            Some(sub) => {
                let h = blake3::keyed_hash(&self.csrf_key, sub.as_bytes());
                format!("u{}", &h.to_hex()[..16])
            }
            None => "anon".to_string(),
        }
    }

    /// Time-bounded signed CSRF token (valid for 2 hours), bound to session identity when logged in.
    pub fn issue_csrf_for(&self, session_sub: Option<&str>) -> String {
        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);
        let ts = now_secs();
        let body = format!("{}:{}", hex::encode(nonce), ts);
        let scope = self.csrf_scope_tag(session_sub);
        let mac_input = format!("{}:{}", scope, body);
        let mac = blake3::keyed_hash(&self.csrf_key, mac_input.as_bytes());
        format!("{}.{}", body, &mac.to_hex()[..32])
    }

    pub fn verify_csrf_for(&self, token: &str, session_sub: Option<&str>) -> bool {
        if let Some((body, sig)) = token.trim().split_once('.') {
            let scope = self.csrf_scope_tag(session_sub);
            let mac_input = format!("{}:{}", scope, body);
            let expected = blake3::keyed_hash(&self.csrf_key, mac_input.as_bytes());
            if !constant_time_eq(&expected.to_hex().as_bytes()[..32], sig.as_bytes()) {
                return false;
            }
            if let Some((_, ts_s)) = body.split_once(':') {
                if let Ok(ts) = ts_s.parse::<i64>() {
                    let now = now_secs();
                    return ts <= now + 5 && now - ts <= 7200;
                }
            }
        }
        false
    }

    /// Time-bounded signed CSRF token (anonymous scope, valid for 2 hours).
    #[allow(dead_code)]
    pub fn issue_csrf(&self) -> String {
        self.issue_csrf_for(None)
    }

    #[allow(dead_code)]
    pub fn verify_csrf(&self, token: &str) -> bool {
        self.verify_csrf_for(token, None)
    }
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

pub fn verify_hmac_sha256(secret: &str, payload: &str, sig_hex: &str) -> bool {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    type HmacSha256 = Hmac<Sha256>;
    let clean_sig = sig_hex.trim().strip_prefix("sha256=").unwrap_or(sig_hex.trim());
    let Ok(sig_bytes) = hex::decode(clean_sig) else {
        return false;
    };
    let Ok(mut mac) = HmacSha256::new_from_slice(secret.as_bytes()) else {
        return false;
    };
    mac.update(payload.as_bytes());
    mac.verify_slice(&sig_bytes).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_argon2_sessions_and_ratelimit() {
        let hash = AuthEngine::hash_password("CorrectHorseBatteryStaple!").unwrap();
        assert!(AuthEngine::verify_password("CorrectHorseBatteryStaple!", &hash));
        assert!(!AuthEngine::verify_password("wrong_pw", &hash));
        assert!(AuthEngine::hash_password(&"a".repeat(2000)).is_err());
        assert!(!AuthEngine::verify_password(&"a".repeat(2000), &hash));

        let engine = AuthEngine::new_ephemeral();
        let tok = engine.issue_session("user_42", "admin", 3600);
        let claims = engine.verify_session(&tok).unwrap();
        assert_eq!(claims.sub, "user_42");
        assert_eq!(claims.role, "admin");
        engine.revoke_session(&tok);
        assert!(engine.verify_session(&tok).is_none());

        let csrf = engine.issue_csrf_for(None);
        assert!(engine.verify_csrf_for(&csrf, None));
        assert!(!engine.verify_csrf_for(&csrf, Some("user_42")));
        assert!(!engine.verify_csrf_for("tampered.token", None));

        let csrf_u1 = engine.issue_csrf_for(Some("user_42"));
        assert!(engine.verify_csrf_for(&csrf_u1, Some("user_42")));
        assert!(!engine.verify_csrf_for(&csrf_u1, Some("user_99")));
        assert!(!engine.verify_csrf_for(&csrf_u1, None));

        assert!(engine.check_rate_limit("1.2.3.4", 2, 60));
        assert!(engine.check_rate_limit("1.2.3.4", 2, 60));
        assert!(!engine.check_rate_limit("1.2.3.4", 2, 60));
    }

    #[test]
    fn test_persistent_session_key_and_revocation() {
        let db = Database::open(":memory:").unwrap();
        let wrap_key = [7u8; 32];
        let e1 = AuthEngine::new_persistent(&wrap_key, db.clone()).unwrap();
        let tok = e1.issue_session("u_bg", "admin", 3600);

        // Simulate new Blue-Green instance / server restart with same DB & wrap_key
        let e2 = AuthEngine::new_persistent(&wrap_key, db).unwrap();
        let claims = e2.verify_session(&tok).expect("Blue-Green instance should verify session");
        assert_eq!(claims.sub, "u_bg");
        assert_eq!(claims.role, "admin");

        // Revoking on e1 must also revoke on e2 via DB
        e1.revoke_session(&tok);
        assert!(e2.verify_session(&tok).is_none());

        // Blind index is deterministic across instances & normalizes case/whitespace
        assert_eq!(e1.blind_index("  Alice@Example.com "), e2.blind_index("alice@example.com"));
        assert_ne!(e1.blind_index("alice@example.com"), e1.blind_index("bob@example.com"));

        // Re-wrap session_key_v1 to a new wrap key without breaking existing sessions or blind index
        let db2 = Database::open(":memory:").unwrap();
        let old_wk = [1u8; 32];
        let new_wk = [2u8; 32];
        let a1 = AuthEngine::new_persistent(&old_wk, db2.clone()).unwrap();
        let s_tok = a1.issue_session("u1", "user", 3600);
        let bi_before = a1.blind_index("test@example.com");
        assert!(AuthEngine::rewrap_persistent_key(&db2, &old_wk, &new_wk).unwrap());
        assert!(AuthEngine::new_persistent(&old_wk, db2.clone()).is_err());
        let a2 = AuthEngine::new_persistent(&new_wk, db2).unwrap();
        assert!(a2.verify_session(&s_tok).is_some());
        assert_eq!(a2.blind_index("test@example.com"), bi_before);
    }
}
