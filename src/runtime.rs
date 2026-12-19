use crate::auth::{verify_hmac_sha256, AuthEngine};
use crate::bridge::BridgeRegistry;
use crate::crypto;
use crate::db::{zeroize_json_value, Database};
use crate::ir::{AppProgram, Expr, Route, Stmt};
use axum::body::Body;
use axum::extract::ws::{Message as WsMsg, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use axum::Router;
use lettre::{
    message::header::ContentType, transport::smtp::authentication::Credentials, Message,
    SmtpTransport, Transport,
};
use rand::{rngs::OsRng, RngCore};
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use tokio::sync::broadcast;
use zeroize::{Zeroize, Zeroizing};

#[derive(Clone)]
pub struct RuntimeConfig {
    pub rate_get: usize,
    pub rate_post: usize,
    pub max_body_bytes: usize,
    pub session_ttl_secs: i64,
    pub csp_allow: String,
    pub cors_origin: String,
    pub trust_proxy: bool,
    pub allow_private_fetch: bool,
    pub pid_file: Option<PathBuf>,
    pub pid_file_explicit: bool,
    pub reuse_port: bool,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            rate_get: 180,
            rate_post: 30,
            max_body_bytes: 10 * 1024 * 1024,
            session_ttl_secs: 86400 * 7,
            csp_allow: String::new(),
            cors_origin: String::new(),
            trust_proxy: false,
            allow_private_fetch: false,
            pid_file: None,
            pid_file_explicit: false,
            reuse_port: true,
        }
    }
}

pub const WS_BUS_CHANNEL: &str = "ailanm_ws_v1";
const WS_BUS_PREFIX: &str = "◈WS1:";
const WS_BUS_AAD: &[u8] = b"ailanm_ws_v1";

pub fn generate_node_id() -> String {
    let mut b = [0u8; 12];
    OsRng.fill_bytes(&mut b);
    hex::encode(b)
}

pub fn encrypt_ws_bus_msg(key: &[u8; 32], plaintext: &str) -> Result<String, String> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext.as_bytes(),
                aad: WS_BUS_AAD,
            },
        )
        .map_err(|_| "ws bus encrypt failed".to_string())?;
    let mut raw = Vec::with_capacity(24 + ct.len());
    raw.extend_from_slice(&nonce);
    raw.extend_from_slice(&ct);
    Ok(format!("{}{}", WS_BUS_PREFIX, URL_SAFE_NO_PAD.encode(raw)))
}

pub fn decrypt_ws_bus_msg(key: &[u8; 32], envelope: &str) -> Result<String, String> {
    let body = envelope
        .strip_prefix(WS_BUS_PREFIX)
        .ok_or_else(|| "invalid ws bus prefix".to_string())?;
    let raw = URL_SAFE_NO_PAD
        .decode(body)
        .map_err(|_| "invalid ws bus base64".to_string())?;
    if raw.len() < 24 + 16 {
        return Err("truncated ws bus frame".to_string());
    }
    let cipher = XChaCha20Poly1305::new(key.into());
    let pt = cipher
        .decrypt(
            XNonce::from_slice(&raw[..24]),
            Payload {
                msg: &raw[24..],
                aad: WS_BUS_AAD,
            },
        )
        .map_err(|_| "ws bus decrypt/auth failed".to_string())?;
    String::from_utf8(pt).map_err(|_| "ws bus utf8 error".to_string())
}

pub struct RuntimeState {
    pub app: AppProgram,
    pub db: Database,
    pub auth: AuthEngine,
    pub bridges: BridgeRegistry,
    pub assets_dir: Option<PathBuf>,
    pub uploads_dir: Option<PathBuf>,
    pub config: RuntimeConfig,
    pub ws_hubs: Mutex<HashMap<String, broadcast::Sender<String>>>,
    pub node_id: String,
    pub ws_bus_key: Zeroizing<[u8; 32]>,
}

impl RuntimeState {
    fn ws_hub(&self, path: &str) -> broadcast::Sender<String> {
        let mut hubs = self.ws_hubs.lock().unwrap_or_else(|e| e.into_inner());
        hubs.entry(path.to_string())
            .or_insert_with(|| {
                let (tx, _) = broadcast::channel(256);
                tx
            })
            .clone()
    }

    pub fn publish_ws_bus(&self, path: &str, msg: &str) {
        if self.db.pg_dsn().is_none() {
            return;
        }
        let env = serde_json::json!({
            "n": self.node_id,
            "p": path,
            "m": msg,
        })
        .to_string();
        let Ok(enc) = encrypt_ws_bus_msg(&self.ws_bus_key, &env) else {
            return;
        };
        if enc.len() <= 7900 {
            let _ = self.db.pg_notify(WS_BUS_CHANNEL, &enc);
        }
    }
}

fn is_safe_url(u: &str) -> bool {
    let t = u.trim();
    if t.is_empty() || t.chars().any(|c| c.is_control()) {
        return false;
    }
    if t.starts_with('/') {
        return !t.starts_with("//") && !t.starts_with("/\\");
    }
    if t.starts_with('#') {
        return true;
    }
    let lower = t.to_ascii_lowercase();
    lower.starts_with("https://") || lower.starts_with("http://") || lower.starts_with("mailto:")
}

fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            let is_this_net = oct[0] == 0;
            let is_cgnat = oct[0] == 100 && (oct[1] & 0xC0) == 64;
            let is_benchmark = oct[0] == 198 && (oct[1] == 18 || oct[1] == 19);
            let is_reserved = oct[0] >= 240;
            let is_test_net = (oct[0] == 192 && oct[1] == 0 && oct[2] == 2)
                || (oct[0] == 198 && oct[1] == 51 && oct[2] == 100)
                || (oct[0] == 203 && oct[1] == 0 && oct[2] == 113);
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || is_this_net
                || is_cgnat
                || is_benchmark
                || is_reserved
                || is_test_net
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_blocked_ip(IpAddr::V4(v4));
            }
            let segs = v6.segments();
            let seg0 = segs[0];
            let is_ipv4_compat = segs[0] == 0
                && segs[1] == 0
                && segs[2] == 0
                && segs[3] == 0
                && segs[4] == 0
                && segs[5] == 0;
            let is_ipv4_translated = segs[0] == 0
                && segs[1] == 0
                && segs[2] == 0
                && segs[3] == 0
                && segs[4] == 0xffff
                && segs[5] == 0;
            let is_unique_local = (seg0 & 0xfe00) == 0xfc00;
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            let is_nat64 = seg0 == 0x0064 && segs[1] == 0xff9b;
            let is_discard = seg0 == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0;
            let is_6to4 = seg0 == 0x2002;
            let is_teredo = seg0 == 0x2001 && segs[1] == 0x0000;
            let is_doc = seg0 == 0x2001 && segs[1] == 0x0db8;
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_ipv4_compat
                || is_ipv4_translated
                || is_unique_local
                || is_link_local
                || is_nat64
                || is_discard
                || is_6to4
                || is_teredo
                || is_doc
        }
    }
}

struct PinnedResolver(Vec<SocketAddr>);

impl ureq::Resolver for PinnedResolver {
    fn resolve(&self, _netloc: &str) -> std::io::Result<Vec<SocketAddr>> {
        Ok(self.0.clone())
    }
}

fn validate_outbound_url(raw_url: &str, allow_private: bool) -> Result<(url::Url, Option<Vec<SocketAddr>>), String> {
    let parsed = url::Url::parse(raw_url.trim())
        .map_err(|e| format!("Invalid outbound URL: {}", e))?;
    match parsed.scheme() {
        "http" | "https" => {}
        other => return Err(format!("Blocked outbound URL scheme: {}", other)),
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "Outbound URL missing host".to_string())?;
    if allow_private {
        return Ok((parsed, None));
    }
    let lower_host = host.to_ascii_lowercase();
    if lower_host == "localhost"
        || lower_host.ends_with(".localhost")
        || lower_host.ends_with(".local")
        || lower_host.ends_with(".internal")
    {
        return Err(format!("Blocked private/local host: {}", host));
    }
    let port = parsed.port_or_known_default().unwrap_or(80);
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
        if is_blocked_ip(ip) {
            return Err(format!("Blocked private/loopback/link-local IP: {}", ip));
        }
        return Ok((parsed, Some(vec![SocketAddr::new(ip, port)])));
    }
    let addrs = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolution failed for {}: {}", host, e))?;
    let mut safe_addrs = Vec::new();
    for addr in addrs {
        if is_blocked_ip(addr.ip()) {
            return Err(format!("Blocked resolved private/local IP: {}", addr.ip()));
        }
        safe_addrs.push(addr);
    }
    if safe_addrs.is_empty() {
        return Err(format!("No addresses resolved for {}", host));
    }
    Ok((parsed, Some(safe_addrs)))
}

fn validate_outbound_host(host: &str, port: u16, allow_private: bool) -> Result<(), String> {
    let h = host.trim();
    if h.is_empty() || h.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("Invalid outbound host".to_string());
    }
    if allow_private {
        return Ok(());
    }
    let lower_host = h.to_ascii_lowercase();
    if lower_host == "localhost"
        || lower_host.ends_with(".localhost")
        || lower_host.ends_with(".local")
        || lower_host.ends_with(".internal")
    {
        return Err(format!("Blocked private/local host: {}", h));
    }
    if let Ok(ip) = h.trim_matches(['[', ']']).parse::<IpAddr>() {
        if is_blocked_ip(ip) {
            return Err(format!("Blocked private/loopback/link-local IP: {}", ip));
        }
        return Ok(());
    }
    let addrs = (h, port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolution failed for {}: {}", h, e))?;
    let mut found = false;
    for addr in addrs {
        if is_blocked_ip(addr.ip()) {
            return Err(format!("Blocked resolved private/local IP: {}", addr.ip()));
        }
        found = true;
    }
    if !found {
        return Err(format!("No addresses resolved for {}", h));
    }
    Ok(())
}

fn read_capped_string(resp: ureq::Response, max_bytes: usize) -> Result<String, String> {
    let mut reader = resp.into_reader().take((max_bytes + 1) as u64);
    let mut buf = Vec::new();
    reader
        .read_to_end(&mut buf)
        .map_err(|e| format!("Failed reading HTTP response: {}", e))?;
    if buf.len() > max_bytes {
        return Err(format!("HTTP response exceeded {} byte limit", max_bytes));
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn is_forbidden_set_header(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "set-cookie"
            | "content-length"
            | "transfer-encoding"
            | "host"
            | "connection"
            | "upgrade"
            | "content-security-policy"
            | "strict-transport-security"
            | "x-frame-options"
            | "x-content-type-options"
            | "cross-origin-opener-policy"
            | "cross-origin-embedder-policy"
            | "cross-origin-resource-policy"
            | "clear-site-data"
            | "access-control-allow-origin"
            | "access-control-allow-credentials"
            | "content-type"
            | "content-disposition"
            | "cache-control"
            | "location"
            | "refresh"
            | "content-security-policy-report-only"
            | "referrer-policy"
            | "permissions-policy"
            | "access-control-allow-methods"
            | "access-control-allow-headers"
    )
}

fn escape_close_tag_ci(input: &str, needle_lower: &str, replacement: &str) -> String {
    let mut current = input.to_string();
    loop {
        let lower = current.to_ascii_lowercase();
        if !lower.contains(needle_lower) {
            return current;
        }
        let mut out = String::with_capacity(current.len() + 16);
        let mut i = 0;
        while let Some(pos) = lower[i..].find(needle_lower) {
            let abs = i + pos;
            out.push_str(&current[i..abs]);
            out.push_str(replacement);
            i = abs + needle_lower.len();
        }
        out.push_str(&current[i..]);
        if !replacement.is_empty() {
            return out;
        }
        current = out;
    }
}

fn is_safe_upload_inline_ext(path: &Path) -> bool {
    matches!(
        path.extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase())
            .as_deref(),
        Some("png" | "jpg" | "jpeg" | "webp" | "gif" | "mp4" | "webm" | "mp3" | "wav" | "pdf")
    )
}

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

fn esc_if(enabled: bool, s: &str) -> String {
    if enabled {
        html_escape(s)
    } else {
        s.to_string()
    }
}

fn val_to_string(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn val_to_i64(v: &Value) -> i64 {
    match v {
        Value::Number(n) => n.as_i64().unwrap_or(0),
        Value::String(s) => s.trim().parse::<i64>().unwrap_or(0),
        Value::Bool(true) => 1,
        Value::Bool(false) => 0,
        _ => 0,
    }
}

fn val_to_f64(v: &Value) -> f64 {
    match v {
        Value::Number(n) => n.as_f64().unwrap_or(0.0),
        Value::String(s) => s.trim().parse::<f64>().unwrap_or(0.0),
        Value::Bool(true) => 1.0,
        Value::Bool(false) => 0.0,
        _ => 0.0,
    }
}

fn is_float_val(v: &Value) -> bool {
    match v {
        Value::Number(n) => n.is_f64() && n.as_i64().is_none(),
        Value::String(s) => s.contains('.') && s.trim().parse::<f64>().is_ok(),
        _ => false,
    }
}

fn vals_equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(na), Value::Number(nb)) => {
            if let (Some(ia), Some(ib)) = (na.as_i64(), nb.as_i64()) {
                ia == ib
            } else {
                na.as_f64().unwrap_or(0.0) == nb.as_f64().unwrap_or(0.0)
            }
        }
        _ => val_to_string(a) == val_to_string(b),
    }
}

fn is_truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_i64().unwrap_or(0) != 0 || n.as_f64().unwrap_or(0.0) != 0.0,
        Value::String(s) => !s.is_empty() && s != "0" && s != "false",
        Value::Array(a) => !a.is_empty(),
        Value::Object(m) => !m.is_empty(),
    }
}

fn route_method_str(r: &Route) -> &str {
    if let Some(ref em) = r.extra_method {
        em.as_str()
    } else if r.is_post {
        "POST"
    } else {
        "GET"
    }
}

fn split_path_segs(p: &str) -> Vec<&str> {
    let trimmed = p.trim_matches('/');
    if trimmed.is_empty() {
        Vec::new()
    } else {
        trimmed.split('/').collect()
    }
}

fn percent_decode_seg(s: &str) -> String {
    url::form_urlencoded::parse(
        format!("k={}", s.replace('+', "%2B").replace('&', "%26")).as_bytes(),
    )
    .next()
    .map(|(_, v)| v.into_owned())
    .unwrap_or_else(|| s.to_string())
}

fn match_route<'a>(
    routes: &'a [Route],
    req_method: &str,
    req_path: &str,
) -> Option<(&'a Route, HashMap<String, String>)> {
    let clean_req = req_path.split('?').next().unwrap_or("/");
    let effective_method = if req_method.eq_ignore_ascii_case("HEAD") {
        "GET"
    } else {
        req_method
    };
    let u_segs = split_path_segs(clean_req);
    for r in routes {
        if !route_method_str(r).eq_ignore_ascii_case(effective_method) {
            continue;
        }
        let r_segs = split_path_segs(&r.path);
        if r_segs.len() != u_segs.len() {
            continue;
        }
        let mut params = HashMap::new();
        let mut matched = true;
        for (rs, us) in r_segs.iter().zip(u_segs.iter()) {
            if let Some(pname) = rs.strip_prefix(':') {
                params.insert(pname.to_string(), percent_decode_seg(us));
            } else if rs != us {
                matched = false;
                break;
            }
        }
        if matched {
            return Some((r, params));
        }
    }
    None
}

fn get_hdr<'a>(hdrs: &'a HeaderMap, name: &str) -> Option<&'a str> {
    hdrs.get(name).and_then(|v| v.to_str().ok())
}

fn parse_cookies(hdrs: &HeaderMap) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for val in hdrs.get_all(header::COOKIE) {
        if let Ok(s) = val.to_str() {
            for part in s.split(';') {
                if let Some((k, v)) = part.trim().split_once('=') {
                    map.insert(k.trim().to_string(), v.trim().to_string());
                }
            }
        }
    }
    map
}

fn client_ip(hdrs: &HeaderMap, peer: SocketAddr, trust_proxy: bool) -> String {
    if trust_proxy || peer.ip().is_loopback() {
        if let Some(parsed) =
            get_hdr(hdrs, "x-real-ip").and_then(|ip| ip.trim().parse::<IpAddr>().ok())
        {
            return parsed.to_string();
        }
        if let Some(parsed) = get_hdr(hdrs, "x-forwarded-for").and_then(|xff| {
            xff.rsplit(',')
                .map(str::trim)
                .find_map(|s| s.parse::<IpAddr>().ok())
        }) {
            return parsed.to_string();
        }
    }
    peer.ip().to_string()
}

fn is_https_hdr(hdrs: &HeaderMap, peer: SocketAddr, trust_proxy: bool) -> bool {
    if !(trust_proxy || peer.ip().is_loopback()) {
        return false;
    }
    get_hdr(hdrs, "x-forwarded-proto")
        .map(|v| v.trim().eq_ignore_ascii_case("https"))
        .unwrap_or(false)
}

fn verify_same_origin(hdrs: &HeaderMap, is_https: bool) -> bool {
    if let Some(sfs) = get_hdr(hdrs, "sec-fetch-site") {
        if sfs.trim().eq_ignore_ascii_case("cross-site") {
            return false;
        }
    }
    let host = match get_hdr(hdrs, "host") {
        Some(h) if !h.trim().is_empty() => h.trim().to_lowercase(),
        _ => return false,
    };
    if let Some(origin) = get_hdr(hdrs, "origin") {
        let o = origin.trim().to_lowercase();
        if o == "null" {
            if let Some(sfs) = get_hdr(hdrs, "sec-fetch-site") {
                if sfs.trim().eq_ignore_ascii_case("same-origin") {
                    return true;
                }
            }
            return false;
        }
        let rest = if is_https {
            match o.strip_prefix("https://") {
                Some(r) => r,
                None => return false,
            }
        } else {
            match o.strip_prefix("https://").or_else(|| o.strip_prefix("http://")) {
                Some(r) => r,
                None => return false,
            }
        };
        let o_host = rest.split('/').next().unwrap_or("");
        return o_host == host;
    }
    if let Some(referer) = get_hdr(hdrs, "referer") {
        let r = referer.trim().to_lowercase();
        let rest = if is_https {
            match r.strip_prefix("https://") {
                Some(x) => x,
                None => return false,
            }
        } else {
            match r.strip_prefix("https://").or_else(|| r.strip_prefix("http://")) {
                Some(x) => x,
                None => return false,
            }
        };
        let r_host = rest.split('/').next().unwrap_or("");
        if !r_host.is_empty() {
            return r_host == host;
        }
    }
    true
}

fn guess_mime(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("png") => "image/png",
        Some("jpg") | Some("jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("gif") => "image/gif",
        Some("svg") => "image/svg+xml",
        Some("ico") => "image/x-icon",
        Some("mp4") => "video/mp4",
        Some("webm") => "video/webm",
        Some("mp3") => "audio/mpeg",
        Some("wav") => "audio/wav",
        Some("pdf") => "application/pdf",
        Some("css") => "text/css; charset=utf-8",
        Some("js") => "application/javascript; charset=utf-8",
        Some("json") => "application/json; charset=utf-8",
        Some("woff2") => "font/woff2",
        Some("txt") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn add_hdr_resp(resp: &mut Response<Body>, name: &str, val: &str) {
    if let (Ok(hn), Ok(hv)) = (
        HeaderName::from_bytes(name.as_bytes()),
        HeaderValue::from_str(val),
    ) {
        resp.headers_mut().insert(hn, hv);
    }
}

fn apply_common_security_headers(
    resp: &mut Response<Body>,
    csp_nonce: Option<&str>,
    no_store: bool,
    is_https: bool,
    csp_allow: &str,
    cors_origin: &str,
) {
    if is_https {
        add_hdr_resp(
            resp,
            "Strict-Transport-Security",
            "max-age=63072000; includeSubDomains; preload",
        );
    }
    add_hdr_resp(resp, "X-Content-Type-Options", "nosniff");
    add_hdr_resp(resp, "X-Frame-Options", "DENY");
    add_hdr_resp(resp, "Referrer-Policy", "same-origin");
    add_hdr_resp(
        resp,
        "Permissions-Policy",
        "geolocation=(), microphone=(), camera=(), payment=(), usb=(), bluetooth=(), interest-cohort=(), browsing-topics=()",
    );
    add_hdr_resp(resp, "Cross-Origin-Opener-Policy", "same-origin");
    add_hdr_resp(resp, "Cross-Origin-Embedder-Policy", "credentialless");
    add_hdr_resp(resp, "Cross-Origin-Resource-Policy", "same-origin");
    add_hdr_resp(resp, "X-Permitted-Cross-Domain-Policies", "none");
    add_hdr_resp(resp, "X-DNS-Prefetch-Control", "off");
    if !cors_origin.trim().is_empty() {
        let co = cors_origin.trim();
        add_hdr_resp(resp, "Access-Control-Allow-Origin", co);
        if co != "*" {
            add_hdr_resp(resp, "Vary", "Origin");
        }
    }
    if no_store {
        add_hdr_resp(
            resp,
            "Cache-Control",
            "no-store, no-cache, must-revalidate, private",
        );
    }
    if let Some(nonce) = csp_nonce {
        let extra = if csp_allow.trim().is_empty() {
            String::new()
        } else {
            format!(" {}", csp_allow.replace([',', ';'], " ").trim())
        };
        let csp = format!(
            "default-src 'self'{1}; script-src 'nonce-{0}'{1}; style-src 'self' 'nonce-{0}'{1}; img-src 'self' data: blob:{1}; media-src 'self' blob:{1}; font-src 'self' data:{1}; connect-src 'self' ws: wss:{1}; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; upgrade-insecure-requests",
            nonce, extra
        );
        add_hdr_resp(resp, "Content-Security-Policy", &csp);
    }
}

fn decode_static_rel_path(raw: &str) -> Option<String> {
    let clean = raw.trim_start_matches('/').split('?').next().unwrap_or("");
    if clean.is_empty() {
        return None;
    }
    let mut parts = Vec::new();
    for seg in clean.split('/') {
        let bytes = seg.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'%' && i + 2 < bytes.len() {
                let h1 = (bytes[i + 1] as char).to_digit(16)?;
                let h2 = (bytes[i + 2] as char).to_digit(16)?;
                out.push(((h1 << 4) | h2) as u8);
                i += 3;
            } else {
                out.push(bytes[i]);
                i += 1;
            }
        }
        let decoded = String::from_utf8(out).ok()?;
        if decoded.is_empty()
            || decoded == "."
            || decoded == ".."
            || decoded.contains('/')
            || decoded.contains('\\')
            || decoded.contains('\0')
        {
            return None;
        }
        parts.push(decoded);
    }
    Some(parts.join("/"))
}

fn accepts_encoding(hdrs: &HeaderMap, enc: &str) -> bool {
    let Some(ae) = get_hdr(hdrs, "accept-encoding") else {
        return false;
    };
    for part in ae.split(',') {
        let mut segs = part.split(';');
        let name = segs.next().unwrap_or("").trim();
        if name.eq_ignore_ascii_case(enc) {
            let zero_q = segs.any(|p| {
                let kv = p.trim();
                kv.strip_prefix("q=")
                    .or_else(|| kv.strip_prefix("Q="))
                    .and_then(|q| q.trim().parse::<f32>().ok())
                    .is_some_and(|q| q <= 0.0)
            });
            if !zero_q {
                return true;
            }
        }
    }
    false
}

fn is_immutable_asset_name(rel_path: &str) -> bool {
    let fname = rel_path.rsplit('/').next().unwrap_or(rel_path);
    let parts: Vec<&str> = fname.split('.').collect();
    if parts.len() < 3 {
        return false;
    }
    // Matches versioned assets like `app.v20.js`, `styles.v59.css`, or content-hashed `main.a1b2c3d4.js`
    parts[1..parts.len() - 1].iter().any(|seg| {
        (seg.len() >= 2
            && (seg.starts_with('v') || seg.starts_with('V'))
            && seg[1..].bytes().all(|b| b.is_ascii_digit()))
            || (seg.len() >= 8 && seg.bytes().all(|b| b.is_ascii_hexdigit()))
    })
}

fn find_precompressed_asset(
    base_canon: &Path,
    target_canon: &Path,
    hdrs: &HeaderMap,
) -> Option<(PathBuf, &'static str)> {
    // Only consider pre-compressed sidecars (.br / .gz) for public /assets/ (zero BREACH risk).
    for (enc, ext) in [("br", "br"), ("gzip", "gz")] {
        if accepts_encoding(hdrs, enc) {
            let mut os = target_canon.as_os_str().to_os_string();
            os.push(".");
            os.push(ext);
            let cand = PathBuf::from(os);
            if let Ok(canon) = fs::canonicalize(&cand) {
                if canon.starts_with(base_canon) && canon.is_file() {
                    return Some((canon, enc));
                }
            }
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn serve_static_dir(
    base_dir: &Path,
    rel_path: &str,
    hdrs: &HeaderMap,
    is_uploads: bool,
    is_https: bool,
    csp_allow: &str,
    cors_origin: &str,
) -> Option<Response<Body>> {
    let clean_rel = decode_static_rel_path(rel_path)?;
    let base_canon = fs::canonicalize(base_dir).ok()?;
    let target = base_canon.join(&clean_rel);
    let target_canon = fs::canonicalize(&target).ok()?;
    if !target_canon.starts_with(&base_canon) || !target_canon.is_file() {
        return None;
    }

    let has_range = get_hdr(hdrs, "range").is_some();
    let precompressed = if !is_uploads && !has_range {
        find_precompressed_asset(&base_canon, &target_canon, hdrs)
    } else {
        None
    };
    let serve_path = precompressed
        .as_ref()
        .map(|(p, _)| p.as_path())
        .unwrap_or(target_canon.as_path());
    let content_encoding = precompressed.as_ref().map(|(_, enc)| *enc);

    let cache_ctrl = if !is_uploads && is_immutable_asset_name(&clean_rel) {
        "public, max-age=31536000, immutable"
    } else {
        "public, max-age=86400"
    };

    let meta = fs::metadata(serve_path).ok()?;
    let total = meta.len();
    let mtime_secs = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let etag = match content_encoding {
        Some(enc) => format!("W/\"{}-{}-{}\"", total, mtime_secs, enc),
        None => format!("W/\"{}-{}\"", total, mtime_secs),
    };

    if let Some(inm) = get_hdr(hdrs, "if-none-match") {
        if inm.split(',').any(|t| t.trim() == etag || t.trim() == "*") {
            let mut resp = Response::builder()
                .status(StatusCode::NOT_MODIFIED)
                .body(Body::empty())
                .ok()?;
            add_hdr_resp(&mut resp, "ETag", &etag);
            add_hdr_resp(&mut resp, "Cache-Control", cache_ctrl);
            if !is_uploads {
                add_hdr_resp(&mut resp, "Vary", "Accept-Encoding");
            }
            apply_common_security_headers(&mut resp, None, false, is_https, csp_allow, cors_origin);
            if is_uploads {
                add_hdr_resp(&mut resp, "Content-Security-Policy", "default-src 'none'; sandbox");
            }
            return Some(resp);
        }
    }
    let force_attachment = is_uploads && !is_safe_upload_inline_ext(&target_canon);
    let mime = if force_attachment {
        "application/octet-stream"
    } else {
        guess_mime(&target_canon)
    };

    if let Some(range_hdr) = get_hdr(hdrs, "range") {
        if let Some(spec) = range_hdr.trim().strip_prefix("bytes=") {
            if let Some((s_str, e_str)) = spec.split_once('-') {
                if let Ok(start) = s_str.trim().parse::<u64>() {
                    if start < total {
                        const MAX_RANGE_CHUNK: u64 = 4 * 1024 * 1024;
                        let requested_end = e_str
                            .trim()
                            .parse::<u64>()
                            .unwrap_or_else(|_| (start.saturating_add(1024 * 1024 - 1)).min(total - 1))
                            .min(total - 1);
                        if requested_end < start {
                            let mut r = Response::builder()
                                .status(StatusCode::RANGE_NOT_SATISFIABLE)
                                .body(Body::empty())
                                .ok()?;
                            add_hdr_resp(&mut r, "Content-Range", &format!("bytes */{}", total));
                            return Some(r);
                        }
                        let end = requested_end.min(start.saturating_add(MAX_RANGE_CHUNK - 1));
                        let len = (end - start + 1) as usize;
                        let mut f = File::open(&target_canon).ok()?;
                        f.seek(SeekFrom::Start(start)).ok()?;
                        let mut buf = vec![0u8; len];
                        f.read_exact(&mut buf).ok()?;
                        let mut resp = Response::builder()
                            .status(StatusCode::PARTIAL_CONTENT)
                            .body(Body::from(buf))
                            .ok()?;
                        add_hdr_resp(&mut resp, "Content-Type", mime);
                        add_hdr_resp(&mut resp, "Accept-Ranges", "bytes");
                        add_hdr_resp(&mut resp, "ETag", &etag);
                        add_hdr_resp(
                            &mut resp,
                            "Content-Range",
                            &format!("bytes {}-{}/{}", start, end, total),
                        );
                        add_hdr_resp(&mut resp, "Cache-Control", cache_ctrl);
                        if force_attachment || mime == "application/octet-stream" || (is_uploads && mime == "image/svg+xml") {
                            add_hdr_resp(&mut resp, "Content-Disposition", "attachment");
                        }
                        apply_common_security_headers(&mut resp, None, false, is_https, csp_allow, cors_origin);
                        if is_uploads {
                            add_hdr_resp(&mut resp, "Content-Security-Policy", "default-src 'none'; sandbox");
                        }
                        return Some(resp);
                    } else {
                        let mut r = Response::builder()
                            .status(StatusCode::RANGE_NOT_SATISFIABLE)
                            .body(Body::empty())
                            .ok()?;
                        add_hdr_resp(&mut r, "Content-Range", &format!("bytes */{}", total));
                        return Some(r);
                    }
                }
            }
        }
    }

    const MAX_FULL_STATIC_BYTES: u64 = 64 * 1024 * 1024;
    if total > MAX_FULL_STATIC_BYTES {
        let mut r = Response::builder()
            .status(StatusCode::PAYLOAD_TOO_LARGE)
            .body(Body::from("413 File too large for full read; use HTTP Range requests"))
            .ok()?;
        add_hdr_resp(&mut r, "Accept-Ranges", "bytes");
        apply_common_security_headers(&mut r, None, false, is_https, csp_allow, cors_origin);
        return Some(r);
    }
    let bytes = fs::read(serve_path).ok()?;
    let mut resp = Response::builder()
        .status(StatusCode::OK)
        .body(Body::from(bytes))
        .ok()?;
    add_hdr_resp(&mut resp, "Content-Type", mime);
    add_hdr_resp(&mut resp, "Accept-Ranges", "bytes");
    add_hdr_resp(&mut resp, "ETag", &etag);
    add_hdr_resp(&mut resp, "Cache-Control", cache_ctrl);
    if !is_uploads {
        add_hdr_resp(&mut resp, "Vary", "Accept-Encoding");
    }
    if let Some(enc) = content_encoding {
        add_hdr_resp(&mut resp, "Content-Encoding", enc);
    }
    if force_attachment || mime == "application/octet-stream" || (is_uploads && mime == "image/svg+xml") {
        add_hdr_resp(&mut resp, "Content-Disposition", "attachment");
    }
    apply_common_security_headers(&mut resp, None, false, is_https, csp_allow, cors_origin);
    if is_uploads {
        add_hdr_resp(&mut resp, "Content-Security-Policy", "default-src 'none'; sandbox");
    }
    Some(resp)
}

struct ParsedMultipart {
    fields: HashMap<String, String>,
    files: Vec<(String, String, Vec<u8>)>,
}

fn parse_multipart_in_memory(body: &[u8], boundary: &str) -> ParsedMultipart {
    let mut fields = HashMap::new();
    let mut files = Vec::new();
    let delim = format!("--{}", boundary).into_bytes();
    let mut pos = 0;

    while let Some(idx) = find_subslice(&body[pos..], &delim) {
        let start = pos + idx + delim.len();
        if start + 2 <= body.len() && &body[start..start + 2] == b"--" {
            break;
        }
        let part_start = if start + 2 <= body.len() && &body[start..start + 2] == b"\r\n" {
            start + 2
        } else {
            start
        };
        let next_idx = match find_subslice(&body[part_start..], &delim) {
            Some(n) => part_start + n,
            None => break,
        };
        let part = &body[part_start..next_idx];
        let part = part.strip_suffix(b"\r\n").unwrap_or(part);

        if let Some(hdr_end) = find_subslice(part, b"\r\n\r\n") {
            let hdr_str = String::from_utf8_lossy(&part[..hdr_end]);
            let data = &part[hdr_end + 4..];

            let field_name = extract_attr(&hdr_str, "name=\"");
            let file_name = extract_attr(&hdr_str, "filename=\"");

            if let Some(fname_field) = field_name {
                if let Some(orig_file) = file_name {
                    if !orig_file.is_empty() {
                        files.push((fname_field, orig_file, data.to_vec()));
                    }
                } else {
                    fields.insert(fname_field, String::from_utf8_lossy(data).into_owned());
                }
            }
        }
        pos = next_idx;
    }
    ParsedMultipart { fields, files }
}

fn persist_multipart_files(
    files: Vec<(String, String, Vec<u8>)>,
    uploads_dir: Option<&Path>,
) -> (HashMap<String, String>, Vec<PathBuf>) {
    let mut out = HashMap::new();
    let mut saved_paths = Vec::new();
    if let Some(dir) = uploads_dir {
        let _ = fs::create_dir_all(dir);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        }
        // Deduplicate by field name (keep last) before touching disk to prevent orphan files.
        let mut dedup: HashMap<String, (String, Vec<u8>)> = HashMap::new();
        for (fname_field, orig_file, data) in files {
            dedup.insert(fname_field, (orig_file, data));
        }
        for (fname_field, (orig_file, data)) in dedup {
            let ext = Path::new(&orig_file)
                .extension()
                .and_then(|e| e.to_str())
                .filter(|e| e.len() <= 10 && e.chars().all(|c| c.is_ascii_alphanumeric()))
                .unwrap_or("bin");
            let mut rnd = [0u8; 12];
            OsRng.fill_bytes(&mut rnd);
            let saved_name = format!("{}.{}", hex::encode(rnd), ext);
            let saved_path = dir.join(&saved_name);
            let write_ok = {
                use std::io::Write;
                let mut opts = fs::OpenOptions::new();
                opts.create(true).write(true).truncate(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600);
                }
                opts.open(&saved_path)
                    .and_then(|mut f| f.write_all(&data))
                    .is_ok()
            };
            if write_ok {
                out.insert(fname_field, format!("/uploads/{}", saved_name));
                saved_paths.push(saved_path);
            }
        }
    }
    (out, saved_paths)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn extract_attr(hdr: &str, key: &str) -> Option<String> {
    let mut search_from = 0;
    while let Some(rel) = hdr[search_from..].find(key) {
        let idx = search_from + rel;
        let boundary_ok = idx == 0
            || matches!(
                hdr.as_bytes()[idx - 1],
                b';' | b' ' | b'\t' | b'\r' | b'\n'
            );
        if boundary_ok {
            let rest = &hdr[idx + key.len()..];
            let end = rest.find('"')?;
            return Some(rest[..end].to_string());
        }
        search_from = idx + key.len();
    }
    None
}

struct ExecCtx<'a> {
    state: &'a RuntimeState,
    params: HashMap<String, String>,
    req_headers: HashMap<String, String>,
    session_user: String,
    session_role: String,
    session_jti: String,
    session_token: Option<String>,
    is_https: bool,
    regs: HashMap<usize, Value>,
    html_body: String,
    extra_head: String,
    extra_css: String,
    extra_js: String,
    extra_headers: Vec<(String, String)>,
    file_download: Option<(String, String)>,
    sse_events: Vec<(String, String)>,
    ws_replies: Vec<(bool, String)>,
    title: String,
    layout: u8,
    html_lang: String,
    html_dir: String,
    redirect: Option<String>,
    json_resp: Option<Value>,
    raw_resp: Option<(String, String)>,
    status_override: Option<(u16, String)>,
    set_cookie: Option<String>,
    clear_site_data: bool,
    fn_return: Option<Value>,
    call_depth: usize,
    tx_db: Option<Database>,
}

impl<'a> Drop for ExecCtx<'a> {
    fn drop(&mut self) {
        for v in self.params.values_mut() {
            v.zeroize();
        }
        for v in self.req_headers.values_mut() {
            v.zeroize();
        }
        self.session_user.zeroize();
        self.session_role.zeroize();
        self.session_jti.zeroize();
        if let Some(ref mut tok) = self.session_token {
            tok.zeroize();
        }
        for v in self.regs.values_mut() {
            zeroize_json_value(v);
        }
        self.html_body.zeroize();
        self.extra_head.zeroize();
        self.extra_css.zeroize();
        self.extra_js.zeroize();
        if let Some(ref mut r) = self.redirect {
            r.zeroize();
        }
        if let Some(ref mut jv) = self.json_resp {
            zeroize_json_value(jv);
        }
        if let Some((ref mut m, ref mut b)) = self.raw_resp {
            m.zeroize();
            b.zeroize();
        }
        if let Some((_, ref mut msg)) = self.status_override {
            msg.zeroize();
        }
        if let Some(ref mut c) = self.set_cookie {
            c.zeroize();
        }
        if let Some(ref mut ret) = self.fn_return {
            zeroize_json_value(ret);
        }
    }
}

impl<'a> ExecCtx<'a> {
    fn active_db(&self) -> &Database {
        self.tx_db.as_ref().unwrap_or(&self.state.db)
    }
    fn eval_expr(&self, expr: &Expr) -> Result<Value, String> {
        match expr {
            Expr::HexStr(s) => Ok(Value::String(s.clone())),
            Expr::Int(n) => Ok(Value::from(*n)),
            Expr::Float(f) => Ok(serde_json::json!(*f)),
            Expr::Reg(r) => Ok(self.regs.get(r).cloned().unwrap_or(Value::Null)),
            Expr::RegField(r, path) => {
                let mut cur_ref = self.regs.get(r);
                let mut computed_len: Option<i64> = None;
                for field in path {
                    if let Some(len_val) = computed_len {
                        let _ = len_val;
                        cur_ref = None;
                        computed_len = None;
                        break;
                    }
                    let Some(cur) = cur_ref else {
                        break;
                    };
                    if field == "length" {
                        computed_len = Some(match cur {
                            Value::Array(arr) => arr.len() as i64,
                            Value::Object(map) => map.len() as i64,
                            Value::String(s) => s.chars().count() as i64,
                            _ => 0,
                        });
                        cur_ref = None;
                        continue;
                    }
                    if let Value::Array(arr) = cur {
                        if let Ok(idx) = field.parse::<usize>() {
                            cur_ref = arr.get(idx);
                            continue;
                        }
                    }
                    cur_ref = cur.get(field);
                }
                if let Some(n) = computed_len {
                    Ok(Value::from(n))
                } else {
                    Ok(cur_ref.cloned().unwrap_or(Value::Null))
                }
            }
            Expr::ReqField(name) => Ok(self
                .params
                .get(name)
                .map(|s| Value::String(s.clone()))
                .unwrap_or_else(|| Value::String(String::new()))),
            Expr::ReqHeader(name) => Ok(self
                .req_headers
                .get(name)
                .map(|s| Value::String(s.clone()))
                .unwrap_or_else(|| Value::String(String::new()))),
            Expr::SessionUser => Ok(Value::String(self.session_user.clone())),
            Expr::SessionRole => Ok(Value::String(self.session_role.clone())),
            Expr::Map(entries) => {
                let mut m = Map::new();
                for (k, v_expr) in entries {
                    m.insert(k.clone(), self.eval_expr(v_expr)?);
                }
                Ok(Value::Object(m))
            }
            Expr::Call { op, args } => {
                let req = |idx: usize| -> Result<&Expr, String> {
                    args.get(idx)
                        .ok_or_else(|| format!("Opcode 0x{:02X} missing required argument #{}", op, idx + 1))
                };
                match *op {
                    0x30 => {
                        let txt = val_to_string(&self.eval_expr(req(0)?)?);
                        let max_len = self.eval_expr(req(1)?)?.as_i64().unwrap_or(1000).max(0) as usize;
                        let trimmed: String = txt.trim().chars().take(max_len).collect();
                        Ok(Value::String(trimmed))
                    }
                    0x33 => {
                        let email = val_to_string(&self.eval_expr(req(0)?)?).trim().to_lowercase();
                        let ok = email.len() >= 5
                            && email.len() <= 160
                            && !email.contains(char::is_whitespace)
                            && !email.chars().any(|c| c.is_control())
                            && match email.split_once('@') {
                                Some((local, domain)) => {
                                    !local.is_empty()
                                        && !domain.is_empty()
                                        && !domain.contains('@')
                                        && domain.contains('.')
                                        && !domain.starts_with('.')
                                        && !domain.ends_with('.')
                                        && !domain.contains("..")
                                        && domain.split('.').all(|lbl| !lbl.is_empty())
                                }
                                None => false,
                            };
                        Ok(Value::String(if ok { email } else { String::new() }))
                    }
                    0x35 => {
                        if args.len() != 6 {
                            return Err("⌘35 requires 6 args".into());
                        }
                        let pw = val_to_string(&self.eval_expr(&args[0])?);
                        let min_len = val_to_i64(&self.eval_expr(&args[1])?).max(0) as usize;
                        let need_upper = is_truthy(&self.eval_expr(&args[2])?);
                        let need_lower = is_truthy(&self.eval_expr(&args[3])?);
                        let need_digit = is_truthy(&self.eval_expr(&args[4])?);
                        let need_special = is_truthy(&self.eval_expr(&args[5])?);

                        let ok = pw.len() <= 1024
                            && pw.chars().count() >= min_len
                            && (!need_upper || pw.chars().any(|c| c.is_uppercase()))
                            && (!need_lower || pw.chars().any(|c| c.is_lowercase()))
                            && (!need_digit || pw.chars().any(|c| c.is_ascii_digit()))
                            && (!need_special
                                || pw
                                    .chars()
                                    .any(|c| !c.is_alphanumeric() && !c.is_whitespace()));
                        Ok(Value::from(if ok { 1 } else { 0 }))
                    }
                    0x4F => {
                        let txt = val_to_string(&self.eval_expr(req(0)?)?);
                        if self.state.app.vault_pk.is_empty() {
                            return Err("Vault Public Key not configured in ⌘02".into());
                        }
                        let sealed = crypto::vault_seal(&self.state.app.vault_pk, txt.as_bytes())
                            .map_err(|e| e.to_string())?;
                        Ok(Value::String(sealed))
                    }
                    0x40 => {
                        let mut pw_val = self.eval_expr(req(0)?)?;
                        let pw = Zeroizing::new(val_to_string(&pw_val));
                        zeroize_json_value(&mut pw_val);
                        let h = AuthEngine::hash_password(&pw)?;
                        Ok(Value::String(h))
                    }
                    0x41 => {
                        let mut pw_val = self.eval_expr(req(0)?)?;
                        let mut hash_val = self.eval_expr(req(1)?)?;
                        let pw = Zeroizing::new(val_to_string(&pw_val));
                        let hash = Zeroizing::new(val_to_string(&hash_val));
                        zeroize_json_value(&mut pw_val);
                        zeroize_json_value(&mut hash_val);
                        Ok(Value::from(if AuthEngine::verify_password(&pw, &hash) {
                            1
                        } else {
                            0
                        }))
                    }
                    0x44 => {
                        let email = val_to_string(&self.eval_expr(req(0)?)?);
                        let tok = self.active_db().create_reset_token(&email, 900)?;
                        Ok(Value::String(tok))
                    }
                    0x45 => {
                        let tok = val_to_string(&self.eval_expr(req(0)?)?);
                        let email = self.active_db().consume_reset_token(&tok)?.unwrap_or_default();
                        Ok(Value::String(email))
                    }
                    0x47 => {
                        let target = val_to_string(&self.eval_expr(req(0)?)?);
                        let code = crate::db::Database::generate_otp_code();
                        let mac = self.state.auth.otp_mac(&target, &code);
                        let code = self.active_db().create_otp_keyed(&target, 300, &mac, code)?;
                        Ok(Value::String(code))
                    }
                    0x48 => {
                        let target = val_to_string(&self.eval_expr(req(0)?)?);
                        let code = val_to_string(&self.eval_expr(req(1)?)?);
                        let mac = self.state.auth.otp_mac(&target, &code);
                        let ok = self.active_db().verify_otp_hash(&target, &mac)?;
                        Ok(Value::from(if ok { 1 } else { 0 }))
                    }
                    0x49 => {
                        let secret = val_to_string(&self.eval_expr(req(0)?)?);
                        let payload = val_to_string(&self.eval_expr(req(1)?)?);
                        let sig = val_to_string(&self.eval_expr(req(2)?)?);
                        let ok = verify_hmac_sha256(&secret, &payload, &sig);
                        Ok(Value::from(if ok { 1 } else { 0 }))
                    }
                    0x4B => {
                        let txt = val_to_string(&self.eval_expr(req(0)?)?);
                        Ok(Value::String(self.state.auth.blind_index(&txt)))
                    }
                    0x60 => {
                        let ts = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .map(|d| d.as_secs() as i64)
                            .unwrap_or(0);
                        Ok(Value::from(ts))
                    }
                    0x61 => {
                        let a = self.eval_expr(req(0)?)?;
                        let b = self.eval_expr(req(1)?)?;
                        Ok(Value::from(if vals_equal(&a, &b) { 1 } else { 0 }))
                    }
                    0x62 => {
                        let v = self.eval_expr(req(0)?)?;
                        Ok(Value::from(if is_truthy(&v) { 1 } else { 0 }))
                    }
                    0x63 => {
                        let mut s = String::new();
                        for a in args {
                            s.push_str(&val_to_string(&self.eval_expr(a)?));
                        }
                        Ok(Value::String(s))
                    }
                    0x64 => {
                        let a = self.eval_expr(req(0)?)?;
                        let b = self.eval_expr(req(1)?)?;
                        if is_float_val(&a) || is_float_val(&b) {
                            Ok(serde_json::json!(val_to_f64(&a) + val_to_f64(&b)))
                        } else {
                            Ok(Value::from(val_to_i64(&a).saturating_add(val_to_i64(&b))))
                        }
                    }
                    0x65 => {
                        let a = self.eval_expr(req(0)?)?;
                        let b = self.eval_expr(req(1)?)?;
                        if is_float_val(&a) || is_float_val(&b) {
                            Ok(serde_json::json!(val_to_f64(&a) - val_to_f64(&b)))
                        } else {
                            Ok(Value::from(val_to_i64(&a).saturating_sub(val_to_i64(&b))))
                        }
                    }
                    0x66 => {
                        let a = self.eval_expr(req(0)?)?;
                        let b = self.eval_expr(req(1)?)?;
                        if is_float_val(&a) || is_float_val(&b) {
                            Ok(serde_json::json!(val_to_f64(&a) * val_to_f64(&b)))
                        } else {
                            Ok(Value::from(val_to_i64(&a).saturating_mul(val_to_i64(&b))))
                        }
                    }
                    0x67 => {
                        let a = self.eval_expr(req(0)?)?;
                        let b = self.eval_expr(req(1)?)?;
                        if is_float_val(&a) || is_float_val(&b) {
                            let bf = val_to_f64(&b);
                            Ok(serde_json::json!(if bf == 0.0 { 0.0 } else { val_to_f64(&a) / bf }))
                        } else {
                            let bi = val_to_i64(&b);
                            Ok(Value::from(if bi == 0 {
                                0
                            } else {
                                val_to_i64(&a).checked_div(bi).unwrap_or(0)
                            }))
                        }
                    }
                    0x68 => {
                        let a = self.eval_expr(req(0)?)?;
                        let b = self.eval_expr(req(1)?)?;
                        Ok(Value::from(
                            if cmp_num(&a, &b) == Some(std::cmp::Ordering::Greater) {
                                1
                            } else {
                                0
                            },
                        ))
                    }
                    0x69 => {
                        let a = self.eval_expr(req(0)?)?;
                        let b = self.eval_expr(req(1)?)?;
                        Ok(Value::from(
                            if cmp_num(&a, &b) == Some(std::cmp::Ordering::Less) {
                                1
                            } else {
                                0
                            },
                        ))
                    }
                    0x6A => Ok(Value::from(
                        if is_truthy(&self.eval_expr(req(0)?)?)
                            && is_truthy(&self.eval_expr(req(1)?)?)
                        {
                            1
                        } else {
                            0
                        },
                    )),
                    0x6B => Ok(Value::from(
                        if is_truthy(&self.eval_expr(req(0)?)?)
                            || is_truthy(&self.eval_expr(req(1)?)?)
                        {
                            1
                        } else {
                            0
                        },
                    )),
                    0x6C => Ok(Value::from(if is_truthy(&self.eval_expr(req(0)?)?) {
                        0
                    } else {
                        1
                    })),
                    0x6D => {
                        let v = self.eval_expr(req(0)?)?;
                        let len = match v {
                            Value::Array(a) => a.len() as i64,
                            Value::Object(m) => m.len() as i64,
                            Value::String(s) => s.chars().count() as i64,
                            _ => 0,
                        };
                        Ok(Value::from(len))
                    }
                    0x6E => {
                        let s = val_to_string(&self.eval_expr(req(0)?)?);
                        let sep = val_to_string(&self.eval_expr(req(1)?)?);
                        let parts: Vec<Value> = s.split(&sep).map(|x| Value::String(x.to_string())).collect();
                        Ok(Value::Array(parts))
                    }
                    0x6F => {
                        let s = val_to_string(&self.eval_expr(req(0)?)?);
                        let from = val_to_string(&self.eval_expr(req(1)?)?);
                        let to = val_to_string(&self.eval_expr(req(2)?)?);
                        Ok(Value::String(s.replace(&from, &to)))
                    }
                    0x79 => {
                        let s = val_to_string(&self.eval_expr(req(0)?)?);
                        let parsed = serde_json::from_str::<Value>(&s).unwrap_or(Value::Null);
                        Ok(parsed)
                    }
                    0x7A => {
                        let a = val_to_i64(&self.eval_expr(req(0)?)?);
                        let b = val_to_i64(&self.eval_expr(req(1)?)?);
                        Ok(Value::from(if b == 0 { 0 } else { a.checked_rem(b).unwrap_or(0) }))
                    }
                    0x7B => {
                        let mut items = Vec::with_capacity(args.len());
                        for a in args {
                            items.push(self.eval_expr(a)?);
                        }
                        Ok(Value::Array(items))
                    }
                    0x7C => {
                        let hay = self.eval_expr(req(0)?)?;
                        let needle = self.eval_expr(req(1)?)?;
                        let hit = match hay {
                            Value::Array(arr) => arr.contains(&needle),
                            Value::Object(map) => map.contains_key(&val_to_string(&needle)),
                            _ => val_to_string(&hay).contains(&val_to_string(&needle)),
                        };
                        Ok(Value::from(if hit { 1 } else { 0 }))
                    }
                    0x7D => {
                        let a = self.eval_expr(req(0)?)?;
                        let b = self.eval_expr(req(1)?)?;
                        Ok(Value::from(if !vals_equal(&a, &b) { 1 } else { 0 }))
                    }
                    0x7E => {
                        let a = self.eval_expr(req(0)?)?;
                        let b = self.eval_expr(req(1)?)?;
                        Ok(Value::from(
                            if matches!(
                                cmp_num(&a, &b),
                                Some(std::cmp::Ordering::Greater | std::cmp::Ordering::Equal)
                            ) {
                                1
                            } else {
                                0
                            },
                        ))
                    }
                    0x7F => {
                        let a = self.eval_expr(req(0)?)?;
                        let b = self.eval_expr(req(1)?)?;
                        Ok(Value::from(
                            if matches!(
                                cmp_num(&a, &b),
                                Some(std::cmp::Ordering::Less | std::cmp::Ordering::Equal)
                            ) {
                                1
                            } else {
                                0
                            },
                        ))
                    }
                    other => Err(format!("Unsupported expr opcode 0x{:02X}", other)),
                }
            }
        }
    }

    fn render_template(&self, tpl: &str) -> String {
        let mut out = String::with_capacity(tpl.len());
        let mut rest = tpl;
        let xss = self.state.app.xss_escape;
        while let Some(start) = rest.find("{{") {
            out.push_str(&rest[..start]);
            let after = &rest[start + 2..];
            if let Some(end) = after.find("}}") {
                let key = after[..end].trim();
                let val_str = if key == "_csrf" {
                    let scope_opt = (!self.session_jti.is_empty()).then_some(self.session_jti.as_str());
                    self.state.auth.issue_csrf_for(scope_opt)
                } else if key == "#1" {
                    esc_if(xss, &self.session_user)
                } else if key == "#2" {
                    esc_if(xss, &self.session_role)
                } else if let Some(f) = key.strip_prefix("#0.") {
                    esc_if(xss, self.params.get(f).map(|s| s.as_str()).unwrap_or(""))
                } else if let Some(reg_part) = key.strip_prefix('$') {
                    let mut parts = reg_part.split('.');
                    let num_s = parts.next().unwrap_or("");
                    let mut cur = match num_s.parse::<usize>().ok().filter(|&n| n <= 99) {
                        Some(r) => self.regs.get(&r).cloned().unwrap_or(Value::Null),
                        None => Value::Null,
                    };
                    for seg in parts {
                        if seg == "length" {
                            cur = match &cur {
                                Value::Array(arr) => Value::from(arr.len() as i64),
                                Value::Object(map) => Value::from(map.len() as i64),
                                Value::String(s) => Value::from(s.chars().count() as i64),
                                _ => Value::from(0),
                            };
                            continue;
                        }
                        if let Value::Array(arr) = &cur {
                            if let Ok(idx) = seg.parse::<usize>() {
                                cur = arr.get(idx).cloned().unwrap_or(Value::Null);
                                continue;
                            }
                        }
                        cur = cur.get(seg).cloned().unwrap_or(Value::Null);
                    }
                    let v = val_to_string(&cur);
                    esc_if(xss, &v)
                } else {
                    String::new()
                };
                out.push_str(&val_str);
                rest = &after[end + 2..];
            } else {
                out.push_str("{{");
                rest = after;
            }
        }
        out.push_str(rest);
        out
    }

    fn exec_stmts(&mut self, stmts: &[Stmt]) -> Result<(), String> {
        for stmt in stmts {
            if self.redirect.is_some()
                || self.json_resp.is_some()
                || self.raw_resp.is_some()
                || self
                    .status_override
                    .as_ref()
                    .map(|(_, m)| !m.is_empty())
                    .unwrap_or(false)
                || self.file_download.is_some()
                || self.fn_return.is_some()
            {
                break;
            }
            self.exec_stmt(stmt)?;
        }
        Ok(())
    }

    fn exec_stmt(&mut self, stmt: &Stmt) -> Result<(), String> {
        let xss = self.state.app.xss_escape;
        match stmt {
            Stmt::SetLayout(id) => self.layout = *id,
            Stmt::SetTitle(e) => self.title = val_to_string(&self.eval_expr(e)?),
            Stmt::SetLang { lang, dir } => {
                let l = val_to_string(&self.eval_expr(lang)?);
                let d = val_to_string(&self.eval_expr(dir)?);
                if !l.trim().is_empty() {
                    self.html_lang = l.trim().chars().take(16).collect();
                }
                let dl = d.trim().to_ascii_lowercase();
                if matches!(dl.as_str(), "ltr" | "rtl" | "auto") {
                    self.html_dir = dl;
                }
            }
            Stmt::Heading(lvl, e) => {
                let txt = esc_if(xss, &val_to_string(&self.eval_expr(e)?));
                let tag = match lvl {
                    1 => "h1",
                    2 => "h2",
                    _ => "h3",
                };
                self.html_body
                    .push_str(&format!("<{0}>{1}</{0}>", tag, txt));
            }
            Stmt::Text(e) => {
                let txt = esc_if(xss, &val_to_string(&self.eval_expr(e)?));
                self.html_body.push_str(&format!("<p>{}</p>", txt));
            }
            Stmt::Link { href, label } => {
                let lbl = esc_if(xss, &val_to_string(&self.eval_expr(label)?));
                let safe_href = if is_safe_url(href) { href.as_str() } else { "#" };
                let h = esc_if(true, safe_href);
                self.html_body
                    .push_str(&format!("<p><a href=\"{}\">{}</a></p>", h, lbl));
            }
            Stmt::Card { title, body } => {
                let t = esc_if(xss, &val_to_string(&self.eval_expr(title)?));
                self.html_body.push_str("<div class=\"card\">");
                if !t.is_empty() {
                    self.html_body.push_str(&format!("<h2 class=\"card-title\">{}</h2>", t));
                }
                self.exec_stmts(body)?;
                self.html_body.push_str("</div>");
            }
            Stmt::Form {
                action,
                method,
                fields,
            } => {
                let m = if *method == 0 { "GET" } else { "POST" };
                let safe_action = if is_safe_url(action) { action.as_str() } else { "/" };
                self.html_body.push_str(&format!(
                    "<form action=\"{}\" method=\"{}\">",
                    esc_if(true, safe_action),
                    m
                ));
                if *method == 1 && self.state.app.csrf {
                    let scope_opt = (!self.session_jti.is_empty()).then_some(self.session_jti.as_str());
                    let csrf = self.state.auth.issue_csrf_for(scope_opt);
                    self.html_body.push_str(&format!(
                        "<input type=\"hidden\" name=\"_csrf\" value=\"{}\">",
                        csrf
                    ));
                }
                self.exec_stmts(fields)?;
                self.html_body.push_str("</form>");
            }
            Stmt::Input {
                name,
                label,
                required,
                multiline,
                password,
            } => {
                let req = if *required { " required" } else { "" };
                let n = esc_if(true, name);
                let l = esc_if(xss, label);
                self.html_body.push_str(&format!("<label>{}</label>", l));
                if *multiline {
                    self.html_body
                        .push_str(&format!("<textarea name=\"{}\" dir=\"auto\" rows=\"4\"{req}></textarea>", n));
                } else {
                    let typ = if *password { "password" } else { "text" };
                    self.html_body.push_str(&format!(
                        "<input type=\"{}\" name=\"{}\" dir=\"auto\"{req}>",
                        typ, n
                    ));
                }
            }
            Stmt::Button { label, style } => {
                let cls = if *style == 2 { "btn-sec" } else { "btn-pri" };
                let l = esc_if(xss, label);
                self.html_body
                    .push_str(&format!("<button type=\"submit\" class=\"{}\">{}</button>", cls, l));
            }
            Stmt::CustomCss(e) => {
                self.extra_css.push_str(&val_to_string(&self.eval_expr(e)?));
                self.extra_css.push('\n');
            }
            Stmt::CustomHtml(e) => {
                let tpl = val_to_string(&self.eval_expr(e)?);
                self.html_body.push_str(&self.render_template(&tpl));
            }
            Stmt::CustomHead(e) => {
                let tpl = val_to_string(&self.eval_expr(e)?);
                let rendered = self.render_template(&tpl);
                let safe_head = escape_close_tag_ci(&rendered, "</head", "");
                self.extra_head.push_str(&safe_head);
                self.extra_head.push('\n');
            }
            Stmt::CustomJs(e) => {
                self.extra_js.push_str(&val_to_string(&self.eval_expr(e)?));
                self.extra_js.push('\n');
            }
            Stmt::FileDownload { path, filename } => {
                let p = val_to_string(&self.eval_expr(path)?);
                let fnm = val_to_string(&self.eval_expr(filename)?);
                self.file_download = Some((p, fnm));
            }
            Stmt::SetHeader(name_e, val_e) => {
                let n = val_to_string(&self.eval_expr(name_e)?);
                let v = val_to_string(&self.eval_expr(val_e)?);
                if is_forbidden_set_header(&n) {
                    return Err(format!("Forbidden response header in ⌘34: {}", n));
                }
                self.extra_headers.push((n, v));
            }
            Stmt::HttpStatus(code, e) => {
                self.status_override = Some((*code, val_to_string(&self.eval_expr(e)?)));
            }
            Stmt::Message(e) => {
                let txt = esc_if(xss, &val_to_string(&self.eval_expr(e)?));
                self.html_body
                    .push_str(&format!("<div class=\"alert\">{}</div>", txt));
            }
            Stmt::Redirect(path) => {
                if !is_safe_url(path) {
                    return Err(format!("Blocked unsafe redirect URL: {}", path));
                }
                self.redirect = Some(path.clone());
            }
            Stmt::Assign(reg, e) => {
                let val = self.eval_expr(e)?;
                if let Some(mut old) = self.regs.insert(*reg, val) {
                    zeroize_json_value(&mut old);
                }
            }
            Stmt::ArrayPush(reg, e) => {
                const MAX_ARRAY_LEN: usize = 100_000;
                let item = self.eval_expr(e)?;
                match self.regs.entry(*reg) {
                    std::collections::hash_map::Entry::Occupied(mut occ) => {
                        if let Value::Array(arr) = occ.get_mut() {
                            if arr.len() >= MAX_ARRAY_LEN {
                                return Err(format!("Array exceeded safe {}-item limit", MAX_ARRAY_LEN));
                            }
                            arr.push(item);
                        } else {
                            occ.insert(Value::Array(vec![item]));
                        }
                    }
                    std::collections::hash_map::Entry::Vacant(vac) => {
                        vac.insert(Value::Array(vec![item]));
                    }
                }
            }
            Stmt::IfElse {
                cond,
                then_branch,
                else_branch,
            } => {
                let cv = self.eval_expr(cond)?;
                if is_truthy(&cv) {
                    self.exec_stmts(then_branch)?;
                } else {
                    self.exec_stmts(else_branch)?;
                }
            }
            Stmt::ForEach {
                list_reg,
                item_reg,
                body,
            } => {
                let list_val = self.regs.get(list_reg).cloned().unwrap_or(Value::Null);
                if let Value::Array(items) = list_val {
                    if items.len() > 100_000 {
                        return Err("ForEach exceeded safe 100,000-iteration limit".into());
                    }
                    for item in items {
                        if let Some(mut old) = self.regs.insert(*item_reg, item) {
                            zeroize_json_value(&mut old);
                        }
                        self.exec_stmts(body)?;
                        if self.fn_return.is_some()
                            || self.redirect.is_some()
                            || self.json_resp.is_some()
                            || self.raw_resp.is_some()
                            || self
                                .status_override
                                .as_ref()
                                .map(|(_, m)| !m.is_empty())
                                .unwrap_or(false)
                            || self.file_download.is_some()
                        {
                            break;
                        }
                    }
                }
            }
            Stmt::WhileLoop { cond, body } => {
                let mut guard = 0usize;
                while guard < 10_000 {
                    let cv = self.eval_expr(cond)?;
                    if !is_truthy(&cv) {
                        break;
                    }
                    self.exec_stmts(body)?;
                    if self.fn_return.is_some()
                        || self.redirect.is_some()
                        || self.json_resp.is_some()
                        || self.raw_resp.is_some()
                        || self
                            .status_override
                            .as_ref()
                            .map(|(_, m)| !m.is_empty())
                            .unwrap_or(false)
                        || self.file_download.is_some()
                    {
                        break;
                    }
                    guard += 1;
                }
                if guard >= 10_000 {
                    return Err("WhileLoop exceeded safe 10,000-iteration limit".into());
                }
            }
            Stmt::CallFn { reg, name, args } => {
                if self.call_depth >= 32 {
                    return Err("Function recursion depth limit (32) exceeded".into());
                }
                let fdef = self
                    .state
                    .app
                    .fns
                    .iter()
                    .find(|f| f.name == *name)
                    .ok_or_else(|| format!("Undefined function: {}", name))?;
                let mut fn_regs = HashMap::new();
                for (i, a) in args.iter().enumerate() {
                    fn_regs.insert(i, self.eval_expr(a)?);
                }
                let mut sub = ExecCtx {
                    state: self.state,
                    params: self.params.clone(),
                    req_headers: self.req_headers.clone(),
                    session_user: self.session_user.clone(),
                    session_role: self.session_role.clone(),
                    session_jti: self.session_jti.clone(),
                    session_token: self.session_token.clone(),
                    is_https: self.is_https,
                    regs: fn_regs,
                    html_body: String::new(),
                    extra_head: String::new(),
                    extra_css: String::new(),
                    extra_js: String::new(),
                    extra_headers: Vec::new(),
                    file_download: None,
                    sse_events: Vec::new(),
                    ws_replies: Vec::new(),
                    title: self.title.clone(),
                    layout: self.layout,
                    html_lang: self.html_lang.clone(),
                    html_dir: self.html_dir.clone(),
                    redirect: None,
                    json_resp: None,
                    raw_resp: None,
                    status_override: None,
                    set_cookie: None,
                    clear_site_data: false,
                    fn_return: None,
                    call_depth: self.call_depth + 1,
                    tx_db: self.tx_db.clone(),
                };
                sub.exec_stmts(&fdef.body)?;
                self.html_body.push_str(&sub.html_body);
                self.extra_head.push_str(&sub.extra_head);
                self.extra_css.push_str(&sub.extra_css);
                self.extra_js.push_str(&sub.extra_js);
                self.html_lang = std::mem::take(&mut sub.html_lang);
                self.html_dir = std::mem::take(&mut sub.html_dir);
                self.layout = sub.layout;
                self.title = std::mem::take(&mut sub.title);
                self.extra_headers.extend(std::mem::take(&mut sub.extra_headers));
                self.sse_events.extend(std::mem::take(&mut sub.sse_events));
                self.ws_replies.extend(std::mem::take(&mut sub.ws_replies));
                if sub.redirect.is_some() {
                    self.redirect = sub.redirect.take();
                }
                if sub.json_resp.is_some() {
                    self.json_resp = sub.json_resp.take();
                }
                if sub.raw_resp.is_some() {
                    self.raw_resp = sub.raw_resp.take();
                }
                if sub.status_override.is_some() {
                    self.status_override = sub.status_override.take();
                }
                if sub.file_download.is_some() {
                    self.file_download = sub.file_download.take();
                }
                if sub.set_cookie.is_some() {
                    self.set_cookie = sub.set_cookie.take();
                    self.session_user = std::mem::take(&mut sub.session_user);
                    self.session_role = std::mem::take(&mut sub.session_role);
                    self.session_jti = std::mem::take(&mut sub.session_jti);
                    self.session_token = sub.session_token.take();
                }
                if sub.clear_site_data {
                    self.clear_site_data = true;
                }
                if let Some(r) = reg {
                    self.regs
                        .insert(*r, sub.fn_return.take().unwrap_or(Value::Null));
                }
            }
            Stmt::ReturnVal(e) => {
                self.fn_return = Some(self.eval_expr(e)?);
            }
            Stmt::SetSession(e, role_opt) => {
                let uid = val_to_string(&self.eval_expr(e)?);
                let role = match role_opt {
                    Some(re) => val_to_string(&self.eval_expr(re)?),
                    None => "user".to_string(),
                };
                let ttl = self.state.config.session_ttl_secs.max(60);
                let (sid, jti) = self.state.auth.issue_session_with_jti(&uid, &role, ttl);
                let cookie = if self.is_https {
                    format!(
                        "__Host-ailanm_sid={}; HttpOnly; Secure; Path=/; SameSite=Lax; Max-Age={}",
                        sid, ttl
                    )
                } else {
                    format!(
                        "ailanm_sid={}; HttpOnly; Path=/; SameSite=Lax; Max-Age={}",
                        sid, ttl
                    )
                };
                self.session_user = uid;
                self.session_role = role;
                self.session_jti = jti;
                self.session_token = Some(sid);
                self.set_cookie = Some(cookie);
                self.clear_site_data = false;
            }
            Stmt::ClearSession => {
                if let Some(ref tok) = self.session_token {
                    self.state.auth.revoke_session(tok);
                }
                let cookie = if self.is_https {
                    "__Host-ailanm_sid=; HttpOnly; Secure; Path=/; SameSite=Lax; Max-Age=0"
                } else {
                    "ailanm_sid=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0"
                };
                self.session_user.clear();
                self.session_role.clear();
                self.session_jti.clear();
                self.session_token = None;
                self.set_cookie = Some(cookie.to_string());
                self.clear_site_data = true;
            }
            Stmt::RevokeUserSessions(e) => {
                let uid = val_to_string(&self.eval_expr(e)?);
                self.state.auth.revoke_user_sessions(&uid);
            }
            Stmt::AuditLog(act_e, det_e) => {
                let act = val_to_string(&self.eval_expr(act_e)?);
                let det = val_to_string(&self.eval_expr(det_e)?);
                let actor = if self.session_user.is_empty() {
                    "anonymous"
                } else {
                    &self.session_user
                };
                self.active_db().log_audit(actor, &act, &det);
            }
            Stmt::DbInsert { table, fields } => {
                let mut map = Map::new();
                for (k, v_expr) in fields {
                    map.insert(k.clone(), self.eval_expr(v_expr)?);
                }
                self.active_db().insert(table, map)?;
            }
            Stmt::DbSelect { reg, table, filter } => {
                let fv = self.eval_expr(filter)?;
                let fmap = fv.as_object().cloned().unwrap_or_default();
                let rows = self.active_db().select(table, &fmap)?;
                self.regs.insert(*reg, Value::Array(rows));
            }
            Stmt::DbCount { reg, table, filter } => {
                let fv = self.eval_expr(filter)?;
                let fmap = fv.as_object().cloned().unwrap_or_default();
                let cnt = self.active_db().count(table, &fmap)?;
                self.regs.insert(*reg, Value::from(cnt));
            }
            Stmt::DbUpdate {
                table,
                filter,
                updates,
            } => {
                let fv = self.eval_expr(filter)?.as_object().cloned().unwrap_or_default();
                let uv = self.eval_expr(updates)?.as_object().cloned().unwrap_or_default();
                self.active_db().update(table, &fv, &uv)?;
            }
            Stmt::DbDelete { table, filter } => {
                let fv = self.eval_expr(filter)?.as_object().cloned().unwrap_or_default();
                self.active_db().delete(table, &fv)?;
            }
            Stmt::DbTx(body) => {
                if self.tx_db.is_some() {
                    self.exec_stmts(body)?;
                } else {
                    let (tx_db, guard) = self.state.db.begin_tx()?;
                    self.tx_db = Some(tx_db);
                    let exec_res = self.exec_stmts(body);
                    self.tx_db = None;
                    let failed_status = self.status_override.as_ref().is_some_and(|(code, _)| *code >= 400);
                    match exec_res {
                        Ok(()) if !failed_status => {
                            guard.commit()?;
                        }
                        Ok(()) => {
                            drop(guard);
                        }
                        Err(e) => {
                            drop(guard);
                            return Err(e);
                        }
                    }
                }
            }
            Stmt::ExtBridge {
                reg,
                bridge,
                payload,
            } => {
                let pv = self.eval_expr(payload)?;
                let out = self.state.bridges.call(bridge, &pv)?;
                self.regs.insert(*reg, out);
            }
            Stmt::HttpFetch {
                reg,
                method,
                url,
                headers,
                body,
            } => {
                const MAX_FETCH_BYTES: usize = 4 * 1024 * 1024;
                let url_s = val_to_string(&self.eval_expr(url)?);
                let (validated, pinned_addrs) = validate_outbound_url(&url_s, self.state.config.allow_private_fetch)?;
                let hdrs_v = self.eval_expr(headers)?;
                let body_v = self.eval_expr(body)?;
                let mut builder = ureq::AgentBuilder::new()
                    .timeout(Duration::from_secs(15))
                    .redirects(0);
                if let Some(addrs) = pinned_addrs {
                    builder = builder.resolver(PinnedResolver(addrs));
                }
                let agent = builder.build();
                let mut req = agent.request(&method.to_uppercase(), validated.as_str());
                if let Some(hmap) = hdrs_v.as_object() {
                    for (hk, hv) in hmap {
                        req = req.set(hk, &val_to_string(hv));
                    }
                }
                let resp = if matches!(method.to_uppercase().as_str(), "POST" | "PUT" | "PATCH") {
                    if body_v.is_object() || body_v.is_array() {
                        req.send_json(body_v)
                    } else {
                        req.send_string(&val_to_string(&body_v))
                    }
                } else {
                    req.call()
                };
                match resp {
                    Ok(r) => {
                        let status = r.status();
                        let txt = read_capped_string(r, MAX_FETCH_BYTES)?;
                        let parsed = serde_json::from_str::<Value>(&txt).unwrap_or(Value::String(txt));
                        self.regs.insert(
                            *reg,
                            serde_json::json!({"status": status, "body": parsed}),
                        );
                    }
                    Err(ureq::Error::Status(code, r)) => {
                        let txt = read_capped_string(r, MAX_FETCH_BYTES)?;
                        let parsed = serde_json::from_str::<Value>(&txt).unwrap_or(Value::String(txt));
                        self.regs.insert(
                            *reg,
                            serde_json::json!({"status": code, "body": parsed}),
                        );
                    }
                    Err(e) => {
                        return Err(format!("HTTP fetch error: {}", e));
                    }
                }
            }
            Stmt::SmtpSend {
                reg,
                cfg,
                to,
                subject,
                body,
            } => {
                let cfg_v = self.eval_expr(cfg)?;
                let to_s = val_to_string(&self.eval_expr(to)?);
                let subj_s = val_to_string(&self.eval_expr(subject)?);
                let body_s = val_to_string(&self.eval_expr(body)?);

                let host = val_to_string(cfg_v.get("host").unwrap_or(&Value::Null));
                let port_raw = val_to_i64(cfg_v.get("port").unwrap_or(&serde_json::json!(587)));
                if port_raw > 65535 {
                    return Err(format!("Invalid SMTP port: {}", port_raw));
                }
                let port = if port_raw <= 0 { 587 } else { port_raw as u16 };
                let user = val_to_string(cfg_v.get("user").unwrap_or(&Value::Null));
                let pass = val_to_string(cfg_v.get("pass").unwrap_or(&Value::Null));
                let from = val_to_string(cfg_v.get("from").unwrap_or(&Value::Null));

                let is_html = cfg_v.get("html").map(is_truthy).unwrap_or(false)
                    || body_s.trim_start().to_ascii_lowercase().starts_with("<!doctype")
                    || body_s.trim_start().to_ascii_lowercase().starts_with("<html");

                let email_res = (|| -> Result<(), String> {
                    validate_outbound_host(&host, port, self.state.config.allow_private_fetch)?;
                    let msg = Message::builder()
                        .from(from.parse().map_err(|e| format!("bad from: {}", e))?)
                        .to(to_s.parse().map_err(|e| format!("bad to: {}", e))?)
                        .subject(subj_s)
                        .header(if is_html {
                            ContentType::TEXT_HTML
                        } else {
                            ContentType::TEXT_PLAIN
                        })
                        .body(body_s)
                        .map_err(|e| format!("email build err: {}", e))?;

                    let mut builder = if port == 465 {
                        SmtpTransport::relay(&host)
                            .map_err(|e| format!("smtp relay err: {}", e))?
                    } else {
                        SmtpTransport::starttls_relay(&host)
                            .map_err(|e| format!("smtp starttls err: {}", e))?
                    };
                    builder = builder.port(port).timeout(Some(Duration::from_secs(15)));
                    if !user.is_empty() {
                        builder = builder.credentials(Credentials::new(user, pass));
                    }
                    let mailer = builder.build();
                    mailer.send(&msg).map_err(|e| format!("smtp send err: {}", e))?;
                    Ok(())
                })();

                match email_res {
                    Ok(()) => {
                        self.regs.insert(*reg, serde_json::json!({"ok": true}));
                    }
                    Err(e) => {
                        self.regs.insert(*reg, serde_json::json!({"ok": false, "error": e}));
                    }
                }
            }
            Stmt::SseEvent(ev_e, data_e) => {
                let ev = val_to_string(&self.eval_expr(ev_e)?);
                let dt = val_to_string(&self.eval_expr(data_e)?);
                self.sse_events.push((ev, dt));
            }
            Stmt::WsSend { broadcast, msg } => {
                let m = val_to_string(&self.eval_expr(msg)?);
                self.ws_replies.push((*broadcast, m));
            }
            Stmt::ReturnJson(e) => {
                let v = self.eval_expr(e)?;
                self.json_resp = Some(v);
            }
            Stmt::ReturnRaw { mime, body } => {
                let m = val_to_string(&self.eval_expr(mime)?);
                let b = val_to_string(&self.eval_expr(body)?);
                self.raw_resp = Some((m, b));
            }
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn render_html_shell(
    title: &str,
    layout: u8,
    lang: &str,
    dir: &str,
    body: &str,
    extra_head: &str,
    extra_css: &str,
    extra_js: &str,
    nonce: &str,
    xss: bool,
) -> String {
    let t = esc_if(xss, title);
    let safe_lang = esc_if(true, lang);
    let safe_dir = esc_if(true, dir);
    let safe_css = escape_close_tag_ci(extra_css, "</style", "\\3c /style");
    let safe_js = escape_close_tag_ci(extra_js, "</script", "<\\/script");
    if layout == 0 {
        return format!(
            r#"<!DOCTYPE html>
<html lang="{safe_lang}" dir="{safe_dir}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{t}</title>
{extra_head}
<style nonce="{nonce}">{safe_css}</style>
</head>
<body>
{body}
<script nonce="{nonce}">{safe_js}</script>
</body>
</html>"#
        );
    }
    let default_theme = if layout == 2 { "light" } else { "dark" };
    format!(
        r#"<!DOCTYPE html>
<html lang="{safe_lang}" dir="{safe_dir}" data-theme="{default_theme}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{t}</title>
{extra_head}
<style nonce="{nonce}">
  :root, html[data-theme="dark"] {{
    --bg: #050811;
    --bg-glow: radial-gradient(900px 420px at 50% -80px, rgba(56, 189, 248, 0.14), transparent 70%);
    --fg: #f1f5f9;
    --muted: #94a3b8;
    --card: rgba(15, 23, 42, 0.78);
    --card-hover: rgba(30, 41, 59, 0.84);
    --border: rgba(148, 163, 184, 0.16);
    --input: rgba(7, 11, 20, 0.85);
    --link: #38bdf8;
    --accent: #0ea5e9;
    --accent-2: #6366f1;
    --ring: rgba(56, 189, 248, 0.28);
    --shadow: 0 20px 45px -20px rgba(0, 0, 0, 0.75);
  }}
  html[data-theme="light"] {{
    --bg: #f8fafc;
    --bg-glow: radial-gradient(900px 420px at 50% -80px, rgba(14, 165, 233, 0.12), transparent 70%);
    --fg: #0f172a;
    --muted: #475569;
    --card: rgba(255, 255, 255, 0.92);
    --card-hover: #ffffff;
    --border: rgba(15, 23, 42, 0.1);
    --input: #f1f5f9;
    --link: #0284c7;
    --accent: #0284c7;
    --accent-2: #4f46e5;
    --ring: rgba(2, 132, 199, 0.22);
    --shadow: 0 18px 40px -20px rgba(15, 23, 42, 0.14);
  }}
  *{{box-sizing:border-box;}}
  body{{
    margin:0;
    min-height:100vh;
    padding:2.25rem 1.25rem 4rem;
    background-color:var(--bg);
    background-image:var(--bg-glow);
    color:var(--fg);
    font:15px/1.65 "Inter","Noto Sans","Segoe UI",system-ui,-apple-system,sans-serif;
    -webkit-font-smoothing:antialiased;
    transition:background-color .25s ease,color .25s ease;
  }}
  .wrap{{max-width:780px;margin:0 auto;}}
  .topbar{{
    display:flex;
    align-items:center;
    justify-content:space-between;
    margin-bottom:1.75rem;
    padding-bottom:1rem;
    border-bottom:1px solid var(--border);
  }}
  .brand-chip{{
    display:inline-flex;
    align-items:center;
    gap:.5rem;
    font-size:12px;
    font-weight:700;
    letter-spacing:.06em;
    text-transform:uppercase;
    color:var(--muted);
  }}
  .brand-dot{{
    width:8px;
    height:8px;
    border-radius:999px;
    background:linear-gradient(135deg,var(--accent),var(--accent-2));
    box-shadow:0 0 10px var(--accent);
  }}
  .theme-btn{{
    margin:0;
    width:38px;
    height:38px;
    padding:0;
    border-radius:999px;
    border:1px solid var(--border);
    background:var(--card);
    color:var(--fg);
    cursor:pointer;
    display:inline-flex;
    align-items:center;
    justify-content:center;
    backdrop-filter:blur(10px);
    box-shadow:0 4px 14px -4px rgba(0,0,0,.25);
    transition:transform .15s ease,border-color .2s ease,background-color .2s ease;
  }}
  .theme-btn:hover{{border-color:var(--link);transform:translateY(-1px);}}
  .theme-btn:active{{transform:scale(.95);}}
  .theme-btn svg{{width:18px;height:18px;display:block;}}
  html[data-theme="dark"] .ico-moon{{display:none;}}
  html[data-theme="light"] .ico-sun{{display:none;}}
  .card{{
    background:var(--card);
    border:1px solid var(--border);
    border-radius:16px;
    padding:1.5rem 1.75rem;
    margin-bottom:1.25rem;
    backdrop-filter:blur(12px);
    box-shadow:var(--shadow);
    transition:border-color .2s ease,transform .2s ease,background-color .2s ease;
  }}
  .card:hover{{border-color:rgba(56,189,248,.32);}}
  h1{{font-size:clamp(1.65rem,3vw,2.15rem);font-weight:800;letter-spacing:-.025em;margin:0 0 .65rem;line-height:1.2;}}
  h2{{font-size:1.3rem;font-weight:700;letter-spacing:-.015em;margin:0 0 .65rem;line-height:1.25;}}
  h3{{font-size:1.05rem;font-weight:700;margin:0 0 .6rem;line-height:1.3;}}
  .card-title{{font-size:1.05rem;font-weight:700;margin:0 0 .6rem;line-height:1.3;}}
  p{{margin:.4rem 0 .85rem;color:var(--muted);}}
  .card p:last-child{{margin-bottom:0;}}
  label{{display:block;font-size:13px;font-weight:600;margin:.9rem 0 .35rem;color:var(--fg);}}
  input,textarea{{
    width:100%;
    padding:.75rem .95rem;
    border-radius:10px;
    border:1px solid var(--border);
    background:var(--input);
    color:var(--fg);
    font:inherit;
    unicode-bidi:plaintext;
    outline:none;
    transition:border-color .18s ease,box-shadow .18s ease;
  }}
  input:focus,textarea:focus{{border-color:var(--link);box-shadow:0 0 0 3px var(--ring);}}
  button[type="submit"],.btn-pri,.btn-sec{{
    margin-top:1.15rem;
    padding:.72rem 1.35rem;
    border-radius:10px;
    border:none;
    font:600 14px system-ui,-apple-system,sans-serif;
    cursor:pointer;
    display:inline-flex;
    align-items:center;
    justify-content:center;
    gap:.45rem;
    transition:transform .12s ease,filter .18s ease,box-shadow .18s ease;
  }}
  .btn-pri{{
    background:linear-gradient(135deg,var(--accent),var(--accent-2));
    color:#fff;
    box-shadow:0 8px 20px -8px rgba(14,165,233,.55);
  }}
  .btn-pri:hover{{filter:brightness(1.08);transform:translateY(-1px);}}
  .btn-sec{{background:rgba(148,163,184,.16);color:var(--fg);border:1px solid var(--border);}}
  .btn-sec:hover{{background:rgba(148,163,184,.25);}}
  button:active{{transform:translateY(1px);}}
  .alert{{
    padding:.95rem 1.15rem;
    border-radius:12px;
    background:rgba(14,165,233,.12);
    border:1px solid rgba(56,189,248,.32);
    border-inline-start:4px solid var(--link);
    margin:.9rem 0;
    color:var(--fg);
    font-weight:500;
  }}
  a{{color:var(--link);text-decoration:none;font-weight:500;transition:opacity .15s ease;}}
  a:hover{{text-decoration:underline;opacity:.9;}}
  .pill{{
    display:inline-flex;
    align-items:center;
    padding:.42rem .95rem;
    border-radius:999px;
    border:1px solid var(--border);
    background:var(--card);
    color:var(--fg);
    font-size:13px;
    font-weight:600;
    transition:border-color .18s ease,transform .15s ease,background-color .18s ease;
  }}
  .pill:hover{{text-decoration:none;border-color:var(--link);transform:translateY(-1px);}}
  {safe_css}
</style>
</head>
<body>
  <div class="wrap">
    <div class="topbar">
      <span class="brand-chip"><span class="brand-dot"></span>{t}</span>
      <button type="button" class="theme-btn" id="ailanmThemeToggle" aria-label="Toggle Light/Dark theme" title="Switch Light / Dark">
        <svg class="ico-sun" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4.93 4.93l1.41 1.41m11.32 11.32 1.41 1.41M2 12h2m16 0h2M4.93 19.07l1.41-1.41m11.32-11.32 1.41-1.41"/></svg>
        <svg class="ico-moon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/></svg>
      </button>
    </div>
    <main>{body}</main>
  </div>
  <script nonce="{nonce}">
    (function(){{
      var h=document.documentElement;
      try{{var s=localStorage.getItem('ailanm_theme');if(s==='light'||s==='dark')h.setAttribute('data-theme',s);}}catch(e){{}}
      var b=document.getElementById('ailanmThemeToggle');
      if(b)b.addEventListener('click',function(){{
        var nxt=h.getAttribute('data-theme')==='dark'?'light':'dark';
        h.setAttribute('data-theme',nxt);
        try{{localStorage.setItem('ailanm_theme',nxt);}}catch(e){{}}
      }});
    }})();
    {safe_js}
  </script>
</body>
</html>"#
    )
}

fn cmp_num(a: &Value, b: &Value) -> Option<std::cmp::Ordering> {
    if !is_float_val(a) && !is_float_val(b) {
        let ai = a
            .as_i64()
            .or_else(|| a.as_str().and_then(|s| s.trim().parse::<i64>().ok()));
        let bi = b
            .as_i64()
            .or_else(|| b.as_str().and_then(|s| s.trim().parse::<i64>().ok()));
        if let (Some(x), Some(y)) = (ai, bi) {
            return Some(x.cmp(&y));
        }
    }
    val_to_f64(a).partial_cmp(&val_to_f64(b))
}

fn expr_uses_session(expr: &Expr) -> bool {
    match expr {
        Expr::SessionUser | Expr::SessionRole => true,
        Expr::Call { args, .. } => args.iter().any(expr_uses_session),
        Expr::Map(entries) => entries.iter().any(|(_, v)| expr_uses_session(v)),
        _ => false,
    }
}

fn template_uses_session(tpl: &str) -> bool {
    let mut rest = tpl;
    while let Some(start) = rest.find("{{") {
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            break;
        };
        if matches!(after[..end].trim(), "#1" | "#2") {
            return true;
        }
        rest = &after[end + 2..];
    }
    false
}

fn stmts_use_session(stmts: &[Stmt], fns: &[crate::ir::UserFn], depth: usize) -> bool {
    if depth > 16 {
        return false;
    }
    for s in stmts {
        let hit = match s {
            Stmt::SetTitle(e)
            | Stmt::Heading(_, e)
            | Stmt::Text(e)
            | Stmt::Link { label: e, .. }
            | Stmt::CustomCss(e)
            | Stmt::CustomHead(e)
            | Stmt::CustomJs(e)
            | Stmt::HttpStatus(_, e)
            | Stmt::Message(e)
            | Stmt::Assign(_, e)
            | Stmt::ArrayPush(_, e)
            | Stmt::ReturnVal(e)
            | Stmt::ReturnJson(e)
            | Stmt::RevokeUserSessions(e)
            | Stmt::WsSend { msg: e, .. } => expr_uses_session(e),
            Stmt::ClearSession => true,
            Stmt::CustomHtml(e) => {
                expr_uses_session(e)
                    || matches!(e, Expr::HexStr(t) if template_uses_session(t))
            }
            Stmt::Card { title, body } => {
                expr_uses_session(title) || stmts_use_session(body, fns, depth + 1)
            }
            Stmt::SetHeader(a, b)
            | Stmt::SetLang { lang: a, dir: b }
            | Stmt::FileDownload { path: a, filename: b }
            | Stmt::AuditLog(a, b)
            | Stmt::SseEvent(a, b)
            | Stmt::ReturnRaw { mime: a, body: b } => {
                expr_uses_session(a) || expr_uses_session(b)
            }
            Stmt::SetSession(a, b) => {
                expr_uses_session(a) || b.as_ref().is_some_and(expr_uses_session)
            }
            Stmt::DbInsert { fields, .. } => fields.iter().any(|(_, v)| expr_uses_session(v)),
            Stmt::DbSelect { filter, .. }
            | Stmt::DbCount { filter, .. }
            | Stmt::DbDelete { filter, .. } => expr_uses_session(filter),
            Stmt::DbUpdate { filter, updates, .. } => {
                expr_uses_session(filter) || expr_uses_session(updates)
            }
            Stmt::DbTx(body) => stmts_use_session(body, fns, depth + 1),
            Stmt::ExtBridge { payload, .. } => expr_uses_session(payload),
            Stmt::HttpFetch { url, headers, body, .. } => {
                expr_uses_session(url) || expr_uses_session(headers) || expr_uses_session(body)
            }
            Stmt::SmtpSend { cfg, to, subject, body, .. } => {
                expr_uses_session(cfg)
                    || expr_uses_session(to)
                    || expr_uses_session(subject)
                    || expr_uses_session(body)
            }
            Stmt::IfElse { cond, then_branch, else_branch } => {
                expr_uses_session(cond)
                    || stmts_use_session(then_branch, fns, depth + 1)
                    || stmts_use_session(else_branch, fns, depth + 1)
            }
            Stmt::ForEach { body, .. } => stmts_use_session(body, fns, depth + 1),
            Stmt::WhileLoop { cond, body } => {
                expr_uses_session(cond) || stmts_use_session(body, fns, depth + 1)
            }
            Stmt::Form { fields, .. } => stmts_use_session(fields, fns, depth + 1),
            Stmt::CallFn { name, args, .. } => {
                args.iter().any(expr_uses_session)
                    || fns
                        .iter()
                        .find(|f| f.name == *name)
                        .is_some_and(|f| stmts_use_session(&f.body, fns, depth + 1))
            }
            _ => false,
        };
        if hit {
            return true;
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
async fn handle_ws_socket(
    mut socket: WebSocket,
    state: Arc<RuntimeState>,
    route: Route,
    ws_path: String,
    base_params: HashMap<String, String>,
    path_params: HashMap<String, String>,
    ws_headers: HashMap<String, String>,
    session_user: String,
    session_role: String,
    session_jti: String,
    session_token: Option<String>,
    is_https: bool,
    mut shutdown_rx: Option<tokio::sync::watch::Receiver<bool>>,
) {
    let hub = state.ws_hub(&ws_path);
    let mut rx = hub.subscribe();
    const MAX_WS_MSG_BYTES: usize = 64 * 1024;
    const WS_MAX_MSGS_PER_10S: usize = 60;
    let mut msg_timestamps: std::collections::VecDeque<std::time::Instant> =
        std::collections::VecDeque::new();
    let mut idle_ping = tokio::time::interval(Duration::from_secs(60));
    idle_ping.tick().await;

    loop {
        tokio::select! {
            _ = async {
                match shutdown_rx.as_mut() {
                    Some(rx_sd) => wait_shutdown(rx_sd).await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                let _ = socket.send(WsMsg::Close(None)).await;
                break;
            }
            _ = idle_ping.tick() => {
                if socket.send(WsMsg::Ping(Vec::new())).await.is_err() {
                    break;
                }
            }
            msg_opt = socket.recv() => {
                match msg_opt {
                    Some(Ok(WsMsg::Text(txt))) => {
                        if txt.len() > MAX_WS_MSG_BYTES {
                            let _ = socket.send(WsMsg::Close(None)).await;
                            break;
                        }
                        let now = std::time::Instant::now();
                        while let Some(&front) = msg_timestamps.front() {
                            if now.duration_since(front) > Duration::from_secs(10) {
                                msg_timestamps.pop_front();
                            } else {
                                break;
                            }
                        }
                        if msg_timestamps.len() >= WS_MAX_MSGS_PER_10S {
                            let _ = socket.send(WsMsg::Close(None)).await;
                            break;
                        }
                        msg_timestamps.push_back(now);

                        if let Some(ref sid) = session_token {
                            let st_auth = Arc::clone(&state);
                            let sid_cl = sid.clone();
                            let still_valid = tokio::task::spawn_blocking(move || {
                                st_auth.auth.verify_session(&sid_cl).is_some()
                            })
                            .await
                            .unwrap_or(false);
                            if !still_valid {
                                let _ = socket.send(WsMsg::Close(None)).await;
                                break;
                            }
                        }

                        let st = Arc::clone(&state);
                        let rt = route.clone();
                        let mut p = base_params.clone();
                        p.insert("msg".into(), txt.to_string());
                        if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(&txt) {
                            for (k, v) in obj {
                                p.insert(k, val_to_string(&v));
                            }
                        }
                        for (k, v) in &path_params {
                            p.insert(k.clone(), v.clone());
                        }
                        let su = session_user.clone();
                        let sr = session_role.clone();
                        let sj = session_jti.clone();
                        let stok = session_token.clone();
                        let wh = ws_headers.clone();
                        let res = tokio::task::spawn_blocking(move || {
                            let mut ctx = ExecCtx {
                                state: &st,
                                params: p,
                                req_headers: wh,
                                session_user: su,
                                session_role: sr,
                                session_jti: sj,
                                session_token: stok,
                                is_https,
                                regs: HashMap::new(),
                                html_body: String::new(),
                                extra_head: String::new(),
                                extra_css: String::new(),
                                extra_js: String::new(),
                                extra_headers: Vec::new(),
                                file_download: None,
                                sse_events: Vec::new(),
                                ws_replies: Vec::new(),
                                title: st.app.name.clone(),
                                layout: 1,
                                html_lang: "en".into(),
                                html_dir: "auto".into(),
                                redirect: None,
                                json_resp: None,
                                raw_resp: None,
                                status_override: None,
                                set_cookie: None,
                                clear_site_data: false,
                                fn_return: None,
                                call_depth: 0,
        tx_db: None,
                            };
                            if let Err(e) = ctx.exec_stmts(&rt.body) {
                                eprintln!("[WS ERROR] {}: {}", rt.path, e);
                            }
                            (std::mem::take(&mut ctx.ws_replies), ctx.json_resp.take())
                        }).await;

                        if let Ok((replies, json_opt)) = res {
                            for (bcast, m) in replies {
                                if bcast {
                                    let _ = hub.send(m.clone());
                                    if state.db.pg_dsn().is_some() {
                                        let st_pub = Arc::clone(&state);
                                        let path_pub = route.path.clone();
                                        tokio::task::spawn_blocking(move || {
                                            st_pub.publish_ws_bus(&path_pub, &m);
                                        });
                                    }
                                } else {
                                    let _ = socket.send(WsMsg::Text(m)).await;
                                }
                            }
                            if let Some(jv) = json_opt {
                                let _ = socket.send(WsMsg::Text(jv.to_string())).await;
                            }
                        }
                    }
                    Some(Ok(WsMsg::Binary(bin))) => {
                        if bin.len() > MAX_WS_MSG_BYTES {
                            let _ = socket.send(WsMsg::Close(None)).await;
                            break;
                        }
                        let now = std::time::Instant::now();
                        while let Some(&front) = msg_timestamps.front() {
                            if now.duration_since(front) > Duration::from_secs(10) {
                                msg_timestamps.pop_front();
                            } else {
                                break;
                            }
                        }
                        if msg_timestamps.len() >= WS_MAX_MSGS_PER_10S {
                            let _ = socket.send(WsMsg::Close(None)).await;
                            break;
                        }
                        msg_timestamps.push_back(now);
                    }
                    Some(Ok(WsMsg::Close(_))) | None => break,
                    _ => {}
                }
            }
            bcast_res = rx.recv() => {
                if let Ok(msg) = bcast_res {
                    if let Some(ref sid) = session_token {
                        let st_auth = Arc::clone(&state);
                        let sid_cl = sid.clone();
                        let still_valid = tokio::task::spawn_blocking(move || {
                            st_auth.auth.verify_session(&sid_cl).is_some()
                        })
                        .await
                        .unwrap_or(false);
                        if !still_valid {
                            let _ = socket.send(WsMsg::Close(None)).await;
                            break;
                        }
                    }
                    if socket.send(WsMsg::Text(msg)).await.is_err() {
                        break;
                    }
                }
            }
        }
    }
    drop(rx);
    if hub.receiver_count() == 0 {
        if let Ok(mut hubs) = state.ws_hubs.lock() {
            if hubs
                .get(&ws_path)
                .map(|s| s.receiver_count() == 0)
                .unwrap_or(false)
            {
                hubs.remove(&ws_path);
            }
        }
    }
}

async fn handle_axum_request(
    State(state): State<Arc<RuntimeState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    ws_opt: Option<WebSocketUpgrade>,
    shutdown_rx_opt: Option<axum::Extension<tokio::sync::watch::Receiver<bool>>>,
    req: Request<Body>,
) -> Response<Body> {
    let hdrs = req.headers().clone();
    let method_str = req.method().as_str().to_string();
    let is_mutation = matches!(method_str.as_str(), "POST" | "PUT" | "DELETE" | "PATCH");
    let url_str = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    let ip = client_ip(&hdrs, peer, state.config.trust_proxy);
    let is_https = is_https_hdr(&hdrs, peer, state.config.trust_proxy);
    let csp_allow = state.config.csp_allow.clone();
    let cors_origin = state.config.cors_origin.clone();

    if method_str == "OPTIONS" && !cors_origin.trim().is_empty() {
        let mut r = Response::builder()
            .status(StatusCode::NO_CONTENT)
            .body(Body::empty())
            .unwrap();
        add_hdr_resp(
            &mut r,
            "Access-Control-Allow-Methods",
            "GET, POST, PUT, DELETE, PATCH, OPTIONS",
        );
        add_hdr_resp(
            &mut r,
            "Access-Control-Allow-Headers",
            "Content-Type, Authorization, X-CSRF-Token",
        );
        add_hdr_resp(&mut r, "Access-Control-Max-Age", "86400");
        apply_common_security_headers(&mut r, None, true, is_https, &csp_allow, &cors_origin);
        return r;
    }

    let hit_get_limit = !is_mutation
        && state.config.rate_get > 0
        && !state.auth.check_rate_limit(&format!("g:{}", ip), state.config.rate_get, 60);
    let hit_post_limit = is_mutation
        && state.config.rate_post > 0
        && !state.auth.check_rate_limit(&format!("p:{}", ip), state.config.rate_post, 60);

    if hit_get_limit || hit_post_limit {
        let mut r = Response::builder()
            .status(StatusCode::TOO_MANY_REQUESTS)
            .body(Body::from("429 Too Many Requests"))
            .unwrap();
        add_hdr_resp(&mut r, "Retry-After", "60");
        apply_common_security_headers(&mut r, None, true, is_https, &csp_allow, &cors_origin);
        return r;
    }

    // WebSocket upgrade check (⌘15)
    if let Some(ws) = ws_opt {
        if !verify_same_origin(&hdrs, is_https) {
            let mut r = Response::builder()
                .status(StatusCode::FORBIDDEN)
                .body(Body::from("403 Forbidden: Cross-Origin WebSocket blocked"))
                .unwrap();
            apply_common_security_headers(&mut r, None, true, is_https, &csp_allow, &cors_origin);
            return r;
        }
        if let Some((route, path_params)) = match_route(&state.app.routes, "WS", &url_str) {
            let mut params = HashMap::new();
            if let Some((_, qs)) = url_str.split_once('?') {
                for (k, v) in url::form_urlencoded::parse(qs.as_bytes()) {
                    params.insert(k.into_owned(), v.into_owned());
                }
            }
            params.extend(path_params.clone());
            let mut cookies = parse_cookies(&hdrs);
            let sid_opt = cookies
                .remove("__Host-ailanm_sid")
                .or_else(|| cookies.remove("ailanm_sid"));
            for mut v in cookies.into_values() {
                v.zeroize();
            }
            let claims_opt = match sid_opt.clone() {
                Some(sid) => {
                    let st_auth = Arc::clone(&state);
                    tokio::task::spawn_blocking(move || st_auth.auth.verify_session(&sid))
                        .await
                        .ok()
                        .flatten()
                }
                None => None,
            };
            if stmts_use_session(&route.body, &state.app.fns, 0) && claims_opt.is_none() {
                let mut r = Response::builder()
                    .status(StatusCode::UNAUTHORIZED)
                    .body(Body::from("401 Unauthorized: Authenticated session required for WebSocket"))
                    .unwrap();
                apply_common_security_headers(&mut r, None, true, is_https, &csp_allow, &cors_origin);
                return r;
            }
            let session_user = claims_opt.as_ref().map(|c| c.sub.clone()).unwrap_or_default();
            let session_role = claims_opt.as_ref().map(|c| c.role.clone()).unwrap_or_default();
            let session_jti = claims_opt.as_ref().map(|c| c.jti.clone()).unwrap_or_default();
            let ws_session_token = if session_jti.is_empty() { None } else { sid_opt };
            let rt_clone = route.clone();
            let st_clone = Arc::clone(&state);
            let raw_ws_path = url_str.split('?').next().unwrap_or("/");
            let ws_path = format!("/{}", split_path_segs(raw_ws_path).join("/"));
            let mut ws_headers = HashMap::new();
            for (k, v) in hdrs.iter() {
                if let Ok(vs) = v.to_str() {
                    ws_headers.insert(k.as_str().to_ascii_lowercase(), vs.to_string());
                }
            }
            let sd_rx = shutdown_rx_opt.map(|axum::Extension(r)| r);
            return ws
                .on_upgrade(move |socket| {
                    handle_ws_socket(
                        socket,
                        st_clone,
                        rt_clone,
                        ws_path,
                        params,
                        path_params,
                        ws_headers,
                        session_user,
                        session_role,
                        session_jti,
                        ws_session_token,
                        is_https,
                        sd_rx,
                    )
                })
                .into_response();
        }
    }

    let clean_path = url_str.split('?').next().unwrap_or("/");
    if method_str == "GET" || method_str == "HEAD" {
        if let Some(rel) = clean_path.strip_prefix("/assets/") {
            if let Some(ref dir) = state.assets_dir {
                let d = dir.clone();
                let r_rel = rel.to_string();
                let h_cl = hdrs.clone();
                let csp_cl = csp_allow.clone();
                let cors_cl = cors_origin.clone();
                if let Ok(Some(mut resp)) = tokio::task::spawn_blocking(move || {
                    serve_static_dir(&d, &r_rel, &h_cl, false, is_https, &csp_cl, &cors_cl)
                })
                .await
                {
                    if method_str == "HEAD" {
                        *resp.body_mut() = Body::empty();
                    }
                    return resp;
                }
            }
        }
        if let Some(rel) = clean_path.strip_prefix("/uploads/") {
            if let Some(ref dir) = state.uploads_dir {
                let d = dir.clone();
                let r_rel = rel.to_string();
                let h_cl = hdrs.clone();
                let csp_cl = csp_allow.clone();
                let cors_cl = cors_origin.clone();
                if let Ok(Some(mut resp)) = tokio::task::spawn_blocking(move || {
                    serve_static_dir(&d, &r_rel, &h_cl, true, is_https, &csp_cl, &cors_cl)
                })
                .await
                {
                    if method_str == "HEAD" {
                        *resp.body_mut() = Body::empty();
                    }
                    return resp;
                }
            }
        }
    }

    let (route, path_params) = match match_route(&state.app.routes, &method_str, &url_str) {
        Some((r, p)) => (r.clone(), p),
        None => {
            let mut r = Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Body::from("404 Not Found"))
                .unwrap();
            apply_common_security_headers(&mut r, None, true, is_https, &csp_allow, &cors_origin);
            return r;
        }
    };

    let mut params = HashMap::new();
    if let Some((_, qs)) = url_str.split_once('?') {
        for (k, v) in url::form_urlencoded::parse(qs.as_bytes()) {
            params.insert(k.into_owned(), v.into_owned());
        }
    }

    let mut is_form_post = false;
    let mut pending_upload_files: Vec<(String, String, Vec<u8>)> = Vec::new();
    if is_mutation {
        let cors_trimmed = cors_origin.trim();
        let cors_allowed = !cors_trimmed.is_empty()
            && get_hdr(&hdrs, "origin")
                .map(|o| cors_trimmed == "*" || o.trim().eq_ignore_ascii_case(cors_trimmed))
                .unwrap_or(false);
        if !cors_allowed && !verify_same_origin(&hdrs, is_https) {
            let mut r = Response::builder()
                .status(StatusCode::FORBIDDEN)
                .body(Body::from("403 Forbidden: Cross-Origin request blocked"))
                .unwrap();
            apply_common_security_headers(&mut r, None, true, is_https, &csp_allow, &cors_origin);
            return r;
        }

        let mut body_bytes = match axum::body::to_bytes(req.into_body(), state.config.max_body_bytes).await {
            Ok(b) => b.to_vec(),
            Err(_) => {
                let mut r = Response::builder()
                    .status(StatusCode::PAYLOAD_TOO_LARGE)
                    .body(Body::from("413 Payload Too Large"))
                    .unwrap();
                apply_common_security_headers(&mut r, None, true, is_https, &csp_allow, &cors_origin);
                return r;
            }
        };

        let ct = get_hdr(&hdrs, "content-type").unwrap_or("").to_string();
        let ct_lower = ct.to_lowercase();

        if ct_lower.contains("application/json")
            || ct_lower.starts_with("text/plain")
            || (ct_lower.is_empty() && method_str != "POST")
            || (body_bytes.is_empty()
                && method_str != "POST"
                && !ct_lower.contains("application/x-www-form-urlencoded"))
        {
            if ct_lower.starts_with("text/plain") {
                is_form_post = true;
            }
            if let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(&body_bytes) {
                for (k, mut v) in obj {
                    params.insert(k, val_to_string(&v));
                    zeroize_json_value(&mut v);
                }
            }
            if let Ok(raw_txt) = std::str::from_utf8(&body_bytes) {
                params.entry("_raw_body".into()).or_insert_with(|| raw_txt.to_string());
            }
        } else if ct_lower.contains("multipart/form-data") {
            is_form_post = true;
            if let Some(boundary) = ct.split(';').find_map(|part| {
                let p = part.trim();
                if p.len() >= 9 && p[..9].eq_ignore_ascii_case("boundary=") {
                    Some(p[9..].trim().trim_matches('"'))
                } else {
                    None
                }
            }) {
                if !boundary.is_empty() {
                    let parsed = parse_multipart_in_memory(&body_bytes, boundary);
                    for (k, v) in parsed.fields {
                        params.insert(k, v);
                    }
                    pending_upload_files = parsed.files;
                }
            }
        } else {
            is_form_post = true;
            for (k, v) in url::form_urlencoded::parse(&body_bytes) {
                params.insert(k.into_owned(), v.into_owned());
            }
        }
        body_bytes.zeroize();
    }

    let mut cookies = parse_cookies(&hdrs);
    let session_token = cookies
        .remove("__Host-ailanm_sid")
        .or_else(|| cookies.remove("ailanm_sid"));
    for mut v in cookies.into_values() {
        v.zeroize();
    }
    let claims_opt = match session_token.clone() {
        Some(sid) => {
            let st_auth = Arc::clone(&state);
            tokio::task::spawn_blocking(move || st_auth.auth.verify_session(&sid))
                .await
                .ok()
                .flatten()
        }
        None => None,
    };
    let has_session_cookie = session_token.is_some();

    if is_mutation && (is_form_post || has_session_cookie) && state.app.csrf {
        let tok = params
            .get("_csrf")
            .map(|s| s.as_str())
            .or_else(|| get_hdr(&hdrs, "x-csrf-token"))
            .unwrap_or("");
        let csrf_scope = claims_opt.as_ref().map(|c| c.jti.as_str());
        if !state.auth.verify_csrf_for(tok, csrf_scope) {
            let mut r = Response::builder()
                .status(StatusCode::FORBIDDEN)
                .body(Body::from("403 Forbidden: Invalid or missing CSRF token"))
                .unwrap();
            apply_common_security_headers(&mut r, None, true, is_https, &csp_allow, &cors_origin);
            return r;
        }
    }

    let mut req_headers = HashMap::new();
    for (k, v) in hdrs.iter() {
        if let Ok(vs) = v.to_str() {
            req_headers.insert(k.as_str().to_ascii_lowercase(), vs.to_string());
        }
    }

    let st_exec = Arc::clone(&state);
    let exec_res = tokio::task::spawn_blocking(move || {
        let mut saved_upload_paths = Vec::new();
        if !pending_upload_files.is_empty() {
            let (saved, paths) =
                persist_multipart_files(pending_upload_files, st_exec.uploads_dir.as_deref());
            saved_upload_paths = paths;
            for (k, v) in saved {
                params.insert(k, v);
            }
        }
        // Route path parameters always take precedence over query/body/upload keys.
        params.extend(path_params);

        let session_user = claims_opt.as_ref().map(|c| c.sub.clone()).unwrap_or_default();
        let session_role = claims_opt.as_ref().map(|c| c.role.clone()).unwrap_or_default();
        let session_jti = claims_opt.as_ref().map(|c| c.jti.clone()).unwrap_or_default();
        let mut ctx = ExecCtx {
            state: &st_exec,
            params,
            req_headers,
            session_user,
            session_role,
            session_jti,
            session_token,
            is_https,
            regs: HashMap::new(),
            html_body: String::new(),
            extra_head: String::new(),
            extra_css: String::new(),
            extra_js: String::new(),
            extra_headers: Vec::new(),
            file_download: None,
            sse_events: Vec::new(),
            ws_replies: Vec::new(),
            title: st_exec.app.name.clone(),
            layout: 1,
            html_lang: "en".into(),
            html_dir: "auto".into(),
            redirect: None,
            json_resp: None,
            raw_resp: None,
            status_override: None,
            set_cookie: None,
            clear_site_data: false,
            fn_return: None,
            call_depth: 0,
        tx_db: None,
        };
        if let Err(e) = ctx.exec_stmts(&route.body) {
            for p in &saved_upload_paths {
                let _ = fs::remove_file(p);
            }
            return Err(e);
        }
        if ctx
            .status_override
            .as_ref()
            .is_some_and(|(code, _)| *code >= 400)
        {
            for p in &saved_upload_paths {
                let _ = fs::remove_file(p);
            }
        }
        Ok::<_, String>((
            std::mem::take(&mut ctx.title),
            ctx.layout,
            std::mem::take(&mut ctx.html_lang),
            std::mem::take(&mut ctx.html_dir),
            std::mem::take(&mut ctx.html_body),
            std::mem::take(&mut ctx.extra_head),
            std::mem::take(&mut ctx.extra_css),
            std::mem::take(&mut ctx.extra_js),
            std::mem::take(&mut ctx.extra_headers),
            ctx.file_download.take(),
            std::mem::take(&mut ctx.sse_events),
            ctx.redirect.take(),
            ctx.json_resp.take(),
            ctx.raw_resp.take(),
            ctx.status_override.take(),
            ctx.set_cookie.take(),
            ctx.clear_site_data,
        ))
    })
    .await;

    let (
        title,
        layout,
        html_lang,
        html_dir,
        html_body,
        extra_head,
        extra_css,
        extra_js,
        extra_headers,
        file_download,
        sse_events,
        redirect,
        json_resp,
        raw_resp,
        status_override,
        set_cookie,
        clear_site_data,
    ) = match exec_res {
        Ok(Ok(tup)) => tup,
        Ok(Err(err)) => {
            eprintln!("[RUNTIME ERROR] {} {}: {}", method_str, clean_path, err);
            let mut r = Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .body(Body::from("500 Internal Server Error"))
                .unwrap();
            apply_common_security_headers(&mut r, None, true, is_https, &csp_allow, &cors_origin);
            return r;
        }
        Err(e) => {
            eprintln!("[WORKER ERROR] {} {}: {}", method_str, clean_path, e);
            let mut r = Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .body(Body::from("500 Internal Server Error"))
                .unwrap();
            apply_common_security_headers(&mut r, None, true, is_https, &csp_allow, &cors_origin);
            return r;
        }
    };

    let nonce = AuthEngine::issue_csp_nonce();
    let mut resp = if let Some((fpath, fname)) = file_download {
        let safe_name = fname.replace(['"', '/', '\\', '\r', '\n'], "_");
        let uploads_dir = state.uploads_dir.clone();
        let assets_dir = state.assets_dir.clone();
        let dl_res = tokio::task::spawn_blocking(move || -> Result<Option<Vec<u8>>, StatusCode> {
            const MAX_DOWNLOAD_BYTES: u64 = 64 * 1024 * 1024;
            let trimmed = fpath.trim_start_matches('/');
            for (base_opt, prefix) in [
                (uploads_dir.as_deref(), "uploads/"),
                (assets_dir.as_deref(), "assets/"),
            ] {
                if let Some(base) = base_opt {
                    if let Ok(b_canon) = fs::canonicalize(base) {
                        let rel = trimmed.strip_prefix(prefix).unwrap_or(trimmed);
                        if let Ok(t_canon) = fs::canonicalize(b_canon.join(rel)) {
                            if t_canon.starts_with(&b_canon) && t_canon.is_file() {
                                if fs::metadata(&t_canon).is_ok_and(|meta| meta.len() > MAX_DOWNLOAD_BYTES) {
                                    return Err(StatusCode::PAYLOAD_TOO_LARGE);
                                }
                                if let Ok(bytes) = fs::read(t_canon) {
                                    return Ok(Some(bytes));
                                }
                            }
                        }
                    }
                }
            }
            Ok(None)
        })
        .await;
        match dl_res {
            Ok(Ok(Some(bytes))) => {
                let mut r = Response::builder()
                    .status(StatusCode::OK)
                    .body(Body::from(bytes))
                    .unwrap();
                add_hdr_resp(&mut r, "Content-Type", "application/octet-stream");
                add_hdr_resp(
                    &mut r,
                    "Content-Disposition",
                    &format!("attachment; filename=\"{}\"", safe_name),
                );
                apply_common_security_headers(&mut r, None, true, is_https, &csp_allow, &cors_origin);
                r
            }
            Ok(Err(code)) => {
                let mut r = Response::builder()
                    .status(code)
                    .body(Body::from("413 File Too Large"))
                    .unwrap();
                apply_common_security_headers(&mut r, None, true, is_https, &csp_allow, &cors_origin);
                r
            }
            _ => {
                let mut r = Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(Body::from("404 File Not Found"))
                    .unwrap();
                apply_common_security_headers(&mut r, None, true, is_https, &csp_allow, &cors_origin);
                r
            }
        }
    } else if !sse_events.is_empty() {
        let mut sse_buf = String::new();
        for (ev, dt) in &sse_events {
            if !ev.is_empty() {
                sse_buf.push_str(&format!("event: {}\n", ev.replace(['\r', '\n'], "")));
            }
            if dt.is_empty() {
                sse_buf.push_str("data: \n");
            } else {
                for line in dt.lines() {
                    sse_buf.push_str(&format!("data: {}\n", line));
                }
            }
            sse_buf.push('\n');
        }
        let mut r = Response::builder()
            .status(StatusCode::OK)
            .body(Body::from(sse_buf))
            .unwrap();
        add_hdr_resp(&mut r, "Content-Type", "text/event-stream; charset=utf-8");
        apply_common_security_headers(&mut r, None, true, is_https, &csp_allow, &cors_origin);
        r
    } else if let Some((code, msg)) = status_override {
        let st = StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_REQUEST);
        if let Some(mut jv) = json_resp {
            let body_str = jv.to_string();
            zeroize_json_value(&mut jv);
            let mut r = Response::builder()
                .status(st)
                .body(Body::from(body_str))
                .unwrap();
            add_hdr_resp(&mut r, "Content-Type", "application/json; charset=utf-8");
            apply_common_security_headers(&mut r, None, true, is_https, &csp_allow, &cors_origin);
            r
        } else {
            let mut r = Response::builder().status(st).body(Body::from(msg)).unwrap();
            add_hdr_resp(&mut r, "Content-Type", "text/plain; charset=utf-8");
            apply_common_security_headers(&mut r, None, true, is_https, &csp_allow, &cors_origin);
            r
        }
    } else if let Some(loc) = redirect {
        let mut r = Response::builder()
            .status(StatusCode::FOUND)
            .body(Body::empty())
            .unwrap();
        add_hdr_resp(&mut r, "Location", &loc);
        apply_common_security_headers(&mut r, None, true, is_https, &csp_allow, &cors_origin);
        r
    } else if let Some((mime, raw_body)) = raw_resp {
        let safe_mime = if mime.trim().is_empty() {
            "text/plain; charset=utf-8"
        } else {
            mime.trim()
        };
        let mut r = Response::builder()
            .status(StatusCode::OK)
            .body(Body::from(raw_body))
            .unwrap();
        add_hdr_resp(&mut r, "Content-Type", safe_mime);
        apply_common_security_headers(&mut r, None, false, is_https, &csp_allow, &cors_origin);
        let lower_mime = safe_mime.to_ascii_lowercase();
        if lower_mime.contains("html") || lower_mime.contains("svg") || lower_mime.contains("xhtml") {
            add_hdr_resp(&mut r, "Content-Security-Policy", "default-src 'none'; sandbox");
        }
        r
    } else if let Some(mut jv) = json_resp {
        let body_str = jv.to_string();
        zeroize_json_value(&mut jv);
        let mut r = Response::builder()
            .status(StatusCode::OK)
            .body(Body::from(body_str))
            .unwrap();
        add_hdr_resp(&mut r, "Content-Type", "application/json; charset=utf-8");
        apply_common_security_headers(&mut r, None, true, is_https, &csp_allow, &cors_origin);
        r
    } else {
        let html = render_html_shell(
            &title,
            layout,
            &html_lang,
            &html_dir,
            &html_body,
            &extra_head,
            &extra_css,
            &extra_js,
            &nonce,
            state.app.xss_escape,
        );
        let mut r = Response::builder()
            .status(StatusCode::OK)
            .body(Body::from(html))
            .unwrap();
        add_hdr_resp(&mut r, "Content-Type", "text/html; charset=utf-8");
        apply_common_security_headers(&mut r, Some(&nonce), true, is_https, &csp_allow, &cors_origin);
        r
    };

    for (hk, hv) in extra_headers {
        add_hdr_resp(&mut resp, &hk, &hv);
    }
    if let Some(cookie) = set_cookie {
        add_hdr_resp(&mut resp, "Set-Cookie", &cookie);
    }
    if clear_site_data {
        add_hdr_resp(&mut resp, "Clear-Site-Data", "\"cookies\", \"storage\"");
    }
    if method_str == "HEAD" {
        *resp.body_mut() = Body::empty();
    }
    resp
}

async fn bind_listener(addr: &str, reuse_port: bool) -> Result<tokio::net::TcpListener, String> {
    #[cfg(unix)]
    if reuse_port {
        let addrs: Vec<SocketAddr> = addr
            .to_socket_addrs()
            .map_err(|e| format!("Failed to resolve {}: {}", addr, e))?
            .collect();
        if addrs.is_empty() {
            return Err(format!("No socket addresses resolved for {}", addr));
        }
        let mut last_err = None;
        for sock_addr in addrs {
            let domain = socket2::Domain::for_address(sock_addr);
            let sock = match socket2::Socket::new(
                domain,
                socket2::Type::STREAM,
                Some(socket2::Protocol::TCP),
            ) {
                Ok(s) => s,
                Err(e) => {
                    last_err = Some(e);
                    continue;
                }
            };
            if let Err(e) = sock.set_reuse_address(true) {
                last_err = Some(e);
                continue;
            }
            if let Err(e) = sock.set_reuse_port(true) {
                last_err = Some(e);
                continue;
            }
            if let Err(e) = sock.set_nonblocking(true) {
                last_err = Some(e);
                continue;
            }
            if let Err(e) = sock.bind(&sock_addr.into()) {
                last_err = Some(e);
                continue;
            }
            if let Err(e) = sock.listen(1024) {
                last_err = Some(e);
                continue;
            }
            let std_listener: std::net::TcpListener = sock.into();
            return tokio::net::TcpListener::from_std(std_listener)
                .map_err(|e| format!("Failed to convert listener for {}: {}", addr, e));
        }
        return Err(format!(
            "Failed to bind {} with SO_REUSEPORT: {}",
            addr,
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "unknown error".to_string())
        ));
    }

    let _ = reuse_port;
    tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| format!("Failed to bind {}: {}", addr, e))
}

fn handover_pid_file(pid_path: &Path) -> Result<(), String> {
    let my_pid = std::process::id();
    let old_pid = fs::read_to_string(pid_path)
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok());

    if let Some(parent) = pid_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create PID dir {}: {}", parent.display(), e))?;
        }
    }
    let tmp_path = pid_path.with_extension(format!("tmp.{}", my_pid));
    {
        use std::io::Write;
        let mut opts = fs::OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        opts.open(&tmp_path)
            .and_then(|mut f| f.write_all(format!("{}\n", my_pid).as_bytes()))
            .map_err(|e| format!("Failed to write temp PID file {}: {}", tmp_path.display(), e))?;
    }
    fs::rename(&tmp_path, pid_path)
        .map_err(|e| format!("Failed to update PID file {}: {}", pid_path.display(), e))?;

    #[cfg(unix)]
    if let Some(prev) = old_pid {
        if prev > 1 && prev != my_pid {
            let comm_path = format!("/proc/{}/comm", prev);
            let self_comm = std::env::current_exe()
                .ok()
                .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()));
            let is_ailanm = match fs::read_to_string(&comm_path) {
                Ok(c) => {
                    let ct = c.trim();
                    ct.starts_with("ailanm")
                        || self_comm
                            .as_deref()
                            .map(|sc| ct == sc || sc.starts_with(ct))
                            .unwrap_or(false)
                }
                Err(_) if Path::new("/proc").exists() => false,
                Err(_) => std::process::Command::new("ps")
                    .args(["-p", &prev.to_string(), "-o", "comm="])
                    .output()
                    .ok()
                    .filter(|o| o.status.success())
                    .map(|o| {
                        let out = String::from_utf8_lossy(&o.stdout);
                        let cmd_name = Path::new(out.trim())
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or(out.trim());
                        cmd_name.starts_with("ailanm")
                            || self_comm
                                .as_deref()
                                .map(|sc| cmd_name == sc || sc.starts_with(cmd_name))
                                .unwrap_or(false)
                    })
                    .unwrap_or(false),
            };
            if is_ailanm {
                match std::process::Command::new("kill")
                    .args(["-TERM", &prev.to_string()])
                    .status()
                {
                    Ok(st) if st.success() => {
                        println!(
                            "[OK] Zero-downtime handover: sent SIGTERM to previous PID {} (new PID {}).",
                            prev, my_pid
                        );
                    }
                    Ok(st) => {
                        eprintln!(
                            "[WARN] Handover SIGTERM to PID {} exited with status {}",
                            prev, st
                        );
                    }
                    Err(e) => {
                        eprintln!("[WARN] Failed to signal previous PID {}: {}", prev, e);
                    }
                }
            } else {
                eprintln!(
                    "[WARN] Stale PID {} does not belong to ailanm; skipping SIGTERM.",
                    prev
                );
            }
        }
    }
    #[cfg(not(unix))]
    let _ = old_pid;

    Ok(())
}

async fn wait_shutdown(rx: &mut tokio::sync::watch::Receiver<bool>) {
    let _ = rx.wait_for(|&v| v).await;
}

pub fn default_pid_file_for_input(input: &Path) -> PathBuf {
    input.with_extension("pid")
}

/// Best-effort OS-level process memory hardening:
/// - Disables core dumps & non-root ptrace (`PR_SET_DUMPABLE = 0`)
/// - Attempts `mlockall(MCL_CURRENT | MCL_FUTURE)` so RAM is not paged to disk swap
///   (best-effort: if `RLIMIT_MEMLOCK` is capped on shared VPS, server continues normally).
pub fn harden_process_memory() {
    #[cfg(target_os = "linux")]
    {
        let _ = rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable);
        let _ = rustix::mm::mlockall(
            rustix::mm::MlockAllFlags::CURRENT | rustix::mm::MlockAllFlags::FUTURE,
        );
    }
}

pub fn build_router(
    shared: Arc<RuntimeState>,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Router {
    Router::new()
        .route("/", any(handle_axum_request))
        .route("/*path", any(handle_axum_request))
        .layer(axum::Extension(shutdown_rx))
        .with_state(shared)
}

pub fn serve(state: RuntimeState, addr: &str) -> Result<(), String> {
    harden_process_memory();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("Tokio runtime error: {}", e))?;

    let shared = Arc::new(state);
    let addr_owned = addr.to_string();
    let reuse_port = shared.config.reuse_port;
    let mut pid_file = shared.config.pid_file.clone();
    let pid_file_explicit = shared.config.pid_file_explicit;

    rt.block_on(async move {
        let listener = bind_listener(&addr_owned, reuse_port).await?;
        if let Some(ref pf) = pid_file {
            if let Err(e) = handover_pid_file(pf) {
                if pid_file_explicit {
                    return Err(e);
                } else {
                    eprintln!("[WARN] Auto PID file disabled ({}): {}", pf.display(), e);
                    pid_file = None;
                }
            }
        }

        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

        // Housekeeping background task
        let db_clean = shared.db.clone();
        let mut sd_clean = shutdown_rx.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(300));
            loop {
                tokio::select! {
                    _ = wait_shutdown(&mut sd_clean) => break,
                    _ = interval.tick() => {
                        let db = db_clean.clone();
                        let _ = tokio::task::spawn_blocking(move || db.purge_expired_resets()).await;
                    }
                }
            }
        });

        // CronJob tasks (⌘19[secs]{...})
        for (idx, cron) in shared.app.crons.iter().enumerate() {
            let st_cron = Arc::clone(&shared);
            let secs = cron.interval_secs.max(1);
            let body = cron.body.clone();
            let mut sd_cron = shutdown_rx.clone();
            tokio::spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_secs(secs));
                interval.tick().await; // skip immediate tick at t=0
                loop {
                    tokio::select! {
                        _ = wait_shutdown(&mut sd_cron) => break,
                        _ = interval.tick() => {
                            let st = Arc::clone(&st_cron);
                            let bd = body.clone();
                            let _ = tokio::task::spawn_blocking(move || {
                                let mut ctx = ExecCtx {
                                    state: &st,
                                    params: HashMap::new(),
                                    req_headers: HashMap::new(),
                                    session_user: format!("cron:{}", idx),
                                    session_role: "system".into(),
                                    session_jti: String::new(),
                                    session_token: None,
                                    is_https: true,
                                    regs: HashMap::new(),
                                    html_body: String::new(),
                                    extra_head: String::new(),
                                    extra_css: String::new(),
                                    extra_js: String::new(),
                                    extra_headers: Vec::new(),
                                    file_download: None,
                                    sse_events: Vec::new(),
                                    ws_replies: Vec::new(),
                                    title: st.app.name.clone(),
                                    layout: 1,
                                    html_lang: "en".into(),
                                    html_dir: "auto".into(),
                                    redirect: None,
                                    json_resp: None,
                                    raw_resp: None,
                                    status_override: None,
                                    set_cookie: None,
                                    clear_site_data: false,
                                    fn_return: None,
                                    call_depth: 0,
        tx_db: None,
                                };
                                if let Err(e) = ctx.exec_stmts(&bd) {
                                    eprintln!("[CRON {} ERROR] {}", idx, e);
                                }
                            })
                            .await;
                        }
                    }
                }
            });
        }

        if let Some(dsn) = shared.db.pg_dsn().map(|s| s.to_string()) {
            let st_bus = Arc::clone(&shared);
            Database::spawn_pg_listener(dsn, WS_BUS_CHANNEL.to_string(), move |payload| {
                let Ok(plain) = decrypt_ws_bus_msg(&st_bus.ws_bus_key, &payload) else {
                    return;
                };
                let Ok(val) = serde_json::from_str::<Value>(&plain) else {
                    return;
                };
                let (Some(origin), Some(path), Some(msg)) = (
                    val.get("n").and_then(|v| v.as_str()),
                    val.get("p").and_then(|v| v.as_str()),
                    val.get("m").and_then(|v| v.as_str()),
                ) else {
                    return;
                };
                if origin != st_bus.node_id {
                    let _ = st_bus.ws_hub(path).send(msg.to_string());
                }
            });
            println!("[OK] Encrypted multi-node WebSocket bus active (PostgreSQL LISTEN/NOTIFY)");
        }

        let app = build_router(Arc::clone(&shared), shutdown_rx);

        println!(
            "[OK] AILanm Async Runtime (HTTP + WebSocket + SSE) listening on http://{}",
            addr_owned
        );

        let serve_res = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            #[cfg(unix)]
            {
                let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    .expect("SIGTERM handler");
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = sigterm.recv() => {}
                }
            }
            #[cfg(not(unix))]
            {
                let _ = tokio::signal::ctrl_c().await;
            }
            let _ = shutdown_tx.send(true);
        })
        .await
        .map_err(|e| format!("Server error: {}", e));

        shared.db.checkpoint();
        if let Some(ref pf) = pid_file {
            if fs::read_to_string(pf)
                .ok()
                .and_then(|s| s.trim().parse::<u32>().ok())
                == Some(std::process::id())
            {
                let _ = fs::remove_file(pf);
            }
        }
        serve_res?;
        println!("[OK] Graceful shutdown complete (WAL checkpointed).");
        Ok::<(), String>(())
    })
}

/// Execute all GET routes against an in-memory DB for automated `ailanm test` validation.
pub fn dry_run_test(app: AppProgram) -> Result<Vec<(String, String, u16)>, String> {
    let state = RuntimeState {
        app,
        db: Database::open(":memory:")?,
        auth: AuthEngine::new_ephemeral(),
        bridges: BridgeRegistry::default(),
        assets_dir: None,
        uploads_dir: None,
        config: RuntimeConfig::default(),
        ws_hubs: Mutex::new(HashMap::new()),
            node_id: generate_node_id(),
            ws_bus_key: Zeroizing::new([0x42u8; 32]),
    };
    let mut results = Vec::new();
    for route in &state.app.routes {
        let meth = route_method_str(route).to_string();
        if meth != "GET" {
            continue;
        }
        let mut params = HashMap::new();
        for seg in route.path.split('/') {
            if let Some(p) = seg.strip_prefix(':') {
                params.insert(p.to_string(), "1".to_string());
            }
        }
        let mut ctx = ExecCtx {
            state: &state,
            params,
            req_headers: HashMap::new(),
            session_user: String::new(),
            session_role: String::new(),
            session_jti: String::new(),
            session_token: None,
            is_https: true,
            regs: HashMap::new(),
            html_body: String::new(),
            extra_head: String::new(),
            extra_css: String::new(),
            extra_js: String::new(),
            extra_headers: Vec::new(),
            file_download: None,
            sse_events: Vec::new(),
            ws_replies: Vec::new(),
            title: state.app.name.clone(),
            layout: 1,
            html_lang: "en".into(),
            html_dir: "auto".into(),
            redirect: None,
            json_resp: None,
            raw_resp: None,
            status_override: None,
            set_cookie: None,
            clear_site_data: false,
            fn_return: None,
            call_depth: 0,
        tx_db: None,
        };
        ctx.exec_stmts(&route.body)
            .map_err(|e| format!("GET {} failed: {}", route.path, e))?;
        let status = if let Some((code, _)) = ctx.status_override {
            code
        } else if ctx.redirect.is_some() {
            302
        } else {
            200
        };
        results.push((meth, route.path.clone(), status));
    }
    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ssrf_url_validation() {
        assert!(validate_outbound_url("http://127.0.0.1:8080/admin", false).is_err());
        assert!(validate_outbound_url("http://169.254.169.254/latest/meta-data/", false).is_err());
        assert!(validate_outbound_url("http://10.0.0.1/internal", false).is_err());
        assert!(validate_outbound_url("http://192.168.1.1/", false).is_err());
        assert!(validate_outbound_url("http://localhost:8092/", false).is_err());
        assert!(validate_outbound_url("file:///etc/passwd", false).is_err());
        assert!(validate_outbound_url("https://1.1.1.1/dns-query", false).is_ok());
        assert!(validate_outbound_url("http://127.0.0.1:8080/admin", true).is_ok());
    }

    #[test]
    fn test_proxy_header_spoofing_protection() {
        let mut hdrs = HeaderMap::new();
        hdrs.insert("x-real-ip", "9.9.9.9".parse().unwrap());
        hdrs.insert("x-forwarded-proto", "https".parse().unwrap());

        let external_peer: SocketAddr = "203.0.113.5:54321".parse().unwrap();
        let loopback_peer: SocketAddr = "127.0.0.1:54321".parse().unwrap();

        // Untrusted external peer cannot spoof IP or HTTPS
        assert_eq!(client_ip(&hdrs, external_peer, false), "203.0.113.5");
        assert!(!is_https_hdr(&hdrs, external_peer, false));

        // Loopback reverse proxy is trusted
        assert_eq!(client_ip(&hdrs, loopback_peer, false), "9.9.9.9");
        assert!(is_https_hdr(&hdrs, loopback_peer, false));

        // Explicit --trust-proxy trusts external proxy
        assert_eq!(client_ip(&hdrs, external_peer, true), "9.9.9.9");
        assert!(is_https_hdr(&hdrs, external_peer, true));

        // Malformed X-Real-IP must not be accepted as a rate-limit key
        let mut bad_hdrs = HeaderMap::new();
        bad_hdrs.insert("x-real-ip", "not-an-ip".parse().unwrap());
        assert_eq!(client_ip(&bad_hdrs, loopback_peer, false), "127.0.0.1");
    }

    #[test]
    fn test_same_origin_and_sec_fetch_site() {
        let mut hdrs = HeaderMap::new();
        hdrs.insert("host", "example.com".parse().unwrap());
        hdrs.insert("sec-fetch-site", "cross-site".parse().unwrap());
        assert!(!verify_same_origin(&hdrs, false));

        let mut hdrs2 = HeaderMap::new();
        hdrs2.insert("host", "example.com".parse().unwrap());
        hdrs2.insert("origin", "https://evil.com".parse().unwrap());
        assert!(!verify_same_origin(&hdrs2, true));

        let mut hdrs3 = HeaderMap::new();
        hdrs3.insert("host", "example.com".parse().unwrap());
        hdrs3.insert("origin", "https://example.com".parse().unwrap());
        assert!(verify_same_origin(&hdrs3, true));

        // Downgraded http:// Origin must be rejected on an HTTPS endpoint
        let mut hdrs_downgrade = HeaderMap::new();
        hdrs_downgrade.insert("host", "example.com".parse().unwrap());
        hdrs_downgrade.insert("origin", "http://example.com".parse().unwrap());
        assert!(!verify_same_origin(&hdrs_downgrade, true));
        assert!(verify_same_origin(&hdrs_downgrade, false));

        // Chromium sends Origin: null on form POST under no-referrer while Sec-Fetch-Site is same-origin
        let mut hdrs4 = HeaderMap::new();
        hdrs4.insert("host", "example.com".parse().unwrap());
        hdrs4.insert("origin", "null".parse().unwrap());
        hdrs4.insert("sec-fetch-site", "same-origin".parse().unwrap());
        assert!(verify_same_origin(&hdrs4, true));
    }

    #[test]
    fn test_tag_breakout_url_and_header_guards() {
        let css = "body{color:red}</StYlE><script>alert(1)</script>";
        let safe_css = escape_close_tag_ci(css, "</style", "\\3c /style");
        assert!(!safe_css.to_ascii_lowercase().contains("</style"));

        let js = "console.log('</SCRIPT>')";
        let safe_js = escape_close_tag_ci(js, "</script", "<\\/script");
        assert!(!safe_js.to_ascii_lowercase().contains("</script"));

        assert!(is_safe_url("/dashboard"));
        assert!(is_safe_url("https://example.com"));
        assert!(!is_safe_url("//evil.com"));
        assert!(!is_safe_url("javascript:alert(1)"));

        assert!(is_forbidden_set_header("Set-Cookie"));
        assert!(is_forbidden_set_header("Content-Security-Policy"));
        assert!(!is_forbidden_set_header("X-Custom-Header"));

        assert!(is_safe_upload_inline_ext(Path::new("photo.png")));
        assert!(!is_safe_upload_inline_ext(Path::new("payload.js")));
        assert!(!is_safe_upload_inline_ext(Path::new("style.css")));
        assert!(!is_safe_upload_inline_ext(Path::new("xss.svg")));
    }

    #[test]
    fn test_logout_revokes_session_token() {
        let state = RuntimeState {
            app: AppProgram {
                name: "Test".into(),
                xss_escape: true,
                csrf: true,
                vault_pk: String::new(),
                routes: vec![],
                crons: vec![],
                fns: vec![],
            },
            db: Database::open(":memory:").unwrap(),
            auth: AuthEngine::new_ephemeral(),
            bridges: BridgeRegistry::default(),
            assets_dir: None,
            uploads_dir: None,
            config: RuntimeConfig::default(),
            ws_hubs: Mutex::new(HashMap::new()),
            node_id: generate_node_id(),
            ws_bus_key: Zeroizing::new([0x42u8; 32]),
        };

        let sid = state.auth.issue_session("u1", "user", 3600);
        assert!(state.auth.verify_session(&sid).is_some());

        let mut ctx = ExecCtx {
            state: &state,
            params: HashMap::new(),
            req_headers: HashMap::new(),
            session_user: "u1".into(),
            session_role: "user".into(),
            session_jti: String::new(),
            session_token: Some(sid.clone()),
            is_https: true,
            regs: HashMap::new(),
            html_body: String::new(),
            extra_head: String::new(),
            extra_css: String::new(),
            extra_js: String::new(),
            extra_headers: Vec::new(),
            file_download: None,
            sse_events: Vec::new(),
            ws_replies: Vec::new(),
            title: "Test".into(),
            layout: 1,
            html_lang: "en".into(),
            html_dir: "auto".into(),
            redirect: None,
            json_resp: None,
            raw_resp: None,
            status_override: None,
            set_cookie: None,
            clear_site_data: false,
            fn_return: None,
            call_depth: 0,
        tx_db: None,
        };
        ctx.exec_stmt(&Stmt::ClearSession).unwrap();
        assert!(state.auth.verify_session(&sid).is_none());
    }

    #[test]
    fn test_seo_geo_head_and_raw_execution() {
        let html = render_html_shell(
            "Home",
            1,
            "en",
            "ltr",
            "<p>Body</p>",
            "<meta name=\"description\" content=\"AI Web\"></head><link rel=\"canonical\" href=\"https://example.com/\">",
            "",
            "",
            "nonce123",
            true,
        );
        assert!(html.contains("<meta name=\"description\" content=\"AI Web\">"));
        assert!(html.contains("<link rel=\"canonical\" href=\"https://example.com/\">"));

        let routes = vec![Route {
            is_post: false,
            extra_method: None,
            path: "/llms.txt".into(),
            body: vec![],
            source_module: None,
        }];
        assert!(match_route(&routes, "HEAD", "/llms.txt").is_some());
    }

    #[test]
    fn test_password_policy_opcode() {
        let ir = format!(
            "◈IR1|⌘01:hex:{}|⌘10[hex:{}]{{⌘90(⌘35(#0.hex:{},8,1,1,1,1))}}",
            hex::encode("PwTest"),
            hex::encode("/"),
            hex::encode("pw")
        );
        let app = crate::ir::parse_ir1(&ir).unwrap();
        let db = Database::open(":memory:").unwrap();
        let state = RuntimeState {
            app,
            db,
            auth: AuthEngine::new_ephemeral(),
            bridges: BridgeRegistry::default(),
            assets_dir: None,
            uploads_dir: None,
            ws_hubs: Mutex::new(HashMap::new()),
            node_id: generate_node_id(),
            ws_bus_key: Zeroizing::new([0x42u8; 32]),
            config: RuntimeConfig {
                rate_get: 0,
                rate_post: 0,
                max_body_bytes: 1024 * 1024,
                session_ttl_secs: 3600,
                csp_allow: String::new(),
                cors_origin: String::new(),
                trust_proxy: false,
                allow_private_fetch: false,
                pid_file: None,
                pid_file_explicit: false,
                reuse_port: false,
            },
        };
        let eval_pw = |pw: &str| -> i64 {
            let mut params = HashMap::new();
            params.insert("pw".into(), pw.into());
            let mut ctx = ExecCtx {
                state: &state,
                params,
                req_headers: HashMap::new(),
                session_user: String::new(),
                session_role: String::new(),
                session_jti: String::new(),
                session_token: None,
                is_https: true,
                regs: HashMap::new(),
                html_body: String::new(),
                extra_head: String::new(),
                extra_css: String::new(),
                extra_js: String::new(),
                extra_headers: Vec::new(),
                file_download: None,
                sse_events: Vec::new(),
                ws_replies: Vec::new(),
                title: "T".into(),
                layout: 1,
                html_lang: "en".into(),
                html_dir: "ltr".into(),
                redirect: None,
                json_resp: None,
                raw_resp: None,
                status_override: None,
                set_cookie: None,
                clear_site_data: false,
                fn_return: None,
                call_depth: 0,
        tx_db: None,
            };
            ctx.exec_stmts(&state.app.routes[0].body).unwrap();
            ctx.json_resp.take().unwrap().as_i64().unwrap()
        };
        assert_eq!(eval_pw("Abc123!@"), 1);
        assert_eq!(eval_pw("abc123!@"), 0); // missing uppercase
        assert_eq!(eval_pw("ABC123!@"), 0); // missing lowercase
        assert_eq!(eval_pw("Abcdef!@"), 0); // missing digit
        assert_eq!(eval_pw("Abc12345"), 0); // missing special
        assert_eq!(eval_pw("Ab1!"), 0); // too short
    }

    #[cfg(unix)]
    #[test]
    fn reuse_port_allows_dual_bind_for_zero_downtime_handover() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let l1 = bind_listener("127.0.0.1:0", true)
                .await
                .expect("first SO_REUSEPORT bind should succeed");
            let addr = l1.local_addr().unwrap().to_string();
            let l2 = bind_listener(&addr, true)
                .await
                .expect("second SO_REUSEPORT bind on same port should succeed");
            assert_eq!(l1.local_addr().unwrap(), l2.local_addr().unwrap());
        });
    }

    #[test]
    fn default_pid_file_and_config_defaults_are_zero_downtime() {
        let cfg = RuntimeConfig::default();
        assert!(cfg.reuse_port);
        assert_eq!(
            default_pid_file_for_input(Path::new("/opt/ailanm-site/app.aiw")),
            PathBuf::from("/opt/ailanm-site/app.pid")
        );
        assert_eq!(
            default_pid_file_for_input(Path::new("app.aiw")),
            PathBuf::from("app.pid")
        );
    }

    #[test]
    fn numeric_equality_and_routing_decode_work() {
        assert!(vals_equal(&serde_json::json!(1.0), &serde_json::json!(1)));
        assert!(!vals_equal(&serde_json::json!(1.5), &serde_json::json!(1)));
        assert_eq!(percent_decode_seg("hello%20world"), "hello world");
        assert_eq!(percent_decode_seg("a&b+c"), "a&b+c");
        assert!(is_blocked_ip("198.18.0.1".parse().unwrap()));
        assert!(is_blocked_ip("203.0.113.5".parse().unwrap()));
        assert!(is_blocked_ip("64:ff9b::1".parse().unwrap()));
    }

    #[test]
    fn harden_process_memory_does_not_panic() {
        harden_process_memory();
    }

    #[test]
    fn e2e_http_auth_csrf_cookie_vault_and_ratelimit() {
        use axum::body::Body;
        use axum::extract::ConnectInfo;
        use axum::http::{Method, Request};
        use http_body_util::BodyExt;
        use tower::ServiceExt;

        let (pk, sk) = crate::crypto::generate_vault_keypair();
        let pk_hex = hex::encode(pk.as_bytes());
        let src = format!(
            "◈IR1|\
            ⌘01:hex:453245|\
            ⌘02[1,1,hex:{pk_hex}]|\
            ⌘10[hex:2F]{{⌘2A(hex:2F6C6F67696E,1)[⌘2B(hex:75,hex:55,1);⌘2D(hex:476F,1)]}}|\
            ⌘11[hex:2F6C6F67696E]{{⌘42(#0.hex:75,hex:61646D696E);⌘27(hex:2F6D65)}}|\
            ⌘10[hex:2F6D65]{{⌘23(#1);⌘23(#2);⌘2A(hex:2F73617665,1)[⌘2B(hex:6D7367,hex:4D,1);⌘2D(hex:53,1)]}}|\
            ⌘11[hex:2F73617665]{{$0=⌘4F(#0.hex:6D7367);$1=⌘4B(#0.hex:6D7367);⌘51(hex:6E6F746573,{{hex:736563:$0,hex:6269:$1}});⌘90({{hex:6F6B:1,hex:6269:$1}})}}|\
            ⌘11[hex:2F6C6F676F7574]{{⌘43();⌘90({{hex:6F7574:1}})}}"
        );
        let app = crate::ir::parse_ir1(&src).expect("valid IR1");
        let db = crate::db::Database::open(":memory:").expect("sqlite memory");
        let auth = crate::auth::AuthEngine::new_ephemeral();
        let state = Arc::new(RuntimeState {
            app,
            db: db.clone(),
            auth,
            bridges: crate::bridge::BridgeRegistry::default(),
            assets_dir: None,
            uploads_dir: None,
            ws_hubs: Mutex::new(HashMap::new()),
            node_id: generate_node_id(),
            ws_bus_key: Zeroizing::new([0x42u8; 32]),
            config: RuntimeConfig {
                rate_get: 20,
                rate_post: 10,
                ..RuntimeConfig::default()
            },
        });
        let (_sd_tx, sd_rx) = tokio::sync::watch::channel(false);
        let router = build_router(Arc::clone(&state), sd_rx);
        let peer: SocketAddr = "127.0.0.1:50000".parse().unwrap();

        let extract_csrf = |html: &str| -> String {
            let marker = "name=\"_csrf\" value=\"";
            let start = html.find(marker).expect("csrf hidden input") + marker.len();
            let end = html[start..].find('"').unwrap() + start;
            html[start..end].to_string()
        };

        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            // 1. GET / -> 200 + security headers + anon _csrf
            let mut req = Request::builder().method(Method::GET).uri("/").body(Body::empty()).unwrap();
            req.extensions_mut().insert(ConnectInfo(peer));
            let resp = router.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let csp = resp.headers().get("content-security-policy").unwrap().to_str().unwrap();
            assert!(csp.contains("nonce-"));
            assert_eq!(resp.headers().get("x-frame-options").unwrap(), "DENY");
            assert_eq!(resp.headers().get("x-content-type-options").unwrap(), "nosniff");
            let body = String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
            assert!(body.contains("<button type=\"submit\""), "submit button must be rendered");
            let anon_csrf = extract_csrf(&body);

            // 2. POST /login without CSRF -> 403
            let mut req = Request::builder()
                .method(Method::POST)
                .uri("/login")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from("u=alice"))
                .unwrap();
            req.extensions_mut().insert(ConnectInfo(peer));
            let resp = router.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);

            // 3. POST /login with valid anon CSRF -> 302 + Set-Cookie (also verify Same-Origin works)
            let mut req = Request::builder()
                .method(Method::POST)
                .uri("/login")
                .header("host", "127.0.0.1:50000")
                .header("origin", "http://127.0.0.1:50000")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!("u=alice&_csrf={}", anon_csrf)))
                .unwrap();
            req.extensions_mut().insert(ConnectInfo(peer));
            let resp = router.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::FOUND);
            let set_cookie = resp.headers().get("set-cookie").unwrap().to_str().unwrap().to_string();
            assert!(set_cookie.contains("ailanm_sid=") && set_cookie.contains("HttpOnly"));
            let cookie_kv = set_cookie.split(';').next().unwrap().to_string();

            // 4. GET /me with session cookie -> shows user + role + session-bound _csrf
            let mut req = Request::builder()
                .method(Method::GET)
                .uri("/me")
                .header("cookie", &cookie_kv)
                .body(Body::empty())
                .unwrap();
            req.extensions_mut().insert(ConnectInfo(peer));
            let resp = router.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let me_body = String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
            assert!(me_body.contains("alice") && me_body.contains("admin"));
            let sess_csrf = extract_csrf(&me_body);

            // 5. POST /save with anon_csrf while authenticated -> 403
            let mut req = Request::builder()
                .method(Method::POST)
                .uri("/save")
                .header("cookie", &cookie_kv)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!("msg=topsecret&_csrf={}", anon_csrf)))
                .unwrap();
            req.extensions_mut().insert(ConnectInfo(peer));
            let resp = router.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);

            // 6. POST /save with session-bound CSRF -> 200, VAULT1 stored in SQLite & decryptable offline
            let mut req = Request::builder()
                .method(Method::POST)
                .uri("/save")
                .header("host", "127.0.0.1:50000")
                .header("origin", "http://127.0.0.1:50000")
                .header("cookie", &cookie_kv)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!("msg=topsecret&_csrf={}", sess_csrf)))
                .unwrap();
            req.extensions_mut().insert(ConnectInfo(peer));
            let resp = router.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let rows = db.select("notes", &serde_json::Map::new()).unwrap();
            assert_eq!(rows.len(), 1);
            let sealed_sec = rows[0]["sec"].as_str().unwrap();
            assert!(sealed_sec.starts_with(crate::crypto::VAULT_MAGIC));
            let pt = crate::crypto::vault_open(&sk, sealed_sec).unwrap();
            assert_eq!(pt.as_slice(), b"topsecret");

            // 7. POST /logout -> revokes session, subsequent GET /me is unauthenticated
            let mut req = Request::builder()
                .method(Method::POST)
                .uri("/logout")
                .header("host", "127.0.0.1:50000")
                .header("origin", "http://127.0.0.1:50000")
                .header("cookie", &cookie_kv)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!("_csrf={}", sess_csrf)))
                .unwrap();
            req.extensions_mut().insert(ConnectInfo(peer));
            let resp = router.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);

            let mut req = Request::builder()
                .method(Method::GET)
                .uri("/me")
                .header("cookie", &cookie_kv)
                .body(Body::empty())
                .unwrap();
            req.extensions_mut().insert(ConnectInfo(peer));
            let resp = router.clone().oneshot(req).await.unwrap();
            let post_logout = String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
            assert!(!post_logout.contains("alice"));

            // 8. Rate limit returns 429 after exhausting budget
            let mut got_429 = false;
            for _ in 0..25 {
                let mut req = Request::builder().method(Method::GET).uri("/").body(Body::empty()).unwrap();
                req.extensions_mut().insert(ConnectInfo(peer));
                let resp = router.clone().oneshot(req).await.unwrap();
                if resp.status() == StatusCode::TOO_MANY_REQUESTS {
                    got_429 = true;
                    break;
                }
            }
            assert!(got_429, "expected 429 Too Many Requests after rate limit");
        });
    }

    #[test]
    fn test_ws_bus_xchacha20_roundtrip_and_wrong_key_reject() {
        let k1 = [0x11u8; 32];
        let k2 = [0x22u8; 32];
        let enc = encrypt_ws_bus_msg(&k1, r#"{"n":"node1","p":"/chat","m":"hello"}"#).unwrap();
        assert!(enc.starts_with("◈WS1:"));
        let dec = decrypt_ws_bus_msg(&k1, &enc).unwrap();
        assert!(dec.contains("hello"));
        assert!(decrypt_ws_bus_msg(&k2, &enc).is_err());
    }
}
