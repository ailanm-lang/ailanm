use serde::Deserialize;
use serde_json::Value;
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

const BRIDGE_TIMEOUT: Duration = Duration::from_secs(30);
const BRIDGE_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(10);
const BRIDGE_MAX_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
const BRIDGE_DEFAULT_MAX_CONCURRENT: usize = 16;
const BRIDGE_DEFAULT_POOL_MAX_REQUESTS: usize = 100;

fn configured_max_concurrent() -> usize {
    std::env::var("AILANM_BRIDGE_MAX_CONCURRENT")
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .map(|n| n.clamp(1, 128))
        .unwrap_or(BRIDGE_DEFAULT_MAX_CONCURRENT)
}

#[derive(Clone, Debug)]
struct BridgeSpec {
    cmd: Vec<String>,
    pool_size: usize,
    max_requests: usize,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawBridgeConfig {
    Simple(Vec<String>),
    Detailed {
        cmd: Vec<String>,
        #[serde(default)]
        pool: usize,
        #[serde(default)]
        max_requests: Option<usize>,
    },
}

impl From<RawBridgeConfig> for BridgeSpec {
    fn from(raw: RawBridgeConfig) -> Self {
        match raw {
            RawBridgeConfig::Simple(cmd) => Self {
                cmd,
                pool_size: 0,
                max_requests: BRIDGE_DEFAULT_POOL_MAX_REQUESTS,
            },
            RawBridgeConfig::Detailed {
                cmd,
                pool,
                max_requests,
            } => Self {
                cmd,
                pool_size: pool.min(32),
                max_requests: max_requests
                    .unwrap_or(BRIDGE_DEFAULT_POOL_MAX_REQUESTS)
                    .clamp(1, 10_000),
            },
        }
    }
}

/// Bounded counting semaphore implemented with std::sync (zero extra dependencies).
struct ConcurrencyGate {
    max: usize,
    inner: Mutex<usize>,
    cvar: Condvar,
}

struct GateGuard<'a> {
    gate: &'a ConcurrencyGate,
}

impl<'a> Drop for GateGuard<'a> {
    fn drop(&mut self) {
        if let Ok(mut active) = self.gate.inner.lock() {
            *active = active.saturating_sub(1);
            self.gate.cvar.notify_one();
        }
    }
}

impl ConcurrencyGate {
    fn new(max: usize) -> Self {
        Self {
            max: max.max(1),
            inner: Mutex::new(0),
            cvar: Condvar::new(),
        }
    }

    fn acquire(&self, timeout: Duration) -> Result<GateGuard<'_>, String> {
        let deadline = Instant::now() + timeout;
        let mut active = self
            .inner
            .lock()
            .map_err(|_| "Bridge concurrency lock poisoned".to_string())?;
        while *active >= self.max {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(format!(
                    "Bridge concurrency limit ({}) reached; timed out after {}s",
                    self.max,
                    timeout.as_secs()
                ));
            }
            let (next, res) = self
                .cvar
                .wait_timeout(active, rem)
                .map_err(|_| "Bridge concurrency lock poisoned".to_string())?;
            active = next;
            if res.timed_out() && *active >= self.max {
                return Err(format!(
                    "Bridge concurrency limit ({}) reached; timed out after {}s",
                    self.max,
                    timeout.as_secs()
                ));
            }
        }
        *active += 1;
        Ok(GateGuard { gate: self })
    }
}

/// Persistent NDJSON worker process (1 JSON line in -> 1 JSON/text line out).
/// Automatically recycled after `max_requests` or on any error/timeout to prevent state leaks.
struct PooledWorker {
    child: Child,
    stdin: ChildStdin,
    line_rx: mpsc::Receiver<Result<String, String>>,
    requests_handled: usize,
}

impl PooledWorker {
    fn spawn(name: &str, cmd_parts: &[String]) -> Result<Self, String> {
        let mut child = spawn_isolated_command(name, cmd_parts)?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| format!("Bridge '{}' missing stdin pipe", name))?;
        let stdout: ChildStdout = child
            .stdout
            .take()
            .ok_or_else(|| format!("Bridge '{}' missing stdout pipe", name))?;
        if let Some(mut stderr) = child.stderr.take() {
            // Drain stderr asynchronously so the worker never blocks on full pipe buffers.
            std::thread::spawn(move || {
                let mut sink = [0u8; 4096];
                while let Ok(n) = stderr.read(&mut sink) {
                    if n == 0 {
                        break;
                    }
                }
            });
        }

        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            loop {
                let mut buf = Vec::new();
                match read_capped_line(&mut reader, &mut buf, BRIDGE_MAX_OUTPUT_BYTES) {
                    Ok(0) => {
                        let _ = tx.send(Err("Bridge worker closed stdout".to_string()));
                        break;
                    }
                    Ok(_) => {
                        let line = String::from_utf8_lossy(&buf).trim().to_string();
                        if tx.send(Ok(line)).is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = tx.send(Err(e));
                        break;
                    }
                }
            }
        });

        Ok(Self {
            child,
            stdin,
            line_rx: rx,
            requests_handled: 0,
        })
    }

    fn request(&mut self, name: &str, payload: &Value) -> Result<Value, String> {
        let mut line = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
        line.push(b'\n');
        self.stdin
            .write_all(&line)
            .and_then(|_| self.stdin.flush())
            .map_err(|e| format!("Bridge '{}' worker write failed: {}", name, e))?;

        let raw = match self.line_rx.recv_timeout(BRIDGE_TIMEOUT) {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => return Err(format!("Bridge '{}' worker error: {}", name, e)),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                return Err(format!(
                    "Bridge '{}' worker timed out after {}s",
                    name,
                    BRIDGE_TIMEOUT.as_secs()
                ));
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(format!("Bridge '{}' worker exited unexpectedly", name));
            }
        };

        self.requests_handled += 1;
        if let Ok(json_val) = serde_json::from_str::<Value>(&raw) {
            Ok(json_val)
        } else {
            Ok(Value::String(raw))
        }
    }

    fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }
}

impl Drop for PooledWorker {
    fn drop(&mut self) {
        kill_bridge_child(&mut self.child);
    }
}

fn read_capped_line<R: BufRead>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> Result<usize, String> {
    let mut total = 0usize;
    loop {
        let avail = reader
            .fill_buf()
            .map_err(|e| format!("Bridge stdout read error: {}", e))?;
        if avail.is_empty() {
            return Ok(total);
        }
        if let Some(nl) = avail.iter().position(|&b| b == b'\n') {
            let take = nl + 1;
            if total + take > max_bytes {
                return Err(format!(
                    "Bridge output exceeded {} byte limit",
                    max_bytes
                ));
            }
            out.extend_from_slice(&avail[..take]);
            reader.consume(take);
            return Ok(total + take);
        }
        let n = avail.len();
        if total + n > max_bytes {
            return Err(format!("Bridge output exceeded {} byte limit", max_bytes));
        }
        out.extend_from_slice(avail);
        reader.consume(n);
        total += n;
    }
}

struct WorkerPoolState {
    idle: Vec<PooledWorker>,
    active: usize,
}

struct WorkerPool {
    name: String,
    cmd: Vec<String>,
    max_size: usize,
    max_requests: usize,
    inner: Mutex<WorkerPoolState>,
    cvar: Condvar,
}

impl WorkerPool {
    fn new(name: String, cmd: Vec<String>, max_size: usize, max_requests: usize) -> Self {
        Self {
            name,
            cmd,
            max_size: max_size.max(1),
            max_requests: max_requests.max(1),
            inner: Mutex::new(WorkerPoolState {
                idle: Vec::new(),
                active: 0,
            }),
            cvar: Condvar::new(),
        }
    }

    fn call(&self, payload: &Value) -> Result<Value, String> {
        let deadline = Instant::now() + BRIDGE_ACQUIRE_TIMEOUT;
        let maybe_worker = {
            let mut st = self
                .inner
                .lock()
                .map_err(|_| "Bridge pool lock poisoned".to_string())?;
            loop {
                if let Some(w) = st.idle.pop() {
                    st.active += 1;
                    break Some(w);
                }
                if st.active < self.max_size {
                    st.active += 1;
                    break None;
                }
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return Err(format!(
                        "Bridge '{}' pool ({}) saturated; timed out after {}s",
                        self.name,
                        self.max_size,
                        BRIDGE_ACQUIRE_TIMEOUT.as_secs()
                    ));
                }
                let (next_st, wait_res) = self
                    .cvar
                    .wait_timeout(st, rem)
                    .map_err(|_| "Bridge pool lock poisoned".to_string())?;
                st = next_st;
                if wait_res.timed_out() && st.idle.is_empty() && st.active >= self.max_size {
                    return Err(format!(
                        "Bridge '{}' pool ({}) saturated; timed out after {}s",
                        self.name,
                        self.max_size,
                        BRIDGE_ACQUIRE_TIMEOUT.as_secs()
                    ));
                }
            }
        };

        // Ensure active count is always decremented even if spawn/request fails.
        struct ActiveGuard<'a>(&'a WorkerPool);
        impl<'a> Drop for ActiveGuard<'a> {
            fn drop(&mut self) {
                if let Ok(mut st) = self.0.inner.lock() {
                    st.active = st.active.saturating_sub(1);
                    self.0.cvar.notify_one();
                }
            }
        }
        let _active_guard = ActiveGuard(self);

        let mut worker = match maybe_worker {
            Some(mut w) => {
                if w.is_alive() {
                    w
                } else {
                    PooledWorker::spawn(&self.name, &self.cmd)?
                }
            }
            None => PooledWorker::spawn(&self.name, &self.cmd)?,
        };

        let result = worker.request(&self.name, payload);
        if result.is_ok()
            && worker.requests_handled < self.max_requests
            && worker.is_alive()
        {
            if let Ok(mut st) = self.inner.lock() {
                if st.idle.len() < self.max_size {
                    st.idle.push(worker);
                }
            }
        }
        // Otherwise `worker` is dropped here, cleanly terminating and recycling the process.
        result
    }
}

#[derive(Clone)]
pub struct BridgeRegistry {
    bridges: HashMap<String, BridgeSpec>,
    pools: Arc<Mutex<HashMap<String, Arc<WorkerPool>>>>,
    gate: Arc<ConcurrencyGate>,
}

impl Default for BridgeRegistry {
    fn default() -> Self {
        Self {
            bridges: HashMap::new(),
            pools: Arc::new(Mutex::new(HashMap::new())),
            gate: Arc::new(ConcurrencyGate::new(configured_max_concurrent())),
        }
    }
}

impl BridgeRegistry {
    pub fn from_json_file(path: &std::path::Path) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("Failed to read bridges config: {}", e))?;
        let map: HashMap<String, RawBridgeConfig> =
            serde_json::from_str(&raw).map_err(|e| format!("Invalid bridges.json: {}", e))?;
        let bridges = map
            .into_iter()
            .map(|(k, v)| (k, BridgeSpec::from(v)))
            .collect();
        Ok(Self {
            bridges,
            pools: Arc::new(Mutex::new(HashMap::new())),
            gate: Arc::new(ConcurrencyGate::new(configured_max_concurrent())),
        })
    }

    #[allow(dead_code)]
    pub fn register(&mut self, name: &str, cmd: Vec<String>) {
        self.bridges.insert(
            name.to_string(),
            BridgeSpec {
                cmd,
                pool_size: 0,
                max_requests: BRIDGE_DEFAULT_POOL_MAX_REQUESTS,
            },
        );
    }

    #[allow(dead_code)]
    pub fn register_pooled(
        &mut self,
        name: &str,
        cmd: Vec<String>,
        pool_size: usize,
        max_requests: usize,
    ) {
        self.bridges.insert(
            name.to_string(),
            BridgeSpec {
                cmd,
                pool_size: pool_size.clamp(1, 32),
                max_requests: max_requests.clamp(1, 10_000),
            },
        );
    }

    /// Execute an external language bridge in an isolated subprocess (or persistent NDJSON worker pool).
    /// Subprocesses receive NO AILanm Master Token or internal memory and are bounded by a concurrency gate.
    pub fn call(&self, name: &str, payload: &Value) -> Result<Value, String> {
        let spec = self
            .bridges
            .get(name)
            .ok_or_else(|| format!("Bridge '{}' not registered", name))?;
        if spec.cmd.is_empty() {
            return Err(format!("Bridge '{}' has empty command", name));
        }

        let _gate_guard = self.gate.acquire(BRIDGE_ACQUIRE_TIMEOUT)?;

        if spec.pool_size > 0 {
            let pool = {
                let mut pools = self
                    .pools
                    .lock()
                    .map_err(|_| "Bridge pool registry lock poisoned".to_string())?;
                pools
                    .entry(name.to_string())
                    .or_insert_with(|| {
                        Arc::new(WorkerPool::new(
                            name.to_string(),
                            spec.cmd.clone(),
                            spec.pool_size,
                            spec.max_requests,
                        ))
                    })
                    .clone()
            };
            return pool.call(payload);
        }

        self.call_oneshot(name, &spec.cmd, payload)
    }

    fn call_oneshot(&self, name: &str, cmd_parts: &[String], payload: &Value) -> Result<Value, String> {
        let mut child = spawn_isolated_command(name, cmd_parts)?;

        let input_bytes = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
        let stdin_handle = child.stdin.take().map(|mut stdin| {
            std::thread::spawn(move || {
                let _ = stdin.write_all(&input_bytes);
            })
        });

        let stdout_handle = child.stdout.take().map(|mut out| {
            std::thread::spawn(move || -> (Vec<u8>, bool) {
                let mut buf = Vec::new();
                let mut truncated = false;
                let mut chunk = [0u8; 8192];
                while let Ok(n) = out.read(&mut chunk) {
                    if n == 0 {
                        break;
                    }
                    let rem = BRIDGE_MAX_OUTPUT_BYTES.saturating_sub(buf.len());
                    if rem > 0 {
                        let take = n.min(rem);
                        buf.extend_from_slice(&chunk[..take]);
                        if n > take {
                            truncated = true;
                        }
                    } else {
                        truncated = true;
                    }
                }
                (buf, truncated)
            })
        });

        let stderr_handle = child.stderr.take().map(|mut err| {
            std::thread::spawn(move || -> Vec<u8> {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                while let Ok(n) = err.read(&mut chunk) {
                    if n == 0 {
                        break;
                    }
                    let rem = (256 * 1024usize).saturating_sub(buf.len());
                    if rem > 0 {
                        buf.extend_from_slice(&chunk[..n.min(rem)]);
                    }
                }
                buf
            })
        });

        let start = Instant::now();
        let mut sleep_ms = 1u64;
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break st,
                Ok(None) => {
                    if start.elapsed() >= BRIDGE_TIMEOUT {
                        kill_bridge_child(&mut child);
                        if let Some(h) = stdin_handle {
                            let _ = h.join();
                        }
                        if let Some(h) = stdout_handle {
                            let _ = h.join();
                        }
                        if let Some(h) = stderr_handle {
                            let _ = h.join();
                        }
                        return Err(format!(
                            "Bridge '{}' timed out after {}s",
                            name,
                            BRIDGE_TIMEOUT.as_secs()
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(sleep_ms));
                    sleep_ms = (sleep_ms * 2).min(10);
                }
                Err(e) => {
                    kill_bridge_child(&mut child);
                    if let Some(h) = stdin_handle {
                        let _ = h.join();
                    }
                    if let Some(h) = stdout_handle {
                        let _ = h.join();
                    }
                    if let Some(h) = stderr_handle {
                        let _ = h.join();
                    }
                    return Err(format!("Bridge '{}' wait error: {}", name, e));
                }
            }
        };

        if let Some(h) = stdin_handle {
            let _ = h.join();
        }
        let (stdout_bytes, stdout_truncated) = stdout_handle
            .and_then(|h| h.join().ok())
            .unwrap_or_default();
        let stderr_bytes = stderr_handle
            .and_then(|h| h.join().ok())
            .unwrap_or_default();

        if !status.success() {
            let err_txt = String::from_utf8_lossy(&stderr_bytes);
            return Err(format!("Bridge '{}' failed: {}", name, err_txt.trim()));
        }

        if stdout_truncated {
            return Err(format!(
                "Bridge '{}' output exceeded {} byte limit",
                name, BRIDGE_MAX_OUTPUT_BYTES
            ));
        }

        let out_str = String::from_utf8_lossy(&stdout_bytes).trim().to_string();
        if let Ok(json_val) = serde_json::from_str::<Value>(&out_str) {
            Ok(json_val)
        } else {
            Ok(Value::String(out_str))
        }
    }
}

fn spawn_isolated_command(name: &str, cmd_parts: &[String]) -> Result<Child, String> {
    let mut cmd = Command::new(&cmd_parts[0]);
    cmd.args(&cmd_parts[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear();
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    for safe_var in ["PATH", "LANG", "LC_ALL", "HOME", "TMPDIR"] {
        if let Ok(val) = std::env::var(safe_var) {
            cmd.env(safe_var, val);
        }
    }
    cmd.spawn()
        .map_err(|e| format!("Failed to spawn bridge '{}': {}", name, e))
}

fn kill_bridge_child(child: &mut Child) {
    #[cfg(unix)]
    {
        let pgid = format!("-{}", child.id());
        let _ = Command::new("kill").args(["-KILL", &pgid]).status();
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_python_external_bridge() {
        let mut reg = BridgeRegistry::default();
        reg.register(
            "py_echo",
            vec![
                "python3".into(),
                "-c".into(),
                "import sys,json; d=json.load(sys.stdin); print(json.dumps({'ok':True,'v':d.get('x',0)*2}))".into(),
            ],
        );
        let res = reg.call("py_echo", &serde_json::json!({"x": 21})).unwrap();
        assert_eq!(res["ok"], true);
        assert_eq!(res["v"], 42);
    }

    #[test]
    fn test_pooled_ndjson_bridge_and_recycle() {
        let mut reg = BridgeRegistry::default();
        reg.register_pooled(
            "py_pool",
            vec![
                "python3".into(),
                "-u".into(),
                "-c".into(),
                "import os,sys,json\nfor line in sys.stdin:\n d=json.loads(line)\n print(json.dumps({'pid':os.getpid(),'v':d.get('x',0)+1}), flush=True)".into(),
            ],
            1,
            2,
        );
        let r1 = reg.call("py_pool", &serde_json::json!({"x": 10})).unwrap();
        let r2 = reg.call("py_pool", &serde_json::json!({"x": 20})).unwrap();
        let r3 = reg.call("py_pool", &serde_json::json!({"x": 30})).unwrap();
        assert_eq!(r1["v"], 11);
        assert_eq!(r2["v"], 21);
        assert_eq!(r3["v"], 31);
        // Same warm worker handled requests 1 & 2, then recycled before request 3.
        assert_eq!(r1["pid"], r2["pid"]);
        assert_ne!(r2["pid"], r3["pid"]);
    }
}
