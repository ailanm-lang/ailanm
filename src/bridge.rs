use serde_json::Value;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const BRIDGE_TIMEOUT: Duration = Duration::from_secs(30);
const BRIDGE_MAX_OUTPUT_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Default)]
pub struct BridgeRegistry {
    bridges: HashMap<String, Vec<String>>,
}

impl BridgeRegistry {
    pub fn from_json_file(path: &std::path::Path) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("Failed to read bridges config: {}", e))?;
        let map: HashMap<String, Vec<String>> =
            serde_json::from_str(&raw).map_err(|e| format!("Invalid bridges.json: {}", e))?;
        Ok(Self { bridges: map })
    }

    #[allow(dead_code)]
    pub fn register(&mut self, name: &str, cmd: Vec<String>) {
        self.bridges.insert(name.to_string(), cmd);
    }

    /// Execute an external language bridge in an isolated subprocess (JSON stdin -> JSON/text stdout).
    /// Subprocess receives NO AILanm Master Token or internal memory.
    pub fn call(&self, name: &str, payload: &Value) -> Result<Value, String> {
        let cmd_parts = self
            .bridges
            .get(name)
            .ok_or_else(|| format!("Bridge '{}' not registered", name))?;
        if cmd_parts.is_empty() {
            return Err(format!("Bridge '{}' has empty command", name));
        }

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
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Failed to spawn bridge '{}': {}", name, e))?;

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
                        return Err(format!("Bridge '{}' timed out after {}s", name, BRIDGE_TIMEOUT.as_secs()));
                    }
                    std::thread::sleep(Duration::from_millis(10));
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

fn kill_bridge_child(child: &mut std::process::Child) {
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
}
