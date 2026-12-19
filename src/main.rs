mod ail;
mod auth;
mod bridge;
mod crypto;
mod db;
mod ir;
mod runtime;

use clap::{Parser, Subcommand};
use std::fs;
use std::io::{self, IsTerminal, Read, Seek, SeekFrom};
use std::path::PathBuf;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "ailanm",
    version,
    about = "AILanm — AI-Native Zero-Trust Web Language (.ail & ◈IR1), Cryptographic Sealer & Runtime",
    after_help = "Repository: https://github.com/ailanm-lang/ailanm"
)]
struct Cli {
    /// Emit machine-readable JSON output (ideal for AI agents and CI)
    #[arg(long, global = true, default_value_t = false)]
    json: bool,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
enum Commands {
    /// Generate a fresh 256-bit Master Token and X25519 Vault Keypair (shown once, never saved to disk)
    Init,
    /// Generate an X25519 Asymmetric Seal Keypair (`ailanm_spk_` / `ailanm_ssk_`) for blind AI sealing
    SealKeypair,
    /// Print the ◈IR1 Opcode Dictionary (default) or human-readable .ail specification (--ail)
    Spec {
        /// Print the human-readable .ail Zero-Trust Language specification instead of ◈IR1 opcodes
        #[arg(long, default_value_t = false)]
        ail: bool,
    },
    /// Compile .ail source into canonical ◈IR1 (default) or decompile ◈IR1/.ail into canonical .ail (--ail)
    Compile {
        /// Input .ail or ◈IR1 source file (omit or '-' to read from stdin)
        #[arg(short, long)]
        input: Option<PathBuf>,
        /// Optional output file (.ir1 or .ail; omit to print to stdout)
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Output canonical human-readable .ail instead of ◈IR1 (converts ◈IR1 -> .ail or formats .ail)
        #[arg(long, default_value_t = false)]
        ail: bool,
    },
    /// Encode a UTF-8 string into hex:, b64:, or bin: literal for ◈IR1 authoring
    Encode {
        /// Output format: auto (hex <=32B else b64), hex, b64, or bin
        #[arg(long, default_value = "hex")]
        format: String,
        /// Batch-encode a JSON array or JSON object of strings from stdin/arg into a JSON map of safe literals
        #[arg(long, default_value_t = false)]
        batch: bool,
        /// Input string or JSON (omit to read from stdin)
        text: Option<String>,
    },
    /// Validate a .ail or ◈IR1 source file/stdin (including compile-time security rules) without sealing
    Check {
        /// Input .ail or ◈IR1 file (omit or '-' to read from stdin)
        #[arg(short, long)]
        input: Option<PathBuf>,
    },
    /// Dry-run test all GET routes of a .ail or ◈IR1 source against an in-memory DB
    Test {
        /// Input .ail or ◈IR1 file (omit or '-' to read from stdin)
        #[arg(short, long)]
        input: Option<PathBuf>,
    },
    /// Compile .ail or ◈IR1 with per-build shuffled opcodes and seal into ◈AIW1 (Master Token) or ◈AIW2 (Asymmetric Seal PK)
    Seal {
        /// Input .ail or ◈IR1 file (omit or '-' to read from stdin)
        #[arg(short, long)]
        input: Option<PathBuf>,
        /// Output .aiw file
        #[arg(short, long)]
        output: PathBuf,
        /// Read Master Token from first line of stdin (for automated agent pipes)
        #[arg(long, conflicts_with_all = ["token_file", "token_env", "seal_pk"])]
        token_stdin: bool,
        /// Read Master Token from a file (e.g. systemd CredentialsDirectory or 0400 file)
        #[arg(long, conflicts_with_all = ["token_stdin", "token_env", "seal_pk"])]
        token_file: Option<PathBuf>,
        /// Read Master Token from an environment variable name
        #[arg(long, conflicts_with_all = ["token_stdin", "token_file", "seal_pk"])]
        token_env: Option<String>,
        /// Blind-seal into ◈AIW2 using only the Seal Public Key (`ailanm_spk_...`) — no secret needed
        #[arg(long)]
        seal_pk: Option<String>,
        /// Omit relative .ail module paths from encrypted .aiw metadata
        #[arg(long, default_value_t = false)]
        strip_paths: bool,
    },
    /// Unseal a .aiw file with the 256-bit Master Token
    Unseal {
        /// Input .aiw file
        #[arg(short, long)]
        input: PathBuf,
        /// Read Master Token / Seal SK from stdin
        #[arg(long, conflicts_with_all = ["token_file", "token_env"])]
        token_stdin: bool,
        /// Read Master Token / Seal SK from a file (e.g. systemd CredentialsDirectory or root-only 0400 file)
        #[arg(long, conflicts_with_all = ["token_stdin", "token_env"])]
        token_file: Option<PathBuf>,
        /// Read Master Token / Seal SK from an environment variable name
        #[arg(long, conflicts_with_all = ["token_stdin", "token_file"])]
        token_env: Option<String>,
        /// Output clean reconstructed ◈IR1 source instead of internal ShuffledBuild JSON
        #[arg(long, default_value_t = false, conflicts_with = "ail")]
        ir1: bool,
        /// Output clean reconstructed human-readable .ail source instead of internal ShuffledBuild JSON
        #[arg(long, default_value_t = false, conflicts_with = "ir1")]
        ail: bool,
        /// Restore multi-file .ail project folder tree into this directory (requires --ail)
        #[arg(long, requires = "ail")]
        out_dir: Option<PathBuf>,
    },
    /// Rotate the Master Token (◈AIW1) or Seal Keypair (◈AIW2) and optionally re-wrap DB session key
    Rekey {
        /// Input .aiw file
        #[arg(short, long)]
        input: PathBuf,
        /// Output .aiw file (can be same as input)
        #[arg(short, long)]
        output: PathBuf,
        /// Optional SQLite DB path to re-wrap persistent session_key_v1 seamlessly
        #[arg(long)]
        db: Option<PathBuf>,
        /// Optional PostgreSQL DSN to re-wrap persistent session_key_v1 seamlessly
        #[arg(long)]
        pg: Option<String>,
        /// Blind-rekey into ◈AIW2 using an existing Seal Public Key (`ailanm_spk_...`) without seeing any new secret
        #[arg(long)]
        seal_pk: Option<String>,
        /// Read OLD Master Token / Seal SK from stdin
        #[arg(long, conflicts_with_all = ["token_file", "token_env"])]
        token_stdin: bool,
        /// Read OLD Master Token / Seal SK from a file
        #[arg(long, conflicts_with_all = ["token_stdin", "token_env"])]
        token_file: Option<PathBuf>,
        /// Read OLD Master Token / Seal SK from an environment variable name
        #[arg(long, conflicts_with_all = ["token_stdin", "token_file"])]
        token_env: Option<String>,
    },
    /// Seal a data string using only the Vault Public Key (for VPS use)
    VaultSeal {
        #[arg(long)]
        pk: String,
        #[arg(short, long)]
        data: String,
    },
    /// Open a ◈VAULT1 record offline using the owner's Vault Private Key
    VaultOpen {
        #[arg(short, long)]
        data: String,
        /// Read Vault Private Key (`ailanm_sk_...`) from stdin
        #[arg(long, conflicts_with_all = ["token_file", "token_env"])]
        token_stdin: bool,
        /// Read Vault Private Key (`ailanm_sk_...`) from a file
        #[arg(long, conflicts_with_all = ["token_stdin", "token_env"])]
        token_file: Option<PathBuf>,
        /// Read Vault Private Key (`ailanm_sk_...`) from an environment variable name
        #[arg(long, conflicts_with_all = ["token_stdin", "token_file"])]
        token_env: Option<String>,
    },
    /// Re-encrypt all ◈VAULT1 fields in a live DB from old Vault SK to a new Vault PK (zero downtime)
    RekeyVault {
        /// SQLite database file path
        #[arg(long, default_value = "ailanm_data.db")]
        db: PathBuf,
        /// Optional PostgreSQL DSN (overrides --db)
        #[arg(long)]
        pg: Option<String>,
        /// New Vault Public Key (`ailanm_pk_...`)
        #[arg(long)]
        new_pk: String,
        /// Read OLD Vault Private Key (`ailanm_sk_...`) from stdin
        #[arg(long, conflicts_with_all = ["token_file", "token_env"])]
        token_stdin: bool,
        /// Read OLD Vault Private Key (`ailanm_sk_...`) from a file
        #[arg(long, conflicts_with_all = ["token_stdin", "token_env"])]
        token_file: Option<PathBuf>,
        /// Read OLD Vault Private Key (`ailanm_sk_...`) from an environment variable name
        #[arg(long, conflicts_with_all = ["token_stdin", "token_file"])]
        token_env: Option<String>,
    },
    /// Unseal a .aiw file into RAM (zeroizing the Master Token immediately) and start the web server
    #[command(after_help = "Tuning Environment Variables:\n  AILANM_SQLITE_READ_POOL_MAX   Concurrent SQLite WAL reader pool size (default: 8, range: 1..=64)\n  AILANM_PG_POOL_MAX            PostgreSQL PgPool max connections (default: 32, range: 4..=256)\n  AILANM_BRIDGE_MAX_CONCURRENT  Max concurrent ⌘70 bridge executions (default: 16, range: 1..=128)\n\nExamples:\n  ailanm serve app.aiw --addr 127.0.0.1:8093 --db data.db --encrypt-db --daemon\n  ailanm serve app.aiw --addr 127.0.0.1:8093 --pg \"postgres://user:pass@host:5432/db?sslmode=require\" --trust-proxy")]
    Serve {
        /// Sealed .aiw application file
        input: PathBuf,
        /// Bind address (e.g. 127.0.0.1:8080 or 0.0.0.0:8080)
        #[arg(long, default_value = "127.0.0.1:8080")]
        addr: String,
        /// SQLite WAL database file path (with concurrent read pool; tune via AILANM_SQLITE_READ_POOL_MAX)
        #[arg(long, default_value = "ailanm_data.db")]
        db: PathBuf,
        /// Optional PostgreSQL DSN (overrides --db; bounded PgPool tuned via AILANM_PG_POOL_MAX, default 32)
        #[arg(long)]
        pg: Option<String>,
        /// Optional bridges.json mapping bridge names to ["cmd",...] or {"cmd":[...],"pool":4,"max_requests":100}
        #[arg(long)]
        bridges: Option<PathBuf>,
        /// Optional static assets directory at /assets/ (Range streaming, precompressed .br/.gz, immutable versioned cache)
        #[arg(long)]
        assets: Option<PathBuf>,
        /// Optional uploads directory for multipart file uploads (served at /uploads/ with sandbox CSP)
        #[arg(long)]
        uploads: Option<PathBuf>,
        /// Sharded rate limit for GET requests per IP per minute (0 = unlimited)
        #[arg(long, default_value_t = 180)]
        rate_get: usize,
        /// Sharded rate limit for POST/PUT/DELETE/PATCH requests per IP per minute (0 = unlimited)
        #[arg(long, default_value_t = 30)]
        rate_post: usize,
        /// Max request/upload body size in MB
        #[arg(long, default_value_t = 10)]
        max_body_mb: usize,
        /// Session cookie lifetime in seconds (default 7 days)
        #[arg(long, default_value_t = 604800)]
        session_ttl: i64,
        /// Optional extra CSP allowed origins (e.g. "https://fonts.googleapis.com https://js.stripe.com")
        #[arg(long, default_value = "")]
        csp_allow: String,
        /// Optional CORS Access-Control-Allow-Origin header (empty = strict same-origin)
        #[arg(long, default_value = "")]
        cors_origin: String,
        /// Read Master Token / Seal SK from stdin
        #[arg(long, conflicts_with_all = ["token_file", "token_env"])]
        token_stdin: bool,
        /// Read Master Token / Seal SK from a file (e.g. systemd CredentialsDirectory or root-only 0400 file)
        #[arg(long, conflicts_with_all = ["token_stdin", "token_env"])]
        token_file: Option<PathBuf>,
        /// Read Master Token / Seal SK from an environment variable name
        #[arg(long, conflicts_with_all = ["token_stdin", "token_file"])]
        token_env: Option<String>,
        /// Trust X-Real-IP / X-Forwarded-For / X-Forwarded-Proto from non-loopback proxies
        #[arg(long, default_value_t = false)]
        trust_proxy: bool,
        /// Allow outbound ⌘71 HTTP fetches and ⌘72 SMTP relays to private, loopback, or link-local IPs
        #[arg(long, default_value_t = false)]
        allow_private_fetch: bool,
        /// Use ephemeral RAM-only session key (logs out users on restart; default is DB-wrapped persistent key)
        #[arg(long, default_value_t = false)]
        ephemeral_sessions: bool,
        /// PID file for zero-downtime handover (default: <input>.pid; auto-replaces previous instance via SIGTERM)
        #[arg(long, conflicts_with = "no_pid_file")]
        pid_file: Option<PathBuf>,
        /// Disable automatic PID file handover (use when running multiple instances of the same .aiw)
        #[arg(long, default_value_t = false, conflicts_with = "pid_file")]
        no_pid_file: bool,
        /// Disable SO_REUSEPORT socket binding on Unix (SO_REUSEPORT is ON by default for zero-downtime restarts)
        #[arg(long, default_value_t = false)]
        no_reuse_port: bool,
        /// Deprecated alias (SO_REUSEPORT is already ON by default)
        #[arg(long, hide = true, default_value_t = false)]
        reuse_port: bool,
        /// Run server in the background (Zero-Disk-Secret: prompts for token once, unseals, zeroizes & detaches)
        #[arg(short = 'd', long, default_value_t = false)]
        daemon: bool,
        /// Log file path when using --daemon (default: <input>.log)
        #[arg(long)]
        log_file: Option<PathBuf>,
        /// Encrypt all DB row payloads at rest with XChaCha20-Poly1305 (◈ENC1:, requires persistent token key)
        #[arg(long, default_value_t = false)]
        encrypt_db: bool,
        /// Allow reading legacy unsigned DB rows (disables fail-closed row_mac check; run `ailanm sign-db` instead)
        #[arg(long, default_value_t = false)]
        allow_unsigned_db: bool,
    },
    /// Sign existing DB rows with keyed BLAKE3 row_mac (and optionally encrypt rows with XChaCha20-Poly1305)
    SignDb {
        /// SQLite WAL database file path
        #[arg(long, default_value = "ailanm_data.db")]
        db: PathBuf,
        /// Optional PostgreSQL DSN (overrides --db)
        #[arg(long)]
        pg: Option<String>,
        /// Also encrypt all row JSON payloads in-place with XChaCha20-Poly1305 (◈ENC1:)
        #[arg(long, default_value_t = false)]
        encrypt_db: bool,
        /// Read Master Token / Seal SK from stdin
        #[arg(long, conflicts_with_all = ["token_file", "token_env"])]
        token_stdin: bool,
        /// Read Master Token / Seal SK from a file
        #[arg(long, conflicts_with_all = ["token_stdin", "token_env"])]
        token_file: Option<PathBuf>,
        /// Read Master Token / Seal SK from an environment variable name
        #[arg(long, conflicts_with_all = ["token_stdin", "token_file"])]
        token_env: Option<String>,
    },
    /// Verify DB row_mac integrity and _ailanm_audit chain_mac (and optionally decrypt audit details)
    VerifyDb {
        /// SQLite WAL database file path
        #[arg(long, default_value = "ailanm_data.db")]
        db: PathBuf,
        /// Optional PostgreSQL DSN (overrides --db)
        #[arg(long)]
        pg: Option<String>,
        /// Decrypt and print _ailanm_audit entries (requires Master Token / Seal SK)
        #[arg(long, default_value_t = false)]
        decrypt_audit: bool,
        /// Read Master Token / Seal SK from stdin
        #[arg(long, conflicts_with_all = ["token_file", "token_env"])]
        token_stdin: bool,
        /// Read Master Token / Seal SK from a file
        #[arg(long, conflicts_with_all = ["token_stdin", "token_env"])]
        token_file: Option<PathBuf>,
        /// Read Master Token / Seal SK from an environment variable name
        #[arg(long, conflicts_with_all = ["token_stdin", "token_file"])]
        token_env: Option<String>,
    },
}

fn write_file_0600(path: &std::path::Path, contents: &[u8]) -> io::Result<()> {
    use std::io::Write;
    let mut opts = fs::OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(contents)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn base_dir_for_input(input: &Option<PathBuf>) -> Option<PathBuf> {
    let p = input.as_deref()?;
    if p.to_str() == Some("-") {
        return None;
    }
    let parent = p.parent().unwrap_or_else(|| std::path::Path::new("."));
    if parent.as_os_str().is_empty() {
        Some(PathBuf::from("."))
    } else {
        Some(parent.to_path_buf())
    }
}

fn read_stdin_line_zeroized() -> Result<Zeroizing<String>, String> {
    #[cfg(target_os = "linux")]
    {
        let mut buf = Zeroizing::new(Vec::with_capacity(128));
        let mut b = Zeroizing::new([0u8; 1]);
        loop {
            match rustix::io::read(rustix::stdio::stdin(), &mut *b) {
                Ok(0) => break,
                Ok(_) => {
                    if b[0] == b'\n' {
                        break;
                    }
                    if b[0] != b'\r' && buf.len() < 4096 {
                        buf.push(b[0]);
                    }
                }
                Err(rustix::io::Errno::INTR) => continue,
                Err(e) => return Err(format!("[ERROR] Failed to read token from stdin: {}", e)),
            }
        }
        let s = String::from_utf8(std::mem::take(&mut *buf))
            .map_err(|e| format!("[ERROR] Token stdin is not valid UTF-8: {}", e))?;
        let mut z = Zeroizing::new(s);
        let trimmed_len = z.trim().len();
        let leading = z.len() - z.trim_start().len();
        if leading > 0 {
            z.drain(..leading);
        }
        z.truncate(trimmed_len);
        Ok(z)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let mut s = Zeroizing::new(String::new());
        io::stdin()
            .read_line(&mut s)
            .map_err(|e| format!("[ERROR] Failed to read token from stdin: {}", e))?;
        Ok(Zeroizing::new(s.trim().to_string()))
    }
}

fn read_secret_from_flags(
    token_stdin: bool,
    token_file: &Option<PathBuf>,
    token_env: &Option<String>,
    prompt: &str,
) -> Result<Zeroizing<String>, String> {
    if let Some(ref tf) = token_file {
        let s = Zeroizing::new(
            fs::read_to_string(tf)
                .map_err(|e| format!("[ERROR] Failed to read --token-file: {}", e))?,
        );
        Ok(Zeroizing::new(s.trim().to_string()))
    } else if let Some(ref env_var) = token_env {
        let s = Zeroizing::new(
            std::env::var(env_var)
                .map_err(|_| format!("[ERROR] Env var '{}' not set", env_var))?,
        );
        Ok(Zeroizing::new(s.trim().to_string()))
    } else if token_stdin {
        read_stdin_line_zeroized()
    } else {
        read_secret(prompt).map_err(|e| format!("[ERROR] Failed to read token: {}", e))
    }
}

fn read_secret(prompt: &str) -> io::Result<Zeroizing<String>> {
    if io::stdin().is_terminal() {
        let s = rpassword::prompt_password(prompt)?;
        Ok(Zeroizing::new(s))
    } else {
        read_stdin_line_zeroized().map_err(io::Error::other)
    }
}

fn build_daemon_child_args<I, S>(args: I) -> Vec<std::ffi::OsString>
where
    I: IntoIterator<Item = S>,
    S: Into<std::ffi::OsString>,
{
    let mut out = Vec::new();
    let mut skip_next = false;
    for raw in args {
        let os: std::ffi::OsString = raw.into();
        if skip_next {
            skip_next = false;
            continue;
        }
        let s = os.to_string_lossy();
        if s == "--daemon" || s == "-d" || s == "--token-stdin" {
            continue;
        }
        if s == "--token-file" || s == "--token-env" || s == "--log-file" {
            skip_next = true;
            continue;
        }
        if s.starts_with("--token-file=")
            || s.starts_with("--token-env=")
            || s.starts_with("--log-file=")
        {
            continue;
        }
        out.push(os);
    }
    out.push(std::ffi::OsString::from("--token-stdin"));
    out
}

fn spawn_daemon_serve(
    input: &std::path::Path,
    log_file: Option<PathBuf>,
    token_stdin: bool,
    token_file: &Option<PathBuf>,
    token_env: &Option<String>,
    json_out: bool,
) -> Result<(), String> {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let aiw = Zeroizing::new(
        fs::read_to_string(input)
            .map_err(|e| format!("[ERROR] Failed to read .aiw file: {}", e))?,
    );
    let token = read_secret_from_flags(
        token_stdin,
        token_file,
        token_env,
        "Enter 256-bit Master Token (or Seal SK): ",
    )?;
    // Verify token immediately in parent before detaching so wrong keys fail fast.
    let _ = crypto::unseal_aiw_auto(&aiw, &token)
        .map_err(|e| format!("[ERROR] {}", e))?;
    drop(aiw);

    let log_path = log_file.unwrap_or_else(|| input.with_extension("log"));
    let start_offset = fs::metadata(&log_path).map(|m| m.len()).unwrap_or(0);
    let mut log_opts = fs::OpenOptions::new();
    log_opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        log_opts.mode(0o600);
    }
    let log_out = log_opts
        .open(&log_path)
        .map_err(|e| format!("[ERROR] Failed to open log file {}: {}", log_path.display(), e))?;
    let log_err = log_out
        .try_clone()
        .map_err(|e| format!("[ERROR] Failed to clone log file handle: {}", e))?;

    let exe = std::env::current_exe()
        .map_err(|e| format!("[ERROR] Failed to locate current executable: {}", e))?;
    let child_args = build_daemon_child_args(std::env::args_os().skip(1));

    let mut cmd = Command::new(exe);
    cmd.args(&child_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::from(log_out))
        .stderr(Stdio::from(log_err));
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("[ERROR] Failed to spawn daemon: {}", e))?;

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(token.as_bytes());
        let _ = stdin.write_all(b"\n");
        let _ = stdin.flush();
    }
    drop(token);

    let read_log_tail = || -> String {
        let mut f = match fs::File::open(&log_path) {
            Ok(f) => f,
            Err(_) => return String::new(),
        };
        if f.seek(SeekFrom::Start(start_offset)).is_err() {
            return String::new();
        }
        let mut buf = Vec::new();
        let _ = f.take(64 * 1024).read_to_end(&mut buf);
        String::from_utf8_lossy(&buf).into_owned()
    };

    let pid = child.id();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        match child.try_wait() {
            Ok(Some(st)) => {
                let tail = read_log_tail();
                let detail = tail.trim();
                return Err(if detail.is_empty() {
                    format!("[ERROR] Daemon exited early with status {}", st)
                } else {
                    format!("[ERROR] Daemon exited early ({}):\n{}", st, detail)
                });
            }
            Ok(None) => {
                let txt = read_log_tail();
                if txt.contains("listening on http://") {
                    if json_out {
                        println!(
                            "{}",
                            serde_json::json!({
                                "ok": true,
                                "pid": pid,
                                "log": log_path.display().to_string(),
                                "ready": true,
                            })
                        );
                    } else {
                        println!(
                            "[OK] AILanm daemon started (PID {}, log: {}).",
                            pid,
                            log_path.display()
                        );
                    }
                    return Ok(());
                }
                if std::time::Instant::now() >= deadline {
                    if json_out {
                        println!(
                            "{}",
                            serde_json::json!({
                                "ok": true,
                                "pid": pid,
                                "log": log_path.display().to_string(),
                                "ready": false,
                                "warning": "readiness not confirmed within 5s; check log file",
                            })
                        );
                    } else {
                        eprintln!(
                            "[WARN] AILanm daemon spawned (PID {}, log: {}), but readiness was not confirmed within 5s; check the log file.",
                            pid,
                            log_path.display()
                        );
                    }
                    return Ok(());
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(e) => {
                return Err(format!("[ERROR] Failed waiting on daemon: {}", e));
            }
        }
    }
}

fn main() {
    let want_json = std::env::args().skip(1).any(|a| a == "--json");
    if let Err(e) = run() {
        if want_json {
            println!("{}", serde_json::json!({ "ok": false, "error": e }));
        } else {
            eprintln!("{}", e);
        }
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let cli = Cli::parse();
    let json_out = cli.json;

    match cli.command {
        Commands::Init => {
            let tok = crypto::generate_master_token();
            let (pk, sk) = crypto::generate_vault_keypair();
            if json_out {
                println!(
                    "{}",
                    serde_json::json!({
                        "master_token": *tok,
                        "vault_pk": pk,
                        "vault_sk": *sk,
                    })
                );
            } else {
                println!("=== AILanm Cryptographic Identity (SAVE OFFLINE — SHOWN ONCE) ===");
                println!("Master Token (256-bit, for sealing/booting): {}", *tok);
                println!("Vault Public Key (safe for VPS/code):        {}", pk);
                println!("Vault Private Key (KEEP OFFLINE ONLY):       {}", *sk);
                println!("=================================================================");
            }
        }
        Commands::SealKeypair => {
            let (spk, ssk) = crypto::generate_seal_keypair();
            if json_out {
                println!(
                    "{}",
                    serde_json::json!({
                        "seal_pk": spk,
                        "seal_sk": *ssk,
                    })
                );
            } else {
                println!("=== AILanm Asymmetric Blind-Seal Keypair (◈AIW2) ===");
                println!("Seal Public Key (safe for AI agents):  {}", spk);
                println!("Seal Private Key (KEEP OFFLINE/BOOT):  {}", *ssk);
                println!("====================================================");
            }
        }
        Commands::Spec { ail } => {
            if ail {
                println!("{}", ail::print_ail_spec());
            } else {
                println!("{}", ir::print_ai_spec());
            }
        }
        Commands::Compile { input, output, ail: out_ail } => {
            let base_dir = base_dir_for_input(&input);
            let mut raw = String::new();
            match input {
                Some(p) if p.to_str() != Some("-") => {
                    raw = fs::read_to_string(p)
                        .map_err(|e| format!("[ERROR] Failed to read input file: {}", e))?;
                }
                _ => {
                    io::stdin()
                        .read_to_string(&mut raw)
                        .map_err(|e| format!("[ERROR] Failed to read stdin: {}", e))?;
                }
            }
            let (out_txt, fmt_key) = if out_ail {
                let prog = ail::parse_source_with_base(&raw, base_dir.as_deref())
                    .map_err(|e| format!("[COMPILE ERROR] {}", e))?;
                (ail::program_to_ail(&prog), "ail")
            } else {
                let ir_txt = ail::compile_to_ir1_with_base(&raw, base_dir.as_deref())
                    .map_err(|e| format!("[COMPILE ERROR] {}", e))?;
                (ir_txt, "ir1")
            };
            if let Some(out_path) = output {
                fs::write(&out_path, &out_txt)
                    .map_err(|e| format!("[ERROR] Failed to write .{} output: {}", fmt_key, e))?;
                if json_out {
                    println!(
                        "{}",
                        serde_json::json!({"ok": true, "format": fmt_key, "output": out_path.display().to_string()})
                    );
                } else {
                    println!("[OK] Compiled to {}", out_path.display());
                }
            } else if json_out {
                println!("{}", serde_json::json!({"ok": true, fmt_key: out_txt}));
            } else {
                println!("{}", out_txt);
            }
        }
        Commands::Encode { format, batch, text } => {
            use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
            let s = match text {
                Some(t) => t,
                None => {
                    let mut buf = String::new();
                    io::stdin()
                        .read_to_string(&mut buf)
                        .map_err(|e| format!("[ERROR] Failed to read stdin: {}", e))?;
                    buf
                }
            };
            let fmt_lower = format.to_ascii_lowercase();
            let encode_one = |val: &str| -> Result<String, String> {
                match fmt_lower.as_str() {
                    "auto" => Ok(ir::encode_ir_lit(val)),
                    "hex" => Ok(format!("hex:{}", hex::encode(val.as_bytes()))),
                    "b64" => Ok(format!("b64:{}", B64.encode(val.as_bytes()))),
                    "bin" => {
                        let bits: String = val.as_bytes().iter().map(|b| format!("{:08b}", b)).collect();
                        Ok(format!("bin:{}", bits))
                    }
                    other => Err(format!("[ERROR] Unknown format '{}' (use auto, hex, b64, or bin)", other)),
                }
            };
            if batch {
                let parsed: serde_json::Value = serde_json::from_str(&s)
                    .map_err(|e| format!("[ERROR] --batch requires JSON array or object: {}", e))?;
                let mut out = serde_json::Map::new();
                match parsed {
                    serde_json::Value::Array(arr) => {
                        for item in arr {
                            let v_str = item.as_str().ok_or("[ERROR] --batch array items must be strings")?;
                            out.insert(v_str.to_string(), serde_json::Value::String(encode_one(v_str)?));
                        }
                    }
                    serde_json::Value::Object(map) => {
                        for (k, item) in map {
                            let v_str = item.as_str().ok_or("[ERROR] --batch object values must be strings")?;
                            out.insert(k, serde_json::Value::String(encode_one(v_str)?));
                        }
                    }
                    _ => return Err("[ERROR] --batch requires JSON array or object".into()),
                }
                println!("{}", serde_json::Value::Object(out));
            } else {
                println!("{}", encode_one(&s)?);
            }
        }
        Commands::Check { input } => {
            let base_dir = base_dir_for_input(&input);
            let mut raw = String::new();
            match input {
                Some(p) if p.to_str() != Some("-") => {
                    raw = fs::read_to_string(p)
                        .map_err(|e| format!("[ERROR] Failed to read input file: {}", e))?;
                }
                _ => {
                    io::stdin()
                        .read_to_string(&mut raw)
                        .map_err(|e| format!("[ERROR] Failed to read stdin: {}", e))?;
                }
            }
            let app = ail::parse_source_with_base(&raw, base_dir.as_deref())
                .map_err(|e| format!("[{}]", e))?;
            if json_out {
                println!(
                    "{}",
                    serde_json::json!({
                        "ok": true,
                        "app": app.name,
                        "routes": app.routes.len(),
                        "xss": app.xss_escape,
                        "csrf": app.csrf,
                    })
                );
            } else {
                println!(
                    "[OK] Valid AILanm source: app='{}', routes={}, xss={}, csrf={}",
                    app.name,
                    app.routes.len(),
                    app.xss_escape,
                    app.csrf
                );
            }
        }
        Commands::Test { input } => {
            let base_dir = base_dir_for_input(&input);
            let mut raw = String::new();
            match input {
                Some(p) if p.to_str() != Some("-") => {
                    raw = fs::read_to_string(p)
                        .map_err(|e| format!("[ERROR] Failed to read input file: {}", e))?;
                }
                _ => {
                    io::stdin()
                        .read_to_string(&mut raw)
                        .map_err(|e| format!("[ERROR] Failed to read stdin: {}", e))?;
                }
            }
            let app = ail::parse_source_with_base(&raw, base_dir.as_deref())
                .map_err(|e| format!("[PARSE ERROR] {}", e))?;
            if !app.xss_escape || !app.csrf {
                eprintln!("[WARN] Security flags relaxed: xss={}, csrf={}", app.xss_escape, app.csrf);
            }
            let res = runtime::dry_run_test(app).map_err(|e| format!("[FAIL] {}", e))?;
            if json_out {
                let items: Vec<_> = res
                    .iter()
                    .map(|(m, p, st)| serde_json::json!({"method": m, "path": p, "status": st}))
                    .collect();
                println!("{}", serde_json::json!({"ok": true, "routes": items}));
            } else {
                for (m, p, st) in &res {
                    println!("[PASS] {} {} -> HTTP {}", m, p, st);
                }
                println!("[OK] All {} GET routes passed dry-run test.", res.len());
            }
        }
        Commands::Seal {
            input,
            output,
            token_stdin,
            token_file,
            token_env,
            seal_pk,
            strip_paths,
        } => {
            let base_dir = base_dir_for_input(&input);
            if let Some(spk) = seal_pk {
                let mut src = Vec::new();
                match input {
                    Some(p) if p.to_str() != Some("-") => {
                        src = fs::read(p).map_err(|e| format!("[ERROR] Failed to read input file: {}", e))?;
                    }
                    _ => {
                        io::stdin().read_to_end(&mut src).map_err(|e| format!("[ERROR] Failed to read stdin: {}", e))?;
                    }
                }
                let src_str = std::str::from_utf8(&src)
                    .map_err(|e| format!("[COMPILE ERROR] Input is not valid UTF-8: {}", e))?;
                let mut app = ail::parse_source_with_base(src_str, base_dir.as_deref())
                    .map_err(|e| format!("[COMPILE ERROR] {}", e))?;
                if strip_paths {
                    app.strip_source_modules();
                }
                let compiled = Zeroizing::new(
                    ir::compile_shuffled(app).map_err(|e| format!("[COMPILE ERROR] {}", e))?,
                );
                let sealed = crypto::seal_aiw_asymmetric(&compiled, &spk)
                    .map_err(|e| format!("[ERROR] {}", e))?;
                write_file_0600(&output, sealed.as_bytes())
                    .map_err(|e| format!("[ERROR] Failed to write .aiw output: {}", e))?;
                if json_out {
                    println!(
                        "{}",
                        serde_json::json!({"ok": true, "mode": "AIW2", "output": output.display().to_string()})
                    );
                } else {
                    println!("[OK] Blind-sealed (◈AIW2) to {}", output.display());
                }
                return Ok(());
            }
            let mut token = Zeroizing::new(String::new());
            let mut src = Zeroizing::new(Vec::new());

            if token_stdin {
                let mut stdin_str = Zeroizing::new(String::new());
                io::stdin().read_to_string(&mut stdin_str).map_err(|e| format!("[ERROR] Failed to read stdin: {}", e))?;
                let mut lines = stdin_str.splitn(2, '\n');
                *token = lines.next().unwrap_or("").trim().to_string();
                match input {
                    Some(p) if p.to_str() != Some("-") => {
                        *src = fs::read(p).map_err(|e| format!("[ERROR] Failed to read input file: {}", e))?;
                    }
                    _ => {
                        *src = lines.next().unwrap_or("").as_bytes().to_vec();
                    }
                }
            } else {
                token = read_secret_from_flags(
                    false,
                    &token_file,
                    &token_env,
                    "Enter 256-bit Master Token: ",
                )?;
                match input {
                    Some(p) if p.to_str() != Some("-") => {
                        *src = fs::read(p).map_err(|e| format!("[ERROR] Failed to read input file: {}", e))?;
                    }
                    _ => {
                        io::stdin().read_to_end(&mut src).map_err(|e| format!("[ERROR] Failed to read stdin: {}", e))?;
                    }
                }
            }

            let src_str = std::str::from_utf8(&src)
                .map_err(|e| format!("[COMPILE ERROR] Input is not valid UTF-8: {}", e))?;
            let mut app = ail::parse_source_with_base(src_str, base_dir.as_deref())
                .map_err(|e| format!("[COMPILE ERROR] {}", e))?;
            if strip_paths {
                app.strip_source_modules();
            }
            let compiled = Zeroizing::new(
                ir::compile_shuffled(app).map_err(|e| format!("[COMPILE ERROR] {}", e))?,
            );

            let sealed = crypto::seal_aiw(&compiled, &token).map_err(|e| format!("[ERROR] {}", e))?;
            write_file_0600(&output, sealed.as_bytes())
                .map_err(|e| format!("[ERROR] Failed to write .aiw output: {}", e))?;
            if json_out {
                println!(
                    "{}",
                    serde_json::json!({"ok": true, "mode": "AIW1", "output": output.display().to_string()})
                );
            } else {
                println!("[OK] Sealed to {} (token zeroized from RAM)", output.display());
            }
        }
        Commands::Unseal {
            input,
            token_stdin,
            token_file,
            token_env,
            ir1,
            ail: out_ail,
            out_dir,
        } => {
            let token = read_secret_from_flags(
                token_stdin,
                &token_file,
                &token_env,
                "Enter 256-bit Master Token (or Seal SK): ",
            )?;

            let aiw = Zeroizing::new(
                fs::read_to_string(&input)
                    .map_err(|e| format!("[ERROR] Failed to read .aiw file: {}", e))?,
            );
            let pt = crypto::unseal_aiw_auto(&aiw, &token)
                .map_err(|e| format!("[ERROR] {}", e))?;
            drop(aiw);
            if ir1 || out_ail {
                let build: ir::ShuffledBuild = serde_json::from_slice(&pt)
                    .map_err(|e| format!("[ERROR] Corrupt ShuffledBuild inside .aiw: {}", e))?;
                let app = ir::unshuffle_build(build)
                    .map_err(|e| format!("[ERROR] Corrupt opcode_map inside .aiw: {}", e))?;
                if out_ail {
                    if let Some(dir) = out_dir {
                        let files = ail::program_to_ail_files(&app);
                        let written = ail::write_ail_files_safe(&dir, &files)
                            .map_err(|e| format!("[ERROR] {}", e))?;
                        let rels: Vec<String> = files.keys().cloned().collect();
                        if json_out {
                            println!(
                                "{}",
                                serde_json::json!({
                                    "ok": true,
                                    "out_dir": dir.display().to_string(),
                                    "count": written.len(),
                                    "files": rels,
                                })
                            );
                        } else {
                            println!("[OK] Restored {} .ail file(s) into {}:", written.len(), dir.display());
                            for r in &rels {
                                println!("  - {}", r);
                            }
                        }
                    } else {
                        let ail_txt = ail::program_to_ail(&app);
                        if json_out {
                            println!("{}", serde_json::json!({"ok": true, "ail": ail_txt}));
                        } else {
                            println!("{}", ail_txt);
                        }
                    }
                } else {
                    let ir_txt = ir::program_to_ir1(&app)
                        .map_err(|e| format!("[ERROR] {}", e))?;
                    if json_out {
                        println!("{}", serde_json::json!({"ok": true, "ir1": ir_txt}));
                    } else {
                        println!("{}", ir_txt);
                    }
                }
            } else if json_out {
                let text = String::from_utf8_lossy(&pt);
                let parsed = serde_json::from_str::<serde_json::Value>(&text)
                    .unwrap_or_else(|_| serde_json::Value::String(text.into_owned()));
                println!("{}", serde_json::json!({"ok": true, "build": parsed}));
            } else {
                println!("{}", String::from_utf8_lossy(&pt));
            }
        }
        Commands::Rekey {
            input,
            output,
            db,
            pg,
            seal_pk,
            token_stdin,
            token_file,
            token_env,
        } => {
            if seal_pk.is_some() && (db.is_some() || pg.is_some()) {
                return Err("[ERROR] --seal-pk blind rekey cannot re-wrap DB session_key_v1 (no new SK available); run without --db/--pg".into());
            }
            let old_tok = read_secret_from_flags(
                token_stdin,
                &token_file,
                &token_env,
                "Enter OLD Master Token (or Seal SK): ",
            )?;
            let aiw = Zeroizing::new(
                fs::read_to_string(&input)
                    .map_err(|e| format!("[ERROR] Failed to read .aiw file: {}", e))?,
            );
            let pt = crypto::unseal_aiw_auto(&aiw, &old_tok)
                .map_err(|e| format!("[ERROR] {}", e))?;
            let old_wrap = crypto::derive_session_wrap_key(&old_tok)
                .map_err(|e| format!("[ERROR] Invalid old key: {}", e))?;
            drop(old_tok);
            let is_asym = aiw
                .trim_start_matches('\u{feff}')
                .trim_start()
                .starts_with(crypto::AIW2_MAGIC)
                || seal_pk.is_some();
            drop(aiw);
            let (sealed, new_wrap_opt, new_pub_opt, new_sec_opt) = if let Some(ref spk) = seal_pk {
                let s = crypto::seal_aiw_asymmetric(&pt, spk)
                    .map_err(|e| format!("[ERROR] {}", e))?;
                (s, None, Some(spk.clone()), None)
            } else if is_asym {
                let (new_spk, new_ssk) = crypto::generate_seal_keypair();
                let nw = crypto::derive_session_wrap_key(&new_ssk)
                    .map_err(|e| format!("[ERROR] Invalid new ssk: {}", e))?;
                let s = crypto::seal_aiw_asymmetric(&pt, &new_spk)
                    .map_err(|e| format!("[ERROR] {}", e))?;
                (s, Some(nw), Some(new_spk), Some(new_ssk))
            } else {
                let new_tok = crypto::generate_master_token();
                let nw = crypto::derive_session_wrap_key(&new_tok)
                    .map_err(|e| format!("[ERROR] Invalid new tok: {}", e))?;
                let s = crypto::seal_aiw(&pt, &new_tok)
                    .map_err(|e| format!("[ERROR] {}", e))?;
                (s, Some(nw), None, Some(new_tok))
            };

            let tmp_out = {
                let mut p = output.as_os_str().to_os_string();
                p.push(format!(".{}.tmp", std::process::id()));
                PathBuf::from(p)
            };
            write_file_0600(&tmp_out, sealed.as_bytes())
                .map_err(|e| format!("[ERROR] Failed to write temp .aiw: {}", e))?;

            let mut rewrapped_pg = false;
            let mut rewrapped_db = false;
            let mut pg_db_opt: Option<db::Database> = None;
            let mut sqlite_db_opt: Option<db::Database> = None;
            if let Some(ref new_wrap) = new_wrap_opt {
                if let Some(ref dsn) = pg {
                    let database = db::Database::open_postgres(dsn).map_err(|e| {
                        let _ = fs::remove_file(&tmp_out);
                        format!("[ERROR] Failed to connect PostgreSQL: {}", e)
                    })?;
                    if auth::AuthEngine::rewrap_persistent_key(&database, &old_wrap, new_wrap)
                        .map_err(|e| {
                            let _ = fs::remove_file(&tmp_out);
                            format!("[ERROR] Failed to re-wrap DB session key: {}", e)
                        })?
                    {
                        rewrapped_pg = true;
                        pg_db_opt = Some(database);
                        if !json_out {
                            println!("[OK] Re-wrapped persistent session_key_v1 in PostgreSQL.");
                        }
                    }
                }
                if let Some(ref db_path) = db {
                    let database = db::Database::open(db_path).map_err(|e| {
                        let _ = fs::remove_file(&tmp_out);
                        if let Some(ref pg_db) = pg_db_opt {
                            let _ = auth::AuthEngine::rewrap_persistent_key(pg_db, new_wrap, &old_wrap);
                        }
                        format!("[ERROR] Failed to open SQLite DB: {}", e)
                    })?;
                    if auth::AuthEngine::rewrap_persistent_key(&database, &old_wrap, new_wrap)
                        .map_err(|e| {
                            let _ = fs::remove_file(&tmp_out);
                            if let Some(ref pg_db) = pg_db_opt {
                                let _ = auth::AuthEngine::rewrap_persistent_key(pg_db, new_wrap, &old_wrap);
                            }
                            format!("[ERROR] Failed to re-wrap DB session key: {}", e)
                        })?
                    {
                        rewrapped_db = true;
                        sqlite_db_opt = Some(database);
                        if !json_out {
                            println!("[OK] Re-wrapped persistent session_key_v1 in {}.", db_path.display());
                        }
                    }
                }
            }
            fs::rename(&tmp_out, &output).map_err(|e| {
                if let Some(ref new_wrap) = new_wrap_opt {
                    if let Some(ref pg_db) = pg_db_opt {
                        let _ = auth::AuthEngine::rewrap_persistent_key(pg_db, new_wrap, &old_wrap);
                    }
                    if let Some(ref sq_db) = sqlite_db_opt {
                        let _ = auth::AuthEngine::rewrap_persistent_key(sq_db, new_wrap, &old_wrap);
                    }
                }
                format!(
                    "[ERROR] Failed to rename {} -> {} (temp file preserved at {}): {}",
                    tmp_out.display(),
                    output.display(),
                    tmp_out.display(),
                    e
                )
            })?;
            if json_out {
                println!(
                    "{}",
                    serde_json::json!({
                        "ok": true,
                        "mode": if is_asym { "AIW2" } else { "AIW1" },
                        "output": output.display().to_string(),
                        "seal_pk": new_pub_opt,
                        "new_secret": new_sec_opt.as_deref().map(|s| s.as_str()),
                        "rewrapped_pg": rewrapped_pg,
                        "rewrapped_db": rewrapped_db,
                    })
                );
            } else {
                println!("[OK] Rekeyed {} -> {}", input.display(), output.display());
                if let Some(spk) = new_pub_opt {
                    println!("NEW Seal Public Key (safe for AI agents):       {}", spk);
                }
                if let Some(new_sec) = new_sec_opt {
                    if is_asym {
                        println!("NEW Seal Private Key (SAVE OFFLINE — SHOWN ONCE): {}", *new_sec);
                    } else {
                        println!("NEW Master Token (SAVE OFFLINE — SHOWN ONCE): {}", *new_sec);
                    }
                }
            }
        }
        Commands::VaultSeal { pk, data } => {
            let out = crypto::vault_seal(&pk, data.as_bytes())
                .map_err(|e| format!("[ERROR] {}", e))?;
            if json_out {
                println!("{}", serde_json::json!({"ok": true, "vault": out}));
            } else {
                println!("{}", out);
            }
        }
        Commands::VaultOpen {
            data,
            token_stdin,
            token_file,
            token_env,
        } => {
            let sk = read_secret_from_flags(
                token_stdin,
                &token_file,
                &token_env,
                "Enter Vault Private Key (ailanm_sk_...): ",
            )?;
            let pt = crypto::vault_open(&sk, &data)
                .map_err(|e| format!("[ERROR] {}", e))?;
            let text = std::str::from_utf8(&pt)
                .map_err(|_| "[ERROR] Decrypted ◈VAULT1 payload is not valid UTF-8".to_string())?;
            if json_out {
                println!("{}", serde_json::json!({"ok": true, "data": text}));
            } else {
                println!("{}", text);
            }
        }
        Commands::RekeyVault {
            db,
            pg,
            new_pk,
            token_stdin,
            token_file,
            token_env,
        } => {
            let old_sk = read_secret_from_flags(
                token_stdin,
                &token_file,
                &token_env,
                "Enter OLD Vault Private Key (ailanm_sk_...): ",
            )?;
            let database = match pg {
                Some(ref dsn) => db::Database::open_postgres(dsn)
                    .map_err(|e| format!("[ERROR] Failed to connect PostgreSQL: {}", e))?,
                None => db::Database::open(&db)
                    .map_err(|e| format!("[ERROR] Failed to open SQLite DB: {}", e))?,
            };
            let (rows, fields) = database
                .rekey_vault_records(&old_sk, &new_pk)
                .map_err(|e| format!("[ERROR] {}", e))?;
            drop(old_sk);
            if json_out {
                println!(
                    "{}",
                    serde_json::json!({"ok": true, "rows_updated": rows, "fields_rekeyed": fields})
                );
            } else {
                println!("[OK] Rekeyed {} ◈VAULT1 field(s) across {} DB row(s) (old SK zeroized).", fields, rows);
            }
        }
        Commands::Serve {
            input,
            addr,
            db,
            pg,
            bridges,
            assets,
            uploads,
            rate_get,
            rate_post,
            max_body_mb,
            session_ttl,
            csp_allow,
            cors_origin,
            token_stdin,
            token_file,
            token_env,
            trust_proxy,
            allow_private_fetch,
            ephemeral_sessions,
            pid_file,
            no_pid_file,
            no_reuse_port,
            reuse_port: _reuse_port,
            daemon,
            log_file,
            encrypt_db,
            allow_unsigned_db,
        } => {
            if session_ttl <= 0 {
                return Err("[ERROR] --session-ttl must be > 0".into());
            }
            if max_body_mb == 0 {
                return Err("[ERROR] --max-body-mb must be > 0".into());
            }
            if encrypt_db && ephemeral_sessions {
                return Err(
                    "[ERROR] --encrypt-db cannot be combined with --ephemeral-sessions (encrypted DB rows would become permanently unreadable after restart)"
                        .into(),
                );
            }
            if daemon {
                return spawn_daemon_serve(
                    &input,
                    log_file,
                    token_stdin,
                    &token_file,
                    &token_env,
                    json_out,
                );
            }
            let aiw = Zeroizing::new(
                fs::read_to_string(&input)
                    .map_err(|e| format!("[ERROR] Failed to read .aiw file: {}", e))?,
            );
            let (unsealed, wrap_key) = {
                let token = read_secret_from_flags(
                    token_stdin,
                    &token_file,
                    &token_env,
                    "Enter 256-bit Master Token (or Seal SK): ",
                )?;
                let u = crypto::unseal_aiw_auto(&aiw, &token)
                    .map_err(|e| format!("[ERROR] {}", e))?;
                let wk = if ephemeral_sessions {
                    None
                } else {
                    Some(
                        crypto::derive_session_wrap_key(&token)
                            .map_err(|e| format!("[ERROR] Invalid key for session wrap: {}", e))?,
                    )
                };
                (u, wk)
                // `token` is zeroized and dropped right here before server starts!
            };
            drop(aiw);
            println!("[OK] Unsealed {} into RAM. Secret key zeroized (0x00).", input.display());

            let build: ir::ShuffledBuild = serde_json::from_slice(&unsealed)
                .map_err(|e| format!("[ERROR] Corrupt ShuffledBuild inside .aiw: {}", e))?;
            drop(unsealed);
            let app = ir::unshuffle_build(build)
                .map_err(|e| format!("[ERROR] Corrupt opcode_map inside .aiw: {}", e))?;

            let database = match pg {
                Some(ref dsn) => db::Database::open_postgres(dsn)
                    .map_err(|e| format!("[ERROR] Failed to connect PostgreSQL: {}", e))?,
                None => db::Database::open(&db)
                    .map_err(|e| format!("[ERROR] Failed to open SQLite DB: {}", e))?,
            };
            let auth_engine = if ephemeral_sessions {
                auth::AuthEngine::new_ephemeral()
            } else {
                let wk = wrap_key.as_ref().ok_or("[ERROR] Missing session wrap key")?;
                auth::AuthEngine::new_persistent(wk, database.clone())
                    .map_err(|e| format!("[ERROR] Failed to initialize persistent session key: {}", e))?
            };
            drop(wrap_key);

            let ws_bus_key = auth_engine.derive_ws_bus_key();
            let database = if ephemeral_sessions {
                database
            } else {
                let crypto_cfg = db::DbCryptoConfig {
                    mac_key: auth_engine.derive_db_mac_key(),
                    enc_key: auth_engine.derive_db_enc_key(),
                    audit_key: auth_engine.derive_audit_chain_key(),
                    encrypt_rows: encrypt_db,
                    allow_unsigned: allow_unsigned_db,
                };
                if encrypt_db {
                    println!(
                        "[OK] DB Zero-Trust Mode: Full XChaCha20-Poly1305 row encryption + keyed BLAKE3 row_mac active."
                    );
                } else if allow_unsigned_db {
                    eprintln!(
                        "[WARN] --allow-unsigned-db enabled: legacy unsigned DB rows accepted (run `ailanm sign-db` to migrate)."
                    );
                } else {
                    println!(
                        "[OK] DB Integrity Guard: Keyed BLAKE3 row_mac active (fail-closed against out-of-band DB tampering)."
                    );
                }
                database.with_crypto(crypto_cfg)
            };

            let bridge_reg = match bridges {
                Some(bp) => bridge::BridgeRegistry::from_json_file(&bp)
                    .map_err(|e| format!("[ERROR] Failed to load bridges config: {}", e))?,
                None => bridge::BridgeRegistry::default(),
            };

            let (resolved_pid_file, pid_file_explicit) = if no_pid_file {
                (None, false)
            } else if let Some(pf) = pid_file {
                (Some(pf), true)
            } else {
                (Some(runtime::default_pid_file_for_input(&input)), false)
            };

            let state = runtime::RuntimeState {
                app,
                db: database,
                auth: auth_engine,
                bridges: bridge_reg,
                assets_dir: assets,
                uploads_dir: uploads,
                ws_hubs: std::sync::Mutex::new(std::collections::HashMap::new()),
                node_id: runtime::generate_node_id(),
                ws_bus_key,
                config: runtime::RuntimeConfig {
                    rate_get,
                    rate_post,
                    max_body_bytes: max_body_mb.max(1).saturating_mul(1024 * 1024),
                    session_ttl_secs: session_ttl,
                    csp_allow,
                    cors_origin,
                    trust_proxy,
                    allow_private_fetch,
                    pid_file: resolved_pid_file,
                    pid_file_explicit,
                    reuse_port: !no_reuse_port,
                },
            };
            runtime::serve(state, &addr).map_err(|e| format!("[SERVER ERROR] {}", e))?;
        }
        Commands::SignDb {
            db,
            pg,
            encrypt_db,
            token_stdin,
            token_file,
            token_env,
        } => {
            let wrap_key = {
                let token = read_secret_from_flags(
                    token_stdin,
                    &token_file,
                    &token_env,
                    "Enter 256-bit Master Token (or Seal SK): ",
                )?;
                crypto::derive_session_wrap_key(&token)
                    .map_err(|e| format!("[ERROR] Invalid Master Token / Seal SK: {}", e))?
            };
            let database = match pg {
                Some(ref dsn) => db::Database::open_postgres(dsn)
                    .map_err(|e| format!("[ERROR] Failed to connect PostgreSQL: {}", e))?,
                None => db::Database::open(&db)
                    .map_err(|e| format!("[ERROR] Failed to open SQLite DB: {}", e))?,
            };
            let auth_engine = auth::AuthEngine::new_persistent(&wrap_key, database.clone())
                .map_err(|e| format!("[ERROR] Failed to unwrap DB session key: {}", e))?;
            drop(wrap_key);

            let crypto_cfg = db::DbCryptoConfig {
                mac_key: auth_engine.derive_db_mac_key(),
                enc_key: auth_engine.derive_db_enc_key(),
                audit_key: auth_engine.derive_audit_chain_key(),
                encrypt_rows: encrypt_db,
                allow_unsigned: true,
            };
            let database = database.with_crypto(crypto_cfg);
            let (rows_signed, rows_encrypted, audit_chained) = database
                .sign_db(encrypt_db)
                .map_err(|e| format!("[ERROR] DB signing failed: {}", e))?;
            if json_out {
                println!(
                    "{}",
                    serde_json::json!({
                        "ok": true,
                        "rows_signed": rows_signed,
                        "rows_encrypted": rows_encrypted,
                        "audit_chained": audit_chained,
                        "encrypted": encrypt_db,
                    })
                );
            } else if encrypt_db {
                println!(
                    "[OK] Signed {} record(s), encrypted {} record(s) (XChaCha20-Poly1305 + BLAKE3 row_mac), and chained {} audit row(s).",
                    rows_signed, rows_encrypted, audit_chained
                );
            } else {
                println!(
                    "[OK] Signed {} record(s) (keyed BLAKE3 row_mac) and chained {} audit row(s).",
                    rows_signed, audit_chained
                );
            }
        }
        Commands::VerifyDb {
            db,
            pg,
            decrypt_audit,
            token_stdin,
            token_file,
            token_env,
        } => {
            let wrap_key = {
                let token = read_secret_from_flags(
                    token_stdin,
                    &token_file,
                    &token_env,
                    "Enter 256-bit Master Token (or Seal SK): ",
                )?;
                crypto::derive_session_wrap_key(&token)
                    .map_err(|e| format!("[ERROR] Invalid Master Token / Seal SK: {}", e))?
            };
            let database = match pg {
                Some(ref dsn) => db::Database::open_postgres(dsn)
                    .map_err(|e| format!("[ERROR] Failed to connect PostgreSQL: {}", e))?,
                None => db::Database::open(&db)
                    .map_err(|e| format!("[ERROR] Failed to open SQLite DB: {}", e))?,
            };
            let auth_engine = auth::AuthEngine::new_persistent(&wrap_key, database.clone())
                .map_err(|e| format!("[ERROR] Failed to unwrap DB session key: {}", e))?;
            drop(wrap_key);

            let crypto_cfg = db::DbCryptoConfig {
                mac_key: auth_engine.derive_db_mac_key(),
                enc_key: auth_engine.derive_db_enc_key(),
                audit_key: auth_engine.derive_audit_chain_key(),
                encrypt_rows: true,
                allow_unsigned: false,
            };
            let database = database.with_crypto(crypto_cfg);
            let db::VerifyDbReport {
                records_ok,
                audits_ok,
                audit_rows,
            } = database
                .verify_db(decrypt_audit)
                .map_err(|e| format!("[ERROR] DB verification failed: {}", e))?;
            if json_out {
                let audits_json: Vec<_> = if decrypt_audit {
                    audit_rows
                        .into_iter()
                        .map(|(id, ts, actor, action, detail)| {
                            serde_json::json!({
                                "id": id,
                                "ts": ts,
                                "actor": actor,
                                "action": action,
                                "detail": detail,
                            })
                        })
                        .collect()
                } else {
                    Vec::new()
                };
                println!(
                    "{}",
                    serde_json::json!({
                        "ok": true,
                        "records_verified": records_ok,
                        "audit_verified": audits_ok,
                        "audit_entries": audits_json,
                    })
                );
            } else {
                println!(
                    "[OK] Verified {} record(s) (row_mac + ◈ENC1) and {} audit row(s) (chain_mac).",
                    records_ok, audits_ok
                );
                if decrypt_audit {
                    for (id, ts, actor, action, detail) in audit_rows {
                        println!("  [{}] ts={} actor={} action={} detail={}", id, ts, actor, action, detail);
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn daemon_child_args_strip_daemon_and_token_sources() {
        let out = build_daemon_child_args([
            "serve",
            "app.aiw",
            "--addr",
            "127.0.0.1:8093",
            "--daemon",
            "--log-file",
            "/tmp/srv.log",
            "--token-file=/etc/sk",
            "--token-env",
            "MY_TOK",
        ]);
        let strs: Vec<String> = out.iter().map(|s| s.to_string_lossy().into_owned()).collect();
        assert_eq!(
            strs,
            vec!["serve", "app.aiw", "--addr", "127.0.0.1:8093", "--token-stdin"]
        );
    }
}
