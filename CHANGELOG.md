# Changelog

All notable changes to **AILanm** are documented in this file.

## [v0.3.2] — 2026-12-19

### Zero-Clone `RegField` / Cookie Zeroization, `verify-db` CLI & `0o600` `.aiw` Outputs
- **Zero-Clone `Expr::RegField` & Intermediate `Value` Zeroization (`src/runtime.rs`, `src/db.rs`):**
  - Rewrote `Expr::RegField` traversal to walk `&Value` by reference rather than cloning parent arrays/objects at every path segment, eliminating leftover `$argon2id$` / `◈VAULT1:` / `bi_` heap clones after login and query expressions.
  - Zeroized temporary `Value`s in `hash.argon2id` (`⌘40`), `hash.verify` (`⌘41`), `Stmt::Assign` / `Stmt::ForEach` register overwrites, and non-matching / paginated-out rows in `Database::select`.
- **Cookie Map Zeroization (`src/runtime.rs`):** Zeroized parsed cookie map values in HTTP and WebSocket handlers immediately after extracting the session cookie.
- **`ailanm verify-db` Subcommand (`src/main.rs`, `src/db.rs`):** Added `ailanm verify-db --db <PATH> [--pg <DSN>] [--decrypt-audit]` to verify `_ailanm_records.row_mac`, `◈ENC1:` decryption, and `_ailanm_audit.chain_mac` integrity (and optionally decrypt `_ailanm_audit.detail` entries).
- **Restrictive `0o600` `.aiw` Output Modes (`src/main.rs`):** Enforced `0o600` Unix file permissions when writing sealed `.aiw` artifacts in `ailanm seal` and `ailanm rekey`.

## [v0.3.1] — 2026-12-19

### Ephemeral Memory Hygiene, Encrypted Audit Details & Restrictive File Modes
- **Per-Request Heap Zeroization (`src/runtime.rs`, `src/auth.rs`, `src/db.rs`):**
  - Implemented `Drop` on `ExecCtx` to zeroize (`0x00`) request `params`, `req_headers`, `regs` (including decrypted DB query rows and `pass_hash` strings), session fields, template/HTML/JSON response buffers, and `fn_return` immediately after each HTTP/WS handler completes.
  - Derived `Zeroize` + `ZeroizeOnDrop` on `SessionClaims` and wrapped intermediate `issue_session_with_jti` / `verify_session` / `hash_password` / `decrypt_row_envelope` buffers in `Zeroizing`.
- **Startup `.aiw` Buffer Cleanup (`src/main.rs`):** Wrapped `.aiw` file reads in `Zeroizing<String>` and dropped them immediately after `unseal_aiw_auto` completes.
- **Encrypted `_ailanm_audit` Details (`src/db.rs`):** When `--encrypt-db` is active, `log_audit` and `sign_db(true)` now encrypt `_ailanm_audit.detail` with `XChaCha20-Poly1305` (`◈ENC1:`, AAD `ailanm_audit1\0<ts>\0<action>`) before computing `chain_mac`.
- **Restrictive Unix File Modes (`src/db.rs`, `src/runtime.rs`):** Enforced `0o600` permissions on opened SQLite DB files (and `-wal`/`-shm` sidecars), temp/handover PID files, and uploaded files (`0o700` on `uploads` directory).

## [v0.3.0] — 2026-12-18

### Zero-Trust Database Security, Multi-File `.ail` Modules, Atomic `tx` & Multi-Node WebSockets
- **Full DB Row Integrity (`row_mac`) & Optional Full-Row Encryption (`--encrypt-db`) (`src/auth.rs`, `src/db.rs`, `src/main.rs`):**
  - Derived 4 domain-separated 256-bit keys via keyed `BLAKE3` (`AILanm::DbRowMac::v1`, `AILanm::DbRowEnc::v1`, `AILanm::AuditChain::v1`, `AILanm::WsBus::v1`) from the persistent wrapped `session_key_v1`.
  - Enabled fail-closed keyed `BLAKE3` `row_mac` verification on `_ailanm_records` by default during `ailanm serve`: any out-of-band SQLite/PostgreSQL modification (e.g., changing `role`, `price`, `plan`, or forging rows without the Master Token / Seal SK) is rejected immediately on read.
  - Added `--encrypt-db` to encrypt every DB row payload at rest with `XChaCha20-Poly1305` (`◈ENC1:` with `table || id` AAD) so raw DB dumps expose zero readable data without the token, plus tamper-evident keyed `chain_mac` hash chaining on `_ailanm_audit`.
  - Added `ailanm sign-db [--db | --pg] [--encrypt-db]` to migrate existing v0.2.0 databases (and `--allow-unsigned-db` for staged rollouts).
- **Multi-File `.ail` Modules & Encrypted Path Recovery (`src/ir.rs`, `src/ail.rs`, `src/main.rs`):**
  - Added top-level `import "relative/file.ail"` with strict compile-time `[E004]` blocking of path traversal (`..`, leading `/`, backslashes, drive prefixes), symlink escapes outside the project root, circular imports, depth > 16, and > 64 files.
  - Preserved relative `source_module` paths inside the encrypted `ShuffledBuild` (opt out with `ailanm seal --strip-paths`) and added `ailanm unseal -i app.aiw --ail --out-dir <DIR>` to safely reconstruct the exact multi-file `.ail` folder tree.
- **Structured Atomic Database Transactions (`tx { ... }` / `⌘58`) (`src/ir.rs`, `src/ail.rs`, `src/db.rs`, `src/runtime.rs`):**
  - Added structured `tx { ... }` blocks (`⌘58{...}` in `◈IR1`) wrapping parameterized DB operations inside SQLite `BEGIN IMMEDIATE` (with nested `SAVEPOINT` support) or PostgreSQL `BEGIN ... COMMIT`, with automatic RAII `ROLLBACK` on any runtime error or `HttpStatus >= 400` (`deny`). Zero raw SQL surface.
- **Encrypted Multi-Node WebSocket Pub/Sub (`src/db.rs`, `src/runtime.rs`):**
  - Added zero-Redis multi-node WebSocket broadcasting over PostgreSQL `LISTEN/NOTIFY` (`ailanm_ws_v1`) with `XChaCha20-Poly1305` (`◈WS1:`) encrypted payloads, origin `node_id` deduplication, and zero overhead on SQLite.
- **Zero New Dependencies & Zero `unsafe`:** Implemented entirely using existing crates in `Cargo.toml`.

## [v0.2.0] — 2026-12-18

### Human-Readable `.ail` Frontend & Compile-Time Zero-Trust Enforcement
- **`.ail` Compiler & Decompiler (`src/ail.rs`):** Added a zero-dependency, zero-`unsafe` human-readable `.ail` language frontend that compiles cleanly to canonical `◈IR1` (`AppProgram`) and decompiles back via `program_to_ail` while keeping production artifacts 100% encrypted (`◈AIW2` Braille).
- **Compile-Time Security & Privacy Guarantees (`src/ail.rs`):** Enforces mandatory trust zones (`[E201]` — auto-wrapping `zone member`/`admin`/`role(...)` in fail-closed `401`/`403` guards), anti-leak taint checks (`[E104]` — blocking `sealed`/`ephemeral` variables from `emit`/`json`/`text`/`audit`/`raw`/`ws.*`), secret hashing enforcement (`[E305]` — requiring `hash.argon2id(...)` for `secret` vault fields), and automatic `◈VAULT1` (`⌘4F`) + blind-index (`⌘4B`) wrapping on `vault` table inserts.
- **CLI Integration (`src/main.rs`, `src/ir.rs`):** Added `ailanm compile` (with `--ail` for `◈IR1` → `.ail` conversion), `ailanm spec --ail`, and `ailanm unseal --ail`, and upgraded `check`, `test`, and `seal` to auto-detect both `.ail` and `◈IR1` seamlessly.
- **Documentation (`docs/AIL_LANGUAGE.md`, `README.md`, `docs/ARCHITECTURE.md`, `docs/AI_REFERENCE.md`, `AI_SKILL.md`):** Added complete `.ail` language guide and updated all docs, specs, and `-h` help text.

## [v0.1.8] — 2026-12-18

### Performance, Concurrency & Docs
- **Sharded Rate Limiter (`src/auth.rs`):** Replaced the single global `Mutex<HashMap>` rate limiter with a 16-shard FNV-1a sharded map to reduce lock contention under concurrent traffic while preserving the global 25,000-bucket cap and oldest-half eviction.
- **Concurrent SQLite WAL Read Pool & Configurable `PgPool` (`src/db.rs`):** Added a bounded read-only SQLite WAL connection pool (`AILANM_SQLITE_READ_POOL_MAX`, default `8`, `PRAGMA query_only=ON`) for parallel `select`, `count`, `kv_get`, and `is_jti_revoked` queries, and increased default PostgreSQL `PgPool` size to `32` (configurable `4..=256` via `AILANM_PG_POOL_MAX`).
- **Concurrency-Gated & Pooled NDJSON Bridges (`src/bridge.rs`):** Added a global concurrency semaphore (`AILANM_BRIDGE_MAX_CONCURRENT`, default `16`), adaptive wait backoff for one-shot commands, and optional persistent NDJSON worker pools in `bridges.json` (`{"cmd": [...], "pool": 4, "max_requests": 100}`) with automatic worker recycling on `max_requests`/error/timeout.
- **Zero-BREACH Pre-Compressed & Immutable `/assets/` (`src/runtime.rs`):** Added canonicalized `.br`/`.gz` sidecar serving with `Content-Encoding` + `Vary: Accept-Encoding` for public `/assets/` only (never `/uploads/` or dynamic HTML) and `Cache-Control: public, max-age=31536000, immutable` for versioned/hashed filenames.
- **CLI `-h` & Documentation (`src/main.rs`, `README.md`, `docs/DEPLOYMENT.md`, `docs/ARCHITECTURE.md`, `docs/AI_REFERENCE.md`):** Updated `ailanm serve -h` help text with tuning env vars and pooled bridge syntax, documented all concurrency/caching options across guides, and bumped crate version to `0.1.8`.

## [v0.1.7] — 2026-12-17

### Security, Reliability & Audit Hardening
- **WebSocket Session Enforcement (`src/runtime.rs`):** Routes referencing `#1`/`#2` now require an authenticated session at upgrade time (`401 Unauthorized`), re-verify session revocation on incoming messages and before forwarding broadcasts, enforce path-parameter precedence over client JSON, and cap/rate-limit binary frames.
- **CSRF, Origin & SSRF Hardening (`src/runtime.rs`):** Enforced `https://` Origin/Referer scheme matching on HTTPS endpoints, treated `text/plain` POSTs as CSRF-protected simple requests, added IPv6 special-range SSRF blocks (`::/96`, `::ffff:0:0:0/96`, `2002::/16`, `2001::/32`, `2001:db8::/32`), added outbound host SSRF validation to `⌘72` SMTP relays, and sandboxed `⌘94` raw HTML/SVG/XHTML responses.
- **Auth & Crypto Hardening (`src/auth.rs`, `src/crypto.rs`, `src/db.rs`):** Added monotonic millisecond timestamps to eliminate same-ms session revocation races, bound `session_key_v1` AEAD AAD with legacy fallback, enforced fail-closed clock checks (`now <= 0`), capped in-memory `revoked_jtis` when DB-backed, fixed per-bucket rate-limiter eviction windows, normalized OTP target case consistently, and invalidated prior unused password reset tokens on re-issue.
- **IR Parser & Runtime Correctness (`src/ir.rs`, `src/runtime.rs`, `src/db.rs`, `src/bridge.rs`):** Fixed `strip_call` balanced-parenthesis matching and `⌘2A` `;`/`,` field splitting, refilled `blake3::OutputReader` XOF buffer in `generate_build_permutation`, enforced `$0..$99` register bounds and `⌘2B`/`⌘2C`/`⌘26`/`⌘2D` argument validation, added `eval_expr` argument bounds checks and exact `i64` comparisons, fixed `ArrayPush` in-place mutation and `ForEach` iteration caps, prevented silent bridge JSON truncation, fixed `valid_ident` + quoted SQLite JSON paths + exact `matches_filter` scalar equality, and moved multipart/file-download disk I/O into `spawn_blocking` with orphan upload cleanup and `64 MB` full-read caps.
- **CLI, Daemon, Pool & Installer (`src/main.rs`, `src/db.rs`, `src/runtime.rs`, `install.ps1`):** Added `0o600` daemon log permissions, seek-based log tailing with 5s readiness warning and `--json` support, PID-unique temp files and DB rewrap rollback in `ailanm rekey`, `--json` error formatting, `IpAddr` validation on proxy IP headers, HTTPS-gated HSTS, normalized WS hub paths, `10s` `PgPool` checkout timeout with lazy idle health checks, expanded forbidden `⌘34` headers, and exact PATH entry matching in `install.ps1`.

## [v0.1.6] — 2026-12-17

### Features & UX
- **Native `--daemon` (`-d`) & `--log-file` (`src/main.rs`):** `ailanm serve --daemon` prompts once for the Master Token / Seal SK in the foreground, verifies it immediately, spawns a detached background server via `--token-stdin`, waits for the listener to bind, and exits cleanly—eliminating complex shell `read`/`setsid` one-liners while keeping **zero secrets on disk**.
- **CLI Help & Docs (`src/main.rs`, `README.md`, `docs/DEPLOYMENT.md`):** Updated `ailanm serve --help` with `--daemon` examples and explicit disk/env trade-off notes on `--token-file`/`--token-env`, and made `--daemon` the primary Zero-Disk-Secret deployment method in `docs/DEPLOYMENT.md`.

## [v0.1.5] — 2026-12-17

### Security
- **Zero-Residue Stdin Secret Reading (`src/main.rs`):** Replaced `std::io::stdin().read_line()` with unbuffered `rustix::io::read()` into a `Zeroizing` buffer on Linux (`read_stdin_line_zeroized`) and in-place trimming, preventing `std::io::stdin`'s internal 8 KB `BufReader` from retaining a copy of `--token-stdin` secrets in RAM after unsealing. Verified on live Linux VPS via `/proc/<pid>/mem` (`0` key matches, `VmLck` active).
- **Installer Root/Non-Root Auto-Detection (`install.sh`):** Automatically installs to `/usr/local/bin` when run as `root` (`id -u = 0`) and `~/.local/bin` for non-root users (overridable via `AILANM_INSTALL_DIR`).

## [v0.1.4] — 2026-12-17

### Security & Hardening
- **OS-Level Process Memory Hardening (`src/runtime.rs`):** `ailanm serve` now calls `harden_process_memory()` before starting the runtime, setting `PR_SET_DUMPABLE=0` on Linux (blocks core dumps and non-root `ptrace`) and best-effort `mlockall(MCL_CURRENT | MCL_FUTURE)` on Unix (keeps unsealed runtime memory out of swap) using safe `rustix` bindings (zero `unsafe` Rust).
- **Threat Model & Server Security Tiers (`README.md`, `SECURITY.md`, `docs/DEPLOYMENT.md`):** Clarified at-rest vs. active-RAM guarantees on standard VPSes vs. Confidential VMs (`AMD SEV-SNP` / `Intel TDX`), documented `⌘4B` blind-index determinism, offline `◈VAULT1` key recovery trade-offs, and `⌘70` `bridges.json` sandboxing guidance (`bwrap` / unprivileged user).

### Testing & Packaging
- **End-to-End HTTP Integration Test (`src/runtime.rs`):** Added `e2e_http_auth_csrf_cookie_vault_and_ratelimit` exercising the full `axum` router, security headers/CSP nonce, CSRF enforcement, `HttpOnly` session cookies, `◈VAULT1` SQLite roundtrip, session revocation on logout, and `429` rate limiting.
- **Parser & Crypto Robustness Tests (`src/ir.rs`, `src/crypto.rs`):** Added deterministic malformed-input fuzzing tests (`fuzz_malformed_ir1_inputs_never_panic`, `fuzz_malformed_crypto_inputs_never_panic`) verifying zero panics on truncated/corrupted inputs.
- **Crate & Binary Metadata (`Cargo.toml`, `src/main.rs`):** Added `repository = "https://github.com/ailanm-lang/ailanm"` to `Cargo.toml` and `ailanm --help`, and bumped version to `0.1.4`.

## [v0.1.3] — 2026-12-17

### Security & Reliability
- **Per-Session CSRF Binding (`src/runtime.rs`, `src/auth.rs`):** CSRF tokens for authenticated users are now bound to the session `jti` (unique token ID) rather than only `sub`, isolating CSRF tokens per login session. `Stmt::SetSession` and `Stmt::ClearSession` also sync `session_jti`, `session_user`, and `session_role` immediately within `ExecCtx` so same-response forms always emit matching CSRF tokens.
- **GitHub Actions Node 24 Compatibility (`.github/workflows/`):** Upgraded `actions/checkout` (`v7`), `actions/upload-artifact` (`v7`), `actions/download-artifact` (`v8`), and `softprops/action-gh-release` (`v3`) to eliminate Node.js 20 deprecation warnings.
- **Non-Linux PID Handover Guard (`src/runtime.rs`):** On Unix systems without `/proc`, `handover_pid_file` now checks `ps -p <pid> -o comm=` before sending `SIGTERM`, preventing accidental signals to recycled PIDs.
- **CI Security Audit (`.github/workflows/ci.yml`):** Added `cargo audit` job (via `taiki-e/install-action@v2`, ignoring `RUSTSEC-2026-0620` as `x25519-dalek` x-only multiplication is unaffected) to monitor dependency advisories on every push/PR.
- **SQLite CVE Fix (`Cargo.toml`, `Cargo.lock`):** Upgraded `rusqlite` to `0.41.1` (`libsqlite3-sys 0.39.1`, bundling patched SQLite `3.54.1`) to resolve `RUSTSEC-2026-0459` (`CVE-2026-119375`).
- **Crate Version:** Bumped `Cargo.toml` to `0.1.3`.

## [v0.1.2] — 2026-12-17

### Security & Cryptography Hardening (Breaking Wire/Schema Update)
- **KDF Public-Key Binding & AEAD AAD (`src/crypto.rs`):**
  - `◈AIW2` and `◈VAULT1` now bind `shared || eph_pk || owner_pk` into the `BLAKE3` KDF and pass `magic || eph_pk` as `XChaCha20-Poly1305` AAD.
  - `◈AIW1` now binds `◈AIW1` as AEAD AAD.
- **Constant-Time Comparisons (`src/auth.rs`):** Replaced hand-rolled byte comparison with `subtle::ConstantTimeEq`.
- **Keyed BLAKE3 OTP Hashing (`src/auth.rs`, `src/db.rs`, `src/runtime.rs`):** 6-digit OTPs (`⌘47` / `⌘48`) now store server-keyed `blake3::keyed_hash` MACs instead of plain hashes, preventing offline brute-force against DB/WAL snapshots.
- **Session-Bound CSRF (`src/auth.rs`, `src/runtime.rs`):** Signed CSRF tokens are now scoped to the authenticated session identity (`sub`), with a separate `anon` scope for unauthenticated forms.
- **Proxy IP Hardening (`src/runtime.rs`):** `client_ip()` now takes the rightmost non-empty `X-Forwarded-For` entry when trusting proxies to prevent client-header rate-limit spoofing, and `ws_hubs` mutex access recovers cleanly if poisoned.

### Performance & Database
- **PostgreSQL `JSONB` + GIN Index (`src/db.rs`):** Migrated `_ailanm_records.data` from `TEXT` to `JSONB` with `idx_ailanm_data_gin` and SQL query pushdown (`@>`).
- **SQLite & Postgres Query Pushdown (`src/db.rs`):** `select`, `update`, and `delete` now push `id`, `created_at`, and string field filters down to SQL inside explicit transactions (`BEGIN IMMEDIATE` / `FOR UPDATE`).

### Documentation & Tooling
- Synced `Cargo.toml` / CLI version (`0.1.2`) and `docs/ARCHITECTURE.md`.
- Redesigned `README.md` with a visual `◈IR1` -> `◈AIW2` flow, 60-second tryout, and reverse-proxy compatibility notes.

> **Upgrade Note:** Due to the `◈AIW1`/`◈AIW2`/`◈VAULT1` AAD/KDF upgrade and Postgres `JSONB` schema change, re-seal `.aiw` artifacts with `v0.1.2` and initialize/migrate any pre-`v0.1.2` PostgreSQL `_ailanm_records` tables.

---

## [v0.1.1] — 2026-12-16

- Dual-licensed under **MIT OR Apache-2.0**.
- Added static `linux-musl` (`x86_64`, `aarch64`) release binaries and automated `SHA256SUMS.txt` verification in `install.sh` / `install.ps1`.
- Cross-platform CI (`ubuntu-latest`, `macos-15-intel`, `windows-latest`).

---

## [v0.1.0] — 2026-12-15

- Initial public release of the **AILanm** symbolic web language (`◈IR1`), Braille cryptographic sealer (`◈AIW1` / `◈AIW2`), offline-only database vault (`◈VAULT1`), and zero-downtime `SO_REUSEPORT` Rust runtime.
