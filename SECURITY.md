# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in **AILanm** (cryptographic sealing, `◈VAULT1`, session/auth handling, SSRF guards, or runtime isolation), please report it privately via email:

- **Email:** `contact@mubassirlabs.com`

Please do **not** open a public GitHub issue for unpatched security vulnerabilities. Include reproduction steps or a minimal `.ail` / `◈IR1` proof-of-concept when possible.

## Security Model Highlights

- **Zero-Trust AI Compilation (`◈AIW2`):** AI agents can compile and blind-seal applications using only `ailanm_spk_...` (X25519 public key) without ever accessing the owner's `ailanm_ssk_...` secret key.
- **RAM-Only Unseal, Zeroize & OS Hardening:** `ailanm serve` decrypts `.aiw` artifacts in RAM, immediately zeroizes (`0x00`) the Master Token / Seal SK and `.aiw` file buffer before binding the HTTP/WS listener, disables core dumps / non-root `ptrace` (`PR_SET_DUMPABLE=0`), applies best-effort `mlockall` to keep secrets out of swap, zeroizes per-request `ExecCtx` heap buffers (`regs`, `params`, `SessionClaims`, cookies, response payloads, and non-matching DB rows) without intermediate `RegField` cloning, and enforces restrictive `0o600`/`0o700` Unix permissions on sealed `.aiw` artifacts, SQLite DBs (`-wal`/`-shm`), PID files, and uploads.
- **Zero-Knowledge Database Fields (`◈VAULT1`):** Sensitive DB fields are sealed on the server using only the offline X25519 public key (`ailanm_pk_...`).
- **Hardened Defaults:** Per-request CSP `nonce`, HSTS preload, `__Host-` `HttpOnly; Secure; SameSite=Lax` cookies, CSRF + Same-Origin validation, IP rate limiting, Argon2id password hashing, and SSRF IP/DNS pinning.

## Threat Model & Known Trade-Offs

- **Active RAM on a Rooted Host:** Encryption at rest (`◈AIW1`/`◈AIW2`, `◈VAULT1`) protects source code and database dumps on disk, in CI, and in backups. On a standard VPS, once `.aiw` is unsealed into RAM, a privileged `root` attacker with live memory access can inspect runtime structures (this is normal for all web runtimes). For active-RAM isolation against host/hypervisor compromise, run the same binary inside a **Confidential VM (AMD SEV-SNP / Intel TDX)**.
- **Blind Index (`⌘4B`) Determinism:** Keyed BLAKE3 blind indexes (`bi_...`) enable exact-match lookups without plaintext, so identical normalized inputs produce identical indexes (avoid using `⌘4B` alone on very low-entropy fields where frequency analysis matters).
- **Offline-Only `◈VAULT1` Recovery:** `ailanm_sk_...` is never stored on the server. Losing your Vault private key makes sealed `◈VAULT1` fields permanently unrecoverable.
- **External Bridges (`⌘70` / `bridges.json`):** Subprocesses clear environment variables and enforce a 30s timeout + 4 MB output cap, but are **not** OS-sandboxed for filesystem or network access. Only register trusted admin-controlled scripts, or wrap bridge commands with `bubblewrap` (`bwrap`) / an unprivileged OS user in production.

## Database Integrity, Encryption & Honest Threat Model

- **Keyed BLAKE3 Row MAC (`row_mac`, default ON):** Every record in `_ailanm_records` is signed with a domain-separated 256-bit key (`AILanm::DbRowMac::v1`) bound to `(table, id, canonical_json)`. Out-of-band DB edits, row swaps across tables/IDs, or forged inserts without the Master Token / Seal SK fail closed.
- **Optional Full-Row Encryption (`--encrypt-db`):** Encrypts `_ailanm_records.data` at rest using `XChaCha20-Poly1305` (`◈ENC1:`) with AAD `ailanm_enc1\0{table}\0{id}` and `_ailanm_audit.detail` with AAD `ailanm_audit1\0{ts}\0{action}` using domain-separated key `AILanm::DbRowEnc::v1` (fail-closed on encryption error). Protects against stolen DB files, snapshots, and read-only SQL exposure.
- **Audit Log Hash Chain (`_ailanm_audit.chain_mac`):** Keyed `BLAKE3` chain (`AILanm::AuditChain::v1`) linking each audit entry to the previous entry's MAC to detect silent deletion or rewriting of audit history.
- **Encrypted Multi-Node WS Bus (`◈WS1:`):** PostgreSQL `LISTEN/NOTIFY` broadcasts are encrypted with `XChaCha20-Poly1305` (`AILanm::WsBus::v1`).
- **Honest Threat-Model Boundary:** Keys for `row_mac`, `--encrypt-db`, sessions, and WS pub/sub live in RAM while `ailanm serve` is running (never written plaintext to disk; the Master Token / Seal SK itself is zeroized immediately after startup). An attacker with full live `root` memory-dump access to a running server process can extract active runtime keys; for fields that must remain unreadable even to a compromised live server, use `vault` (`◈VAULT1` X25519 asymmetric sealing with an offline private key).
