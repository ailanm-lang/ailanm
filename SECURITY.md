# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in **AILanm** (cryptographic sealing, `◈VAULT1`, session/auth handling, SSRF guards, or runtime isolation), please report it privately via email:

- **Email:** `contact@mubassirlabs.com`

Please do **not** open a public GitHub issue for unpatched security vulnerabilities. Include reproduction steps or a minimal `.ail` / `◈IR1` proof-of-concept when possible.

## Security Model Highlights

- **Zero-Trust AI Compilation (`◈AIW2`):** AI agents can compile and blind-seal applications using only `ailanm_spk_...` (X25519 public key) without ever accessing the owner's `ailanm_ssk_...` secret key.
- **RAM-Only Unseal, Zeroize & OS Hardening:** `ailanm serve` decrypts `.aiw` artifacts in RAM, immediately zeroizes (`0x00`) the Master Token / Seal SK before binding the HTTP/WS listener, disables core dumps / non-root `ptrace` (`PR_SET_DUMPABLE=0`), and applies best-effort `mlockall` to keep secrets out of swap.
- **Zero-Knowledge Database Fields (`◈VAULT1`):** Sensitive DB fields are sealed on the server using only the offline X25519 public key (`ailanm_pk_...`).
- **Hardened Defaults:** Per-request CSP `nonce`, HSTS preload, `__Host-` `HttpOnly; Secure; SameSite=Lax` cookies, CSRF + Same-Origin validation, IP rate limiting, Argon2id password hashing, and SSRF IP/DNS pinning.

## Threat Model & Known Trade-Offs

- **Active RAM on a Rooted Host:** Encryption at rest (`◈AIW1`/`◈AIW2`, `◈VAULT1`) protects source code and database dumps on disk, in CI, and in backups. On a standard VPS, once `.aiw` is unsealed into RAM, a privileged `root` attacker with live memory access can inspect runtime structures (this is normal for all web runtimes). For active-RAM isolation against host/hypervisor compromise, run the same binary inside a **Confidential VM (AMD SEV-SNP / Intel TDX)**.
- **Blind Index (`⌘4B`) Determinism:** Keyed BLAKE3 blind indexes (`bi_...`) enable exact-match lookups without plaintext, so identical normalized inputs produce identical indexes (avoid using `⌘4B` alone on very low-entropy fields where frequency analysis matters).
- **Offline-Only `◈VAULT1` Recovery:** `ailanm_sk_...` is never stored on the server. Losing your Vault private key makes sealed `◈VAULT1` fields permanently unrecoverable.
- **External Bridges (`⌘70` / `bridges.json`):** Subprocesses clear environment variables and enforce a 30s timeout + 4 MB output cap, but are **not** OS-sandboxed for filesystem or network access. Only register trusted admin-controlled scripts, or wrap bridge commands with `bubblewrap` (`bwrap`) / an unprivileged OS user in production.
