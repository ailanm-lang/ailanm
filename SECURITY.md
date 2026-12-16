# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in **AILanm** (cryptographic sealing, `◈VAULT1`, session/auth handling, SSRF guards, or runtime isolation), please report it privately via email:

- **Email:** `contact@mubassirlabs.com`

Please do **not** open a public GitHub issue for unpatched security vulnerabilities. Include reproduction steps or a minimal `◈IR1` proof-of-concept when possible.

## Security Model Highlights

- **Zero-Trust AI Compilation (`◈AIW2`):** AI agents can compile and blind-seal applications using only `ailanm_spk_...` (X25519 public key) without ever accessing the owner's `ailanm_ssk_...` secret key.
- **RAM-Only Unseal & Zeroize:** `ailanm serve` decrypts `.aiw` artifacts in RAM and immediately zeroizes (`0x00`) the Master Token / Seal SK before binding the HTTP/WS listener.
- **Zero-Knowledge Database Fields (`◈VAULT1`):** Sensitive DB fields are sealed on the server using only the offline X25519 public key (`ailanm_pk_...`).
- **Hardened Defaults:** Per-request CSP `nonce`, HSTS preload, `__Host-` `HttpOnly; Secure; SameSite=Lax` cookies, CSRF + Same-Origin validation, IP rate limiting, Argon2id password hashing, and SSRF IP/DNS pinning.
