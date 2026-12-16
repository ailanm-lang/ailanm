<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/ailanm-lockup-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/ailanm-lockup-light.svg">
  <img alt="AILanm" src="assets/ailanm-lockup-dark.svg" width="300">
</picture>

<h3>The AI-Native Encrypted Web Language &amp; Zero-Trust Rust Runtime</h3>

<p>
  <strong>Write in symbolic opcodes. Blind-seal without secrets. Unseal in RAM. Zeroize before serving.</strong>
</p>

<p>
  <a href="https://github.com/ailanm-lang/ailanm/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/ailanm-lang/ailanm/ci.yml?branch=main&style=flat-square&label=CI&color=10B981" alt="CI"></a>
  <a href="https://github.com/ailanm-lang/ailanm/releases/latest"><img src="https://img.shields.io/github/v/release/ailanm-lang/ailanm?style=flat-square&label=Release&color=38BDF8" alt="Latest Release"></a>
  <a href="LICENSE-MIT"><img src="https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-F59E0B?style=flat-square" alt="License: MIT OR Apache-2.0"></a>
  <a href="https://ailanm.181883.xyz"><img src="https://img.shields.io/badge/Live%20Demo-ailanm.181883.xyz-10B981?style=flat-square" alt="Live Demo"></a>
</p>

</div>

---

## The Problem AILanm Solves

Traditional web frameworks were designed for humans writing verbose boilerplate — and they force you to share `.env` secrets, plaintext source code, and database keys across CI runners, servers, and AI coding agents.

**AILanm** flips the model:
1. **Built for AI Velocity (`◈IR1`):** Compact numeric/symbolic opcodes (`⌘01`–`⌘94`) with `hex:`/`b64:`/`bin:` literals — zero English keywords, zero syntax ambiguity, single-command `check` and dry-run `test`.
2. **Zero-Trust Compilation (`◈AIW2`):** Your AI agent or CI pipeline seals production builds using **only your public key (`ailanm_spk_...`)**. It can build and package apps endlessly without ever seeing your `ailanm_ssk_...` secret key.
3. **Zero-Leak Runtime:** `ailanm serve` unseals the Braille artifact into RAM, **immediately zeroizes (`0x00`) the secret key**, encrypts sensitive DB columns offline-only (`◈VAULT1`), and handles rolling updates with **`SO_REUSEPORT` zero-downtime handover**.

```text
  ◈IR1 Source  ──▶  Fisher-Yates Shuffle (256-bit salt)  ──▶  AONT (BLAKE3) + XChaCha20-Poly1305
                                                                           │
  Offline ssk  ──▶  RAM-Only Unseal + 0x00 Zeroize  ◀──  app.aiw (◈AIW2 Braille)
       │
       └──▶  HTTP + WebSocket + SSE + SQLite WAL / Postgres (rustls PgPool) + ◈VAULT1
```

---

## Installation

Installers fetch the **latest stable release** by default and verify `SHA256SUMS.txt` automatically.

### Linux & macOS
```sh
curl -fsSL https://raw.githubusercontent.com/ailanm-lang/ailanm/main/install.sh | sh
```

### Windows (PowerShell)
```powershell
irm https://raw.githubusercontent.com/ailanm-lang/ailanm/main/install.ps1 | iex
```

### Cargo (From Source)
```sh
cargo install --git https://github.com/ailanm-lang/ailanm --locked
```

> **Version Pinning & Pre-Releases:** Set `AILANM_VERSION=v0.1.0` before running `install.sh` or `install.ps1`. Pre-release tags (`v0.x.y-rc.1`) are never installed unless explicitly requested.

---

## Why AILanm Stands Apart

| Capability | Traditional Web Stack | AILanm Enterprise |
| :--- | :--- | :--- |
| **Source & Bytecode** | Plaintext on disk | `◈IR1` + per-build Fisher-Yates shuffled opcodes |
| **Artifact Protection** | None / `.env` secrets | **AONT (`BLAKE3`) + `XChaCha20-Poly1305`** (`◈AIW1` / `◈AIW2`) |
| **AI / CI Secret Exposure** | Needs deploy secrets | **Blind-Seal (`ailanm_spk_...`)** — AI never sees secret keys |
| **Runtime Key Hygiene** | Keys live in `process.env` | **RAM-only unseal + immediate `0x00` zeroize** before `bind()` |
| **Database PII** | Readable if DB is dumped | **`◈VAULT1`** (`X25519` offline-only decrypt) + `⌘4B` blind index |
| **Zero-Downtime Updates** | Requires PM2/Docker/Nginx tricks | **Built-in `SO_REUSEPORT` + PID handover** (zero `502`, zero logouts) |
| **Security Defaults** | Opt-in middleware | **ON by default:** CSP `nonce`, HSTS, CSRF, Same-Origin, Argon2id, SSRF pin |

---

## 60-Second Quick Start

```bash
# 1. Generate offline 256-bit Master Token & X25519 Vault Keypair (shown once — store offline!)
ailanm init

# 2. Generate Asymmetric Seal Keypair (◈AIW2) — share ONLY ailanm_spk_... with AI / CI
ailanm seal-keypair

# 3. Hand the built-in opcode spec to any AI coding agent
ailanm spec

# 4. Validate, dry-run test all GET routes, and blind-seal ◈IR1 -> app.aiw
ailanm check -i app.ir1
ailanm test -i app.ir1
ailanm seal -i app.ir1 --seal-pk ailanm_spk_... -o app.aiw

# 5. Boot production server (prompts once for Seal SK / Master Token, then zeroizes)
ailanm serve app.aiw --addr 127.0.0.1:8080 --db data.db --assets ./assets --uploads ./uploads
```

### Zero-Downtime Key Rotation & Offline Decryption
```bash
# Decrypt ◈VAULT1 fields offline with your Vault Private Key
ailanm vault-open --data "◈VAULT1:..."

# Rotate Master Token / Seal Keypair seamlessly without logging out active users
ailanm rekey -i app.aiw -o app_new.aiw --db data.db

# Re-encrypt all live DB ◈VAULT1 fields from old Vault SK to a new Vault PK
ailanm rekey-vault --db data.db --new-pk ailanm_pk_...
```

---

## Core Capabilities

- **Full-Stack Web & APIs:** `GET`, `POST`, `PUT`, `DELETE`, `PATCH`, reusable functions (`⌘18`), `If/Else`, `ForEach`, `WhileLoop`, Int + Float math, JSON parsing/serialization, and SEO/GEO `<head>` injection (`⌘2M` + `⌘94`).
- **Realtime & Background Jobs:** Room-isolated WebSockets (`⌘15` with `64 KB` cap, `60 msgs / 10s` limit, `60s` idle ping), Server-Sent Events (`⌘91`), and periodic Cron jobs (`⌘19`).
- **Storage & Media:** SQLite WAL (with `BEGIN IMMEDIATE` transactions) or PostgreSQL (`rustls` TLS + 16-conn `PgPool`), static `/assets/` & `/uploads/` with `ETag` (`304`) and `206 Range` streaming, and secure downloads (`⌘29`).
- **Interop & Comms:** Outbound HTTPS (`⌘71` with IP/DNS SSRF pinning), native TLS SMTP (`⌘72`), 6-digit OTP (`⌘47`/`⌘48`), HMAC-SHA256 webhook verification (`⌘49`), and sandboxed Python/Node/Go bridges (`⌘70`).

---

## Documentation

| Guide | Purpose |
| :--- | :--- |
| **[AI & Developer Reference](docs/AI_REFERENCE.md)** | Complete `◈IR1` opcode dictionary, runtime flags, and security details |
| **[AI Authoring Skill](AI_SKILL.md)** | Drop-in system instructions for AI coding agents |
| **[Architecture & Cryptography](docs/ARCHITECTURE.md)** | Zero-trust pipeline, AONT, `◈AIW2`, `◈VAULT1`, and `SO_REUSEPORT` internals |
| **[Production Deployment Guide](docs/DEPLOYMENT.md)** | Systemd `LoadCredential`, Nginx reverse proxy, Postgres TLS, and key rotation |
| **[Security Policy](SECURITY.md)** | Vulnerability reporting and cryptographic guarantees |
| **[Contributing](CONTRIBUTING.md)** | Local dev setup, clippy/test rules, and PR checklist |

---

## License

Dual-licensed under either of:

- **MIT License** ([LICENSE-MIT](LICENSE-MIT))
- **Apache License, Version 2.0** ([LICENSE-APACHE](LICENSE-APACHE))

at your option.
