<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/ailanm-lockup-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/ailanm-lockup-light.svg">
  <img alt="AILanm" src="assets/ailanm-lockup-dark.svg" width="320">
</picture>

<h3>The AI-Native Encrypted Web Language &amp; Zero-Trust Rust Runtime</h3>

<p>
  <strong>What if your AI agent could build and package your entire production backend without ever seeing a secret —<br>
  and your source code, credentials, and user PII stayed encrypted at rest across disks, repos, CI, and database backups?</strong>
</p>

<p>
  <a href="https://github.com/ailanm-lang/ailanm/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/ailanm-lang/ailanm/ci.yml?branch=main&style=flat&logo=githubactions&logoColor=white&label=CI&labelColor=1E293B&color=10B981" alt="CI"></a>&nbsp;
  <a href="https://github.com/ailanm-lang/ailanm/releases/latest"><img src="https://img.shields.io/github/v/release/ailanm-lang/ailanm?style=flat&logo=rust&logoColor=white&label=Release&labelColor=1E293B&color=0EA5E9" alt="Latest Release"></a>&nbsp;
  <a href="LICENSE-MIT"><img src="https://img.shields.io/badge/License-MIT%20%7C%20Apache--2.0-D97706?style=flat&logo=opensourceinitiative&logoColor=white&labelColor=1E293B" alt="License: MIT OR Apache-2.0"></a>&nbsp;
  <a href="https://ailanm.181883.xyz"><img src="https://img.shields.io/badge/Live%20Demo-ailanm.181883.xyz-059669?style=flat&logo=cloudflare&logoColor=white&labelColor=1E293B" alt="Live Demo"></a>
</p>

<p>
  <a href="#try-it-in-60-seconds"><strong>60-Second Quick Start</strong></a> ·
  <a href="#see-it-in-action">See It in Action</a> ·
  <a href="#why-ailanm-is-different">Why AILanm</a> ·
  <a href="#core-capabilities">Capabilities</a> ·
  <a href="#documentation">Docs</a>
</p>

<sub>Human-readable <code>.ail</code> &amp; AI-exact <code>◈IR1</code> → Encrypted <code>◈AIW2</code> · Zero <code>unsafe</code> Rust · Single static binary · Memory zeroized (<code>0x00</code>) before <code>bind()</code> · Works standalone or behind Nginx, Caddy, Traefik &amp; Cloudflare Tunnel</sub>

</div>

---

## Why AILanm Exists

Every modern web stack forces an uncomfortable trade-off:
- Handing `.env` files, API keys, and plaintext source code to **AI coding agents, CI runners, and cloud servers**.
- Knowing that if a server or database backup is ever breached, **your source code and user PII are sitting there in plaintext**.

**AILanm flips the entire security model upside down:**

1. **Human-Readable `.ail` & Machine-Exact `◈IR1`:** Human engineering teams and AI agents can author clean, modular `.ail` projects (`import "routes/admin.ail"`) with **compile-time security enforcement** (mandatory trust `zone`s, traversal/symlink-safe imports, auto-`◈VAULT1` PII sealing, `ephemeral` anti-leak checks, and `secret` Argon2id enforcement) — or emit `◈IR1` opcodes directly (`⌘01`–`⌘94`).
2. **Blind-Seal Without Secrets (`◈AIW2`):** Give your AI agent or CI pipeline **only a public key (`ailanm_spk_...`)**. It can compile, shuffle opcodes, and seal production builds endlessly — without ever being able to unseal them.
3. **Zero-Leak Runtime & Tamper-Proof Database:** `ailanm serve` unseals the Braille artifact into RAM, **immediately overwrites (`0x00`) the secret key before opening a socket**, authenticates every DB row with keyed `BLAKE3` (`row_mac`, default ON) plus optional full-row `XChaCha20-Poly1305` encryption (`--encrypt-db`) and offline-only `◈VAULT1` PII, and rolls out updates with **zero `502`s and zero user logouts**.

---

## See It in Action

Human teams or AI agents write auditable `.ail` (or compact `◈IR1`) — and seal it into an **All-Or-Nothing (`BLAKE3` + `XChaCha20-Poly1305`) Unicode Braille artifact** using only your public key:

```text
  Human/AI Source (.ail — Git PR auditable, compile-time zero-trust checked)
  app "Hi"
  zone public -> GET "/" { layout dark; h1 "Hello" }
        │
        ▼  ailanm compile (optional) -> ◈IR1 -> ailanm seal --seal-pk ailanm_spk_... -o app.aiw
  ◈AIW2 Artifact (on disk / CI / server — 0 plaintext, 1-byte tamper = unrecoverable)
  ◈AIW2
  ⣟⡿⣷⣵⣰⣻⣽⢻⢯⢿⣷⣻⢿⣶⣵⣰⣻⣽⢻⢯⢿⣷⣻⢿...
        │
        ▼  ailanm serve app.aiw  (unseals in RAM -> 0x00 zeroize -> HTTP/WS/SSE)
  Live Web App + SQLite WAL / Postgres JSONB + ◈VAULT1
```

A real zero-PII registration route in `.ail` — the compiler **refuses to build** if you omit a trust `zone`, store an unhashed `secret`, or accidentally leak an `ephemeral` / `sealed` variable:

```text
vault users {
  email:     sealed + blind   // Auto-wrapped in ◈VAULT1 + keyed blind index (⌘4B)
  pass_hash: secret           // Compile error [E305] unless hashed with hash.argon2id()
}

zone public -> POST "/api/register" {
  let pw: ephemeral = req.password
  ensure len(pw) >= 12 else deny 400 "Password must be at least 12 characters"
  commit users.put({ email: req.email, pass_hash: hash.argon2id(pw) })
  emit { ok: true }           // emit { pw: pw } -> Compile Error [E104]: cannot leak ephemeral value!
}
```

---

## Why AILanm Is Different

| Capability | Traditional Web Stack | AILanm Enterprise |
| :--- | :--- | :--- |
| **Compile-Time Guardrails** | Runtime bugs ship to prod (missing auth, PII leaks) | **Fail-closed `.ail` compiler:** mandatory `zone` (`[E201]`), anti-leak taint (`[E104]`), `secret` Argon2id (`[E305]`) |
| **Source on Server** | Plaintext JS/Py/Go/templates on disk | **Encrypted `◈AIW2` Braille** + per-build Fisher-Yates shuffled opcodes |
| **Tamper Resistance** | Partial file reads still expose code | **AONT (`BLAKE3`) + `XChaCha20-Poly1305`** (with KDF public-key binding + AEAD AAD) |
| **AI / CI Secret Exposure** | Needs `.env` / deploy secrets | **Blind-Seal (`ailanm_spk_...`)** — AI & CI never see secret keys |
| **Runtime Key Hygiene** | Secrets stay in `process.env` | **RAM-only unseal + immediate `0x00` zeroize** before `bind()`, **zero-copy `RegField` / `ExecCtx::drop` / cookie zeroization**, and **`0o600`/`0o700`** file permissions (`.aiw`, DB, PID, uploads) |
| **Database Integrity & Encryption** | Raw SQL edits change roles/prices; dumps expose plaintext | **Keyed `BLAKE3` `row_mac`** (fail-closed, default ON), optional **`--encrypt-db`** (`XChaCha20-Poly1305` full-row + `_ailanm_audit.detail`), **`_ailanm_audit` hash chain**, and **`◈VAULT1`** (`X25519` offline-only PII) + `⌘4B` blind index |
| **Transactions & Scale** | Raw SQL transactions + external Redis for WS clusters | **Structured `tx { ... }` (`⌘58`)** with auto-`ROLLBACK` (zero raw SQL) + **encrypted PostgreSQL `LISTEN/NOTIFY` WebSocket bus** (zero Redis) |
| **Zero-Downtime Updates** | Needs PM2 / Docker / K8s gymnastics | **Built-in `SO_REUSEPORT` + PID handover** (zero `502`, zero logouts) |
| **Security Defaults** | Opt-in middleware you have to wire | **ON by default:** CSP `nonce`, HSTS, session-bound CSRF, Same-Origin, Argon2id, SSRF pin |

---

## Install in Seconds

Installers pull the **latest stable release** and verify `SHA256SUMS.txt` automatically.

### Linux & macOS
```sh
curl -fsSL https://raw.githubusercontent.com/ailanm-lang/ailanm/main/install.sh | sh
```

<details>
<summary><strong>Windows (PowerShell) &amp; Cargo Source Install</strong></summary>

**Windows (PowerShell):**
```powershell
irm https://raw.githubusercontent.com/ailanm-lang/ailanm/main/install.ps1 | iex
```

**Cargo (From Source):**
```sh
cargo install --git https://github.com/ailanm-lang/ailanm --locked
```

> **Version Pinning & Pre-Releases:** Set `AILANM_VERSION=v0.3.2` before running `install.sh` or `install.ps1`. Pre-release tags (`v0.x.y-rc.1`) are never installed unless explicitly requested.

</details>

---

## Try It in 60 Seconds

Test the entire zero-trust workflow right on your laptop:

```bash
# 1. Generate your offline Master Token & X25519 Vault Keypair (shown once — save offline!)
ailanm init

# 2. Generate an Asymmetric Seal Keypair (◈AIW2) — share ONLY ailanm_spk_... with AI / CI
ailanm seal-keypair

# 3. Create a minimal human-readable .ail app ("Hi" on "/") — ◈IR1 is also supported
printf 'app "Hi"\nzone public -> GET "/" { layout dark; h1 "Hello" }\n' > app.ail

# 4. Validate syntax + security rules, dry-run test all GET routes, and blind-seal with your public key
ailanm check -i app.ail
ailanm test -i app.ail
ailanm seal -i app.ail --seal-pk ailanm_spk_... -o app.aiw

# 5. Boot the production server (prompts once for ailanm_ssk_..., unseals in RAM, then zeroizes)
ailanm serve app.aiw --addr 127.0.0.1:8080 --db data.db
# Or add --daemon (-d) to run in the background with zero shell scripts and zero disk secrets:
# ailanm serve app.aiw --addr 127.0.0.1:8080 --db data.db --daemon
```

Open `http://127.0.0.1:8080` — your encrypted app is live with CSP nonces, HSTS, CSRF protection, and Dark/Light UI out of the box.

### Hand It to Your AI Coding Agent
Give any AI agent (Claude, GPT, Gemini, Cursor, etc.) the built-in spec and let it build full-stack apps for you:
```bash
ailanm spec        # ◈IR1 machine-exact opcode dictionary
ailanm spec --ail  # Human-readable .ail language specification
```
Pair it with [`AI_SKILL.md`](AI_SKILL.md) and [`docs/AI_REFERENCE.md`](docs/AI_REFERENCE.md), and your AI can write, `encode --batch`, `check`, `test`, and blind-seal production builds using only `ailanm_spk_...`.

---

## Zero-Downtime Operations & Key Rotation

```bash
# Recover human-readable .ail source (or restore the full multi-file folder tree) offline
ailanm unseal -i app.aiw --ail --out-dir ./recovered_src

# Sign existing DB rows with keyed BLAKE3 row_mac (add --encrypt-db for full-row XChaCha20-Poly1305)
ailanm sign-db --db data.db --encrypt-db

# Serve with full-row DB encryption at rest (row_mac is always ON by default)
ailanm serve app.aiw --addr 127.0.0.1:8080 --db data.db --encrypt-db --daemon

# Decrypt ◈VAULT1 database fields strictly offline on your own machine
ailanm vault-open --data "◈VAULT1:..."

# Rotate Master Token or Seal Keypair with zero user logouts
ailanm rekey -i app.aiw -o app_new.aiw --db data.db

# Re-encrypt all live DB ◈VAULT1 fields from old Vault SK to a new Vault PK (zero downtime)
ailanm rekey-vault --db data.db --new-pk ailanm_pk_...
```

Works **standalone** or behind **Nginx, Caddy, Traefik, Cloudflare Tunnel, or AWS ALB** (loopback proxies are trusted automatically; pass `--trust-proxy` for remote/Docker/tunnel proxies).

---

## Server Security Tiers (Standard VPS vs. Confidential VM)

AILanm works out of the box on any server — the level of active-RAM protection scales automatically with your underlying hardware:

| Deployment Environment | At-Rest & Boot Secrets | Active Runtime RAM |
| :--- | :--- | :--- |
| **Standard VPS / Bare Metal** | Encrypted `◈AIW2` & `◈VAULT1`; boot key zeroized (`0x00`) before `bind()` | OS-level hardening (`PR_SET_DUMPABLE=0` disables core dumps/`ptrace`; best-effort `mlockall` keeps secrets out of swap). Like every web server (Rust, Go, Node, Python), software alone cannot hide active RAM from a `root` attacker — **this is normal**. |
| **Confidential VM (`AMD SEV-SNP` / `Intel TDX`)** | Same zero-plaintext & zeroized boot guarantees | **Hardware-encrypted RAM** with **zero code changes** — run the exact same static binary on a Confidential VM (e.g., VPSBG, GCP, AWS, Azure) and even the host hypervisor/admin cannot read active RAM. |

---

## Core Capabilities

- **Full-Stack Web, Modules & APIs:** Multi-file `.ail` `import` with compile-time traversal/symlink/cycle blocking (`[E004]`) and `--out-dir` recovery (or `--strip-paths`), `GET`/`POST`/`PUT`/`DELETE`/`PATCH`, user-defined functions (`⌘18`), `If/Else`, `ForEach`, `WhileLoop`, Int + Float math, JSON parsing/serialization, and SEO/GEO `<head>` injection (`⌘2M` + `⌘94`).
- **Realtime & Multi-Node Scale:** Room-isolated WebSockets (`⌘15` with `64 KB` cap, `60 msgs / 10s` limit, `60s` idle ping) with zero-Redis **encrypted PostgreSQL `LISTEN/NOTIFY` pub/sub (`◈WS1:`)**, Server-Sent Events (`⌘91`), and periodic Cron jobs (`⌘19`).
- **Zero-Trust Storage & Media:** SQLite WAL (`BEGIN IMMEDIATE` writes + concurrent read-only pool, default 8) or PostgreSQL (`JSONB` + GIN index, `rustls` TLS + configurable `PgPool`, default 32), structured ACID **`tx { ... }` (`⌘58`)** transactions with auto-`ROLLBACK`, default-ON keyed `BLAKE3` **`row_mac`**, optional **`--encrypt-db`** (`XChaCha20-Poly1305` `◈ENC1:`), chained `_ailanm_audit` logs, static `/assets/` with pre-compressed `.br`/`.gz` sidecars, `immutable` caching, `ETag` (`304`), `206 Range` streaming, and sandboxed `/uploads/` + secure downloads (`⌘29`).
- **Auth, Comms & Bridges:** Argon2id passwords, `subtle` constant-time checks, 16-shard IP rate limiter, session-bound CSRF, keyed BLAKE3 6-digit OTP (`⌘47`/`⌘48`), HMAC-SHA256 webhook verification (`⌘49`), outbound HTTPS (`⌘71` with DNS-pinned SSRF protection), native TLS SMTP (`⌘72`), and concurrency-gated one-shot or persistent NDJSON worker-pool bridges (`⌘70`).

---

## Documentation

| Guide | Purpose |
| :--- | :--- |
| **[Human-Readable `.ail` Language Guide](docs/AIL_LANGUAGE.md)** | Zero-trust `.ail` syntax, compile-time anti-leak/zone checks, and examples |
| **[AI & Developer Reference](docs/AI_REFERENCE.md)** | Complete `◈IR1` opcode dictionary, runtime flags, and security details |
| **[AI Authoring Skill](AI_SKILL.md)** | Drop-in system instructions for AI coding agents |
| **[Architecture & Cryptography](docs/ARCHITECTURE.md)** | Zero-trust pipeline, AONT, `◈AIW2`, `◈VAULT1`, and `SO_REUSEPORT` internals |
| **[Production Deployment Guide](docs/DEPLOYMENT.md)** | Systemd `LoadCredential`, reverse proxies, Postgres TLS, and key rotation |
| **[Security Policy](SECURITY.md)** | Vulnerability reporting and cryptographic guarantees |
| **[Contributing](CONTRIBUTING.md)** | Local dev setup, clippy/test rules, and PR checklist |

---

## License

Dual-licensed under either of:

- **MIT License** ([LICENSE-MIT](LICENSE-MIT))
- **Apache License, Version 2.0** ([LICENSE-APACHE](LICENSE-APACHE))

at your option.
