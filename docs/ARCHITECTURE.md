# AILanm Architecture & Zero-Trust Cryptographic Model

AILanm is designed around a single core principle: **AI agents should be able to build, test, and package full-stack production web apps at full speed without ever possessing production secrets — and compromised servers should leak zero plaintext source, zero credentials, and zero user PII.**

---

## 1. End-to-End Pipeline

```mermaid
flowchart LR
    AI["Human Team / AI Agent"] -->|".ail (Human-Readable) or ◈IR1"| Check["ailanm compile / check / test"]
    Check -->|"256-bit build_salt + Fisher-Yates Shuffle"| Seal["ailanm seal (--seal-pk spk)"]
    Seal -->|"AONT (BLAKE3) + XChaCha20-Poly1305"| AIW["app.aiw (◈AIW2 Braille)"]
    Owner["Site Owner (Offline ssk)"] -->|"--token-stdin / --token-file"| Serve["ailanm serve (RAM-only Unseal)"]
    Serve -->|"Zeroize 0x00 before bind()"| Net["HTTP + WS + SSE (SO_REUSEPORT)"]
    Net -->|"⌘4F(expr) via offline Vault PK"| Vault["SQLite WAL / Postgres (◈VAULT1)"]
```

---

## 2. Cryptographic Layers

### A. Per-Build Shuffled Bytecode
Every `ailanm seal` invocation generates a fresh 256-bit `build_salt` and performs a **Fisher-Yates permutation** over opcodes `0..=255`. Two builds of the exact same `◈IR1` source produce completely different internal opcode tables and ciphertexts.

### B. All-Or-Nothing Transform (`BLAKE3` + `XChaCha20-Poly1305`)
Before encryption, the compiled payload undergoes an **All-Or-Nothing Transform (AONT)** using `BLAKE3`. Partial slices (first, middle, or last bytes) cannot be decrypted independently; losing even 1 byte makes recovery cryptographically impossible. The output is then encrypted with `XChaCha20-Poly1305` (24-byte `OsRng` nonce, with magic header / ephemeral public key bound as AEAD AAD) and rendered as Unicode Braille (`◈AIW1` or `◈AIW2`). For `◈AIW2` and `◈VAULT1`, the X25519 KDF binds `shared || eph_pk || owner_pk`.

### C. Asymmetric Blind-Sealing (`◈AIW2`: `ailanm_spk_` / `ailanm_ssk_`)
- **Builder / AI Agent:** Holds only the X25519 **Seal Public Key** (`ailanm_spk_...`). Can compile and seal `app_next.aiw` blindly, but **cannot unseal** any `.aiw` file.
- **Owner / Runtime:** Holds the X25519 **Seal Secret Key** (`ailanm_ssk_...`). Supplies it once at boot/reload via TTY prompt, `--token-stdin`, `--token-file`, or `--token-env`. `ailanm serve` unseals into RAM and immediately overwrites the secret buffer with `0x00` (`zeroize`).

### D. Zero-Knowledge Database Fields (`◈VAULT1` & `⌘4B`)
- Sensitive user fields (`email`, `name`, `notes`, tokens) are sealed on the server with `⌘4F(expr)` using only the owner's offline **X25519 Vault Public Key** (`ailanm_pk_...`).
- Exact lookups without exposing plaintext PII use `⌘4B(expr)` (**128-bit BLAKE3 keyed blind index**, `bi_...`) derived from the persistent wrapped session key.
- Offline decryption happens strictly on the owner's machine via `ailanm vault-open` using `ailanm_sk_...`.

---

## 3. Zero-Downtime & Persistence Architecture

- **Default-ON `SO_REUSEPORT` Handover:** On Unix, `ailanm serve` binds the listening socket with `SO_REUSEPORT`, atomically writes its PID to `<input>.pid` (or `--pid-file <PATH>`), verifies the previous PID belongs to `ailanm`, and sends `SIGTERM`. The old instance drains in-flight connections, closes WebSockets cleanly, checkpoints SQLite WAL, and exits with **zero `502` downtime**.
- **Zero-Logout Restarts:** By default, a 256-bit `session_key_v1` is wrapped with `XChaCha20-Poly1305` (with `session_key_v1` bound as AEAD AAD) using a key derived from the Master Token / Seal SK and persisted in `_ailanm_kv`. Rolling restarts and `ailanm rekey` (with automatic rollback on failure) unwrap or re-wrap this key seamlessly without invalidating active user sessions.
- **Database Backends:** Single-node **SQLite (WAL + `BEGIN IMMEDIATE` writer + concurrent read-only pool, default 8 via `AILANM_SQLITE_READ_POOL_MAX`)** or multi-node **PostgreSQL** (`JSONB` + GIN index, default `rustls` TLS via `webpki-roots`, and a configurable `PgPool`, default 32 via `AILANM_PG_POOL_MAX`).
- **High-Concurrency Runtime:** 16-shard FNV-1a IP rate limiter, concurrency-gated `⌘70` bridges with optional persistent NDJSON worker pools (`max_requests` auto-recycling), and zero-BREACH pre-compressed `.br`/`.gz` sidecar serving + `immutable` caching for versioned `/assets/`.

## Cryptographic Key Hierarchy & Multi-Node Scale

From the persistent DB-wrapped `session_key_v1`, `AuthEngine` derives four domain-separated 256-bit keys via keyed `BLAKE3`:
- `AILanm::DbRowMac::v1` → `_ailanm_records.row_mac` (fail-closed row integrity)
- `AILanm::DbRowEnc::v1` → `◈ENC1:` `XChaCha20-Poly1305` full-row encryption (`_ailanm_records.data`) and `_ailanm_audit.detail` (AAD `ailanm_audit1\0{ts}\0{action}`) when `--encrypt-db` is active
- `AILanm::AuditChain::v1` → `_ailanm_audit.chain_mac` (tamper-evident audit chain)
- `AILanm::WsBus::v1` → `◈WS1:` `XChaCha20-Poly1305` PostgreSQL `LISTEN/NOTIFY` multi-node WebSocket bus
