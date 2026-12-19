# Production Deployment & Zero-Downtime Operations Guide

## 1. Zero-Trust Key Setup (Once, Offline)

```bash
# 1. Generate Master Token + X25519 Vault Keypair (store offline!)
ailanm init

# 2. Generate Asymmetric Seal Keypair (give ONLY ailanm_spk_... to AI / CI)
ailanm seal-keypair
```

---

## 2. Production Boot & Zero-Downtime Rolling Reloads

`ailanm serve` enables **`SO_REUSEPORT`** and **PID handover (`<input>.pid`)** by default on Unix.

### Zero-Disk-Secret Background Daemon (`--daemon`, Recommended)
```bash
ailanm serve /opt/ailanm-site/app.aiw \
  --addr 127.0.0.1:8093 \
  --db /opt/ailanm-site/data.db \
  --assets /opt/ailanm-site/assets \
  --uploads /opt/ailanm-site/uploads \
  --daemon
```
- Prompts once interactively for your `ailanm_ssk_...` (or Master Token), unseals into RAM, **zeroizes (`0x00`) the key**, detaches cleanly into the background (writing logs to `<input>.log` or `--log-file`), and performs a **zero-downtime `SO_REUSEPORT` handover** if an older instance is running.
- **Zero secrets ever touch the disk.** After a server reboot, simply run the same command once over SSH.

### Optional: Systemd Service with `LoadCredential` (Auto-Reboot at Your Own Risk)
> **Security Trade-Off:** Automatic reboot recovery without human input requires storing the unseal key on disk (e.g. `/etc/ailanm/seal.sk`). By default AILanm **never** writes keys to disk. Only use `systemd` + `--token-file` if you accept the risk of on-disk key storage (protect `chmod 400`, exclude from backups/snapshots, or use TPM2 `systemd-creds encrypt`).
```ini
[Unit]
Description=AILanm Zero-Trust Web Runtime
After=network.target

[Service]
Type=simple
LoadCredential=ailanm_ssk:/etc/ailanm/seal.sk
ExecStart=/usr/local/bin/ailanm serve /opt/ailanm-site/app.aiw \
  --addr 127.0.0.1:8093 \
  --db /opt/ailanm-site/data.db \
  --assets /opt/ailanm-site/assets \
  --uploads /opt/ailanm-site/uploads \
  --token-file %d/ailanm_ssk
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

---

## 3. Nginx Reverse Proxy

```nginx
server {
    listen 443 ssl http2;
    server_name example.com;

    location / {
        proxy_pass http://127.0.0.1:8093;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
    }
}
```
Loopback proxies (`127.0.0.1` / `::1`) are trusted automatically; for non-loopback proxies (Cloudflare Tunnel, ALB, Docker bridge), pass `--trust-proxy`.

---

## 4. Multi-Node PostgreSQL (`--pg`)

```bash
ailanm serve app.aiw \
  --addr 0.0.0.0:8080 \
  --pg "postgres://user:pass@db.example.com:5432/ailanm?sslmode=require" \
  --trust-proxy \
  --token-stdin
```
- Uses **Rustls TLS** (`webpki-roots`) by default and a configurable **`PgPool`** (default `32`, tune via `AILANM_PG_POOL_MAX`, range `4..=256`).
- Use `sslmode=disable` only for trusted private/local development links.

---

## 5. Key Rotation Runbooks

```bash
# Rotate Master Token or Seal Keypair without logging out users
ailanm rekey -i app.aiw -o app_new.aiw --db data.db

# Rotate live database ◈VAULT1 records from old Vault SK to a new Vault PK (zero downtime)
ailanm rekey-vault --db data.db --new-pk ailanm_pk_...
```

---

## 6. Server Security Tiers & External Bridges

- **Standard VPS vs. Confidential VM:** On a standard Linux VPS, `ailanm serve` automatically enables `PR_SET_DUMPABLE=0` (blocks core dumps and non-root `ptrace`) and best-effort `mlockall` (keeps secrets out of swap). If you need hardware-level protection of active RAM even from the host hypervisor, deploy the exact same static binary on a **Confidential VM (`AMD SEV-SNP` / `Intel TDX`)** — no code changes required.
- **External Bridges (`bridges.json`):** `⌘70` supports both one-shot commands (`["python3", "script.py"]`) and persistent NDJSON worker pools (`{"cmd": ["node", "worker.js"], "pool": 4, "max_requests": 100}`). Workers receive 1 JSON line on `stdin` and return 1 JSON/text line on `stdout`, automatically recycle after `max_requests` to prevent cross-request state leaks, and are bounded globally by `AILANM_BRIDGE_MAX_CONCURRENT` (default `16`, range `1..=128`). Subprocesses run with a cleared environment, 30s timeout, and 4 MB output cap, without filesystem/network namespaces — only register trusted scripts or wrap with `bubblewrap` (`bwrap`) / an unprivileged user.

---

## 7. Concurrency, Pooling & Static Asset Tuning

| Tuning Lever | Default | Range / Behavior |
| :--- | :--- | :--- |
| `AILANM_SQLITE_READ_POOL_MAX` | `8` | `1..=64` concurrent read-only SQLite WAL connections (`PRAGMA query_only=ON`) |
| `AILANM_PG_POOL_MAX` | `32` | `4..=256` pooled PostgreSQL connections |
| `AILANM_BRIDGE_MAX_CONCURRENT` | `16` | `1..=128` global concurrent `⌘70` bridge executions |
| Pre-compressed `/assets/` | Auto | Place `.br` or `.gz` sidecars next to `/assets/` files (e.g., `styles.v59.css.br`); served with `Content-Encoding` + `Vary: Accept-Encoding` (never applied to `/uploads/` or dynamic HTML to prevent BREACH) |
| Immutable `/assets/` caching | Auto | Versioned (`app.v20.js`) and 8+ hex content-hashed (`main.a1b2c3d4.js`) assets automatically emit `Cache-Control: public, max-age=31536000, immutable` |

## Zero-Trust Database Integrity & Full-Row Encryption

`ailanm serve` automatically enables **keyed BLAKE3 `row_mac`** on `_ailanm_records` and **keyed `chain_mac`** on `_ailanm_audit` (derived from your persistent wrapped `session_key_v1`):

- **Default (Zero Config):** Every DB row is authenticated with a 256-bit keyed `BLAKE3` MAC (`table || id || canonical_json`). Any out-of-band SQLite/PostgreSQL edit (e.g., `UPDATE _ailanm_records SET data=...` to change `role`, `plan`, or `price`) is rejected fail-closed on read.
- **Full-Row Encryption (`--encrypt-db`):** Encrypts every row's JSON payload at rest (`_ailanm_records.data` with `table || id` AAD) and `_ailanm_audit.detail` (with `ailanm_audit1\0{ts}\0{action}` AAD) using `XChaCha20-Poly1305` (`◈ENC1:`). Without your Master Token / Seal SK, raw DB dumps contain zero readable data. SQLite DB files (`-wal`/`-shm`), PID files, and uploaded files are also automatically locked down to `0o600` (`0o700` on `uploads/`).
  ```bash
  ailanm serve app.aiw --db data.db --encrypt-db --daemon
  ```
- **Migrating Existing Unsigned Databases (`ailanm sign-db`):**
  ```bash
  # Sign existing rows with row_mac + chain _ailanm_audit
  ailanm sign-db --db data.db

  # Or sign AND encrypt all existing rows in-place with XChaCha20-Poly1305
  ailanm sign-db --db data.db --encrypt-db

  # Verify row_mac + chain_mac integrity and decrypt _ailanm_audit.detail
  ailanm verify-db --db data.db --decrypt-audit
  ```
  (For staged rollouts before migrating, `--allow-unsigned-db` temporarily accepts legacy unsigned rows.)

## Multi-Node Encrypted WebSockets (Zero Redis)

When running multiple `ailanm serve` instances against the same PostgreSQL database (`--pg`), `ws.broadcast` automatically publishes `XChaCha20-Poly1305`-encrypted (`◈WS1:`) frames over PostgreSQL `LISTEN/NOTIFY` (`ailanm_ws_v1`) with origin `node_id` deduplication. No Redis or external message broker is required.
