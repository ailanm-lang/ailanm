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
- Uses **Rustls TLS** (`webpki-roots`) by default and a bounded 16-connection **`PgPool`**.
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
- **External Bridges (`bridges.json`):** `⌘70` subprocesses run with a cleared environment, 30s timeout, and 4 MB output cap, but without filesystem/network namespaces. Only register trusted scripts, or wrap commands with `bubblewrap` (`bwrap`) / a dedicated unprivileged user.
