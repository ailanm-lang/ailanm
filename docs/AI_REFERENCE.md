# AILanm Complete AI Authoring & Architecture Reference

> **Purpose:** Machine-exact specification for AI agents generating, validating, sealing, and updating **AILanm** applications (`◈IR1` -> `◈AIW1` / `◈AIW2`).

---

## 1. Golden Rules for AI Code Generation

1. **Header & Separator:** Every program starts with `◈IR1|` and separates top-level segments with `|`.
2. **No Raw English Keywords or Plain Strings:** All string literals, paths, table names, field names, and custom HTML/CSS/JS MUST be encoded as:
   - `hex:<hex_utf8>` (recommended for short keys/paths/words, especially if all digits like `"PUT"` -> `hex:505554`), OR
   - bare `<hex_utf8>` (valid when not purely decimal digits), OR
   - `b64:<base64_or_base64url>` (recommended for custom HTML/CSS/JS blocks — 6x more compact than binary), OR
   - `bin:<01_bits>` (pure 8-bit binary string).
3. **Never Hardcode Secrets:** Put only the **Vault Public Key (`ailanm_pk_...`)** in `⌘02`. Never store the 256-bit Master Token or Vault Private Key in source or disk.
4. **Always Validate, Test & Seal via Pipe:**
   - Encode helpers: `ailanm encode --format auto|hex|b64|bin "text"` or batch JSON in 1 call: `echo '["pw","ar","Home"]' | ailanm encode --batch --format auto` (always emits safe `hex:` / `b64:` prefixes — zero Python needed!)
   - Validate syntax: `ailanm check`
   - Dry-run test all GET routes: `ailanm test`
   - Seal with Master Token (`◈AIW1`): `ailanm seal --token-stdin -o app.aiw`
   - Blind-seal without secret (`◈AIW2`): `ailanm seal --seal-pk ailanm_spk_... -o app.aiw`

---

## 2. Top-Level Opcodes

| Opcode | Syntax | Purpose |
| :--- | :--- | :--- |
| `⌘01` | `⌘01:<lit_app_name>` | App name (required) |
| `⌘02` | `⌘02[<xss:0\|1>,<csrf:0\|1>,<lit_pk>]` | Security config (`1,1,<pk>` recommended) |
| `⌘10` | `⌘10[<lit_path>]{<stmts>}` | `GET` route (supports `/user/:id` params) |
| `⌘11` | `⌘11[<lit_path>]{<stmts>}` | `POST` route |
| `⌘12` | `⌘12[<lit_path>]{<stmts>}` | `PUT` route |
| `⌘13` | `⌘13[<lit_path>]{<stmts>}` | `DELETE` route |
| `⌘14` | `⌘14[<lit_path>]{<stmts>}` | `PATCH` route |
| `⌘15` | `⌘15[<lit_path>]{<stmts>}` | **WebSocket (`WS`)** real-time route (`#0.msg` holds incoming text) |
| `⌘18` | `⌘18[<lit_fn_name>]{<stmts>}` | **User-defined function** (`$0..$N` args, `⌘81` returns value) |
| `⌘19` | `⌘19[<seconds>]{<stmts>}` | Background Cron job running every N seconds |

---

## 3. Route Statements (separated by `;` or `|`)

### UI & Design
- `⌘20:<u8>` — Layout mode:
  - `00` = **Bare / Zero-Wrapper HTML** (no default CSS, no Light/Dark topbar — 100% custom design)
  - `01` = Dark theme + built-in Light/Dark switch (default)
  - `02` = Light theme + built-in Light/Dark switch
- `⌘2L(<lang_expr>,<dir_expr>)` — Set `<html lang="..." dir="ltr|rtl|auto">` for **ANY world language** (Arabic/Hebrew/Urdu RTL + Bangla/Hindi/CJK/Cyrillic/etc.)
- `⌘21:<expr>` — Page `<title>`
- `⌘22(<1|2|3>,<expr>)` — Heading (`<h1>`/`<h2>`/`<h3>`)
- `⌘23(<expr>)` — Paragraph `<p>`
- `⌘24(<lit_href>,<expr_label>)` — Link `<a href="...">`
- `⌘25(<expr_title>){<stmts>}` — Card container
- `⌘28(<expr_css>)` — Custom CSS (auto-injected with per-request CSP `nonce`)
- `⌘2H(<expr_html>)` — Custom HTML/SVG template. Supports auto-escaped `{{_csrf}}`, `{{#1}}` (session user), `{{#2}}` (session role), `{{#0.<field>}}`, `{{$N}}`, `{{$N.<field>}}`.
- `⌘2M(<expr_head_html>)` — Custom `<head>` tags for SEO & GEO (meta description, canonical, robots, Open Graph `og:*`, Twitter cards, JSON-LD `<script type="application/ld+json">`, favicons/icons).
- `⌘2J(<expr_js>)` — Custom Client JS (auto-injected with per-request CSP `nonce`)
- `⌘2A(<lit_action>,<0|1>)[<fields>]` — Form (`0`=GET, `1`=POST; auto-injects `_csrf`; for `multipart/form-data` file uploads, use `⌘2H` with `<form method="POST" enctype="multipart/form-data">` and `<input type="file">`)
- `⌘2B(<lit_name>,<lit_label>,<0|1>)` — Text input (`required`: `0`|`1`)
- `⌘2C(<lit_name>,<lit_label>,<0|1>)` — Textarea
- `⌘26(<lit_name>,<lit_label>,<0|1>)` — Password input
- `⌘2D(<lit_label>,<style_u8>)` — Submit button (`1`=primary, `2`=secondary)
- `⌘2E(<expr>)` — Alert/status message box
- `⌘27(<lit_path>)` — HTTP `302` Redirect
- `⌘29(<path_expr>,<filename_expr>)` — Secure file download (`Content-Disposition: attachment`)
- `⌘32(<status_u16>,<expr>)` — Custom HTTP status response (`400`, `401`, `403`, `404`)
- `⌘34(<name_expr>,<val_expr>)` — Custom HTTP response header
- `⌘90(<expr>)` — Return `application/json` response
- `⌘91(<event_expr>,<data_expr>)` — Return Server-Sent Event (`text/event-stream`)
- `⌘92(<msg_expr>)` / `⌘93(<msg_expr>)` — Send WebSocket reply to current client / Broadcast to all connected clients on route
- `⌘94(<mime_expr>,<body_expr>)` — Return raw text/XML/markdown response (ideal for `/robots.txt`, `/sitemap.xml`, `/llms.txt`)

### Control Flow, Loops, Functions & State
- `$N=<expr>` — Assign register `$0..$99`
- `⌘2F(<cond>){<then>}` or `⌘2F(<cond>){<then>}{<else>}` — Conditional
- `⌘2G($list_reg,$item_reg){<body>}` — ForEach loop over array / DB rows
- `⌘2W(<cond>){<body>}` — While loop (safe max 10,000 iterations)
- `⌘80(<lit_fn>,...)` / `$N=⌘80(<lit_fn>,...)` — Call user-defined function
- `⌘81(<expr>)` — Return value from user-defined function
- `⌘82($arr_reg,<expr>)` — Push item onto array in `$arr_reg`

### Auth, Sessions, Audit & Database
- `⌘42(<expr_uid>[,<expr_role>])` — Issue signed `HttpOnly; Secure; SameSite=Lax` cookie (`__Host-ailanm_sid` on HTTPS)
- `⌘43()` — Clear session cookie + `Clear-Site-Data`
- `⌘4A(<expr_uid>)` — Revoke ALL active sessions for user ID (bulk logout)
- `$N=⌘50(<lit_table>,<filter_map>)` — Query SQLite or PostgreSQL (supports `_search`, `_limit`, `_offset`, `_asc`)
- `$N=⌘57(<lit_table>,<filter_map>)` — Count matching DB rows (returns integer)
- `⌘51(<lit_table>,{<lit_k>:<expr>,...})` — Insert row
- `⌘52(<lit_table>,<filter_map>,<update_map>)` — Update rows
- `⌘53(<lit_table>,<filter_map>)` — Delete rows
- `⌘56(<action_expr>,<detail_expr>)` — Write immutable entry to `_ailanm_audit`

### External Integration
- `$N=⌘70(<lit_bridge>,<payload_expr>)` — Call external Python/Node/Go/WASM bridge (`bridges.json`)
- `$N=⌘71(<lit_method>,<url_expr>,<headers_map>,<body_expr>)` — Outbound HTTPS/REST API call (returns `{"status": code, "body": ...}`)
- `$N=⌘72(<smtp_cfg_map>,<to_expr>,<subject_expr>,<body_expr>)` — Send TLS/STARTTLS email via SMTP (`cfg`: `host`, `port`, `user`, `pass`, `from`, optional `html: 1`; auto-detects `<html>`/`<!DOCTYPE>`; returns `{"ok": true}` or `{"ok": false, "error": "..."}`)

---

## 4. Expressions

- **Literals:** `hex:<hex>`, `<hex>`, `b64:<b64>`, `bin:<01bits>`, `<int>`, `<float>`, `[<e1>,<e2>,...]`
- **Inputs & Session:**
  - `#0.<lit_field>` — Query param, path param (`:id`), JSON field, raw body (`_raw_body`), form field, WebSocket message (`#0.msg`), or uploaded file path (`/uploads/<rnd>.<ext>`)
  - `#1` — Authenticated session user ID (`""` if anonymous)
  - `#2` — Authenticated session role (`""` if anonymous)
  - `#3.<lit_header>` — HTTP request header (lowercase, e.g. `authorization`, `user-agent`, `accept-language`)
  - `$N` / `$N.<lit_field>` / `$N.<idx>.<lit_field>` / `$N.length`
- **Validation & Security:**
  - `⌘30(<expr>,<max_len>)` — Trim & clamp text length
  - `⌘33(<expr_email>)` — Validate & normalize email (`""` if invalid)
  - `⌘35(<pw>,<min_len>,<upper_0_1>,<lower_0_1>,<digit_0_1>,<special_0_1>)` — Password policy check (`1` or `0`, max `1024` bytes)
  - `⌘40(<expr_pw>)` — Argon2id hash
  - `⌘41(<expr_pw>,<expr_hash>)` — Argon2id verify (`1` or `0`)
  - `⌘44(<expr_email>)` — Create 15-min single-use reset token (stored hashed)
  - `⌘45(<expr_token>)` — Consume reset token -> email or `""`
  - `⌘47(<expr_target>)` — Create 6-digit OTP (5-min TTL, max 5 failed attempts)
  - `⌘48(<expr_target>,<expr_code>)` — Verify 6-digit OTP (`1` or `0`)
  - `⌘49(<secret>,<payload>,<sig_hex>)` — Constant-time HMAC-SHA256 webhook signature verify (`1` or `0`)
  - `⌘4B(<expr>)` — Keyed Blind Index (`bi_...`) for Zero-PII DB lookups
  - `⌘4F(<expr>)` — Asymmetric `◈VAULT1` encrypt using site Vault Public Key
- **Time, Math, Logic & Strings:**
  - `⌘60()` — UTC Unix timestamp (seconds)
  - `⌘61(a,b)` (`==`), `⌘6K(a,b)` (`!=`), `⌘68(a,b)` (`>`), `⌘69(a,b)` (`<`), `⌘6L(a,b)` (`>=`), `⌘6N(a,b)` (`<=`)
  - `⌘62(x)` (truthy), `⌘6C(x)` (NOT), `⌘6A(a,b)` (AND), `⌘6B(a,b)` (OR)
  - `⌘63(a,b,...)` — String concat
  - `⌘64(a,b)` (`+`), `⌘65(a,b)` (`-`), `⌘66(a,b)` (`*`), `⌘67(a,b)` (`/`), `⌘6H(a,b)` (`%`)
  - `⌘6D(x)` — String/Array/Map length
  - `⌘6E(str,sep)` — Split string into array
  - `⌘6F(str,from,to)` — Replace substring
  - `⌘6J(haystack,needle)` — Substring / Array / Map key contains check (`1` or `0`)
  - `⌘6M(json_str)` — Parse JSON string

---

## 5. Server CLI & Customization (Secure-by-Default)

```bash
ailanm serve app.aiw \
  --addr 127.0.0.1:8080 \
  --db data.db \
  --pg "postgres://user:pass@host:5432/db" \
  --assets ./assets \
  --uploads ./uploads \
  --bridges ./bridges.json \
  --rate-get 180 \
  --rate-post 30 \
  --max-body-mb 10 \
  --session-ttl 604800 \
  --csp-allow "" \
  --cors-origin "" \
  --trust-proxy \
  --allow-private-fetch \
  --ephemeral-sessions \
  --daemon \
  --log-file ./app.log
```

Every dynamic route response enforces HSTS preload, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`, `Permissions-Policy`, `COOP`, `COEP`, `CORP`, and `Cache-Control: no-store` (except `⌘94` raw responses like `/robots.txt` / `/sitemap.xml` which omit `no-store`; HTML responses also enforce per-request cryptographic CSP `nonce`). Static `/assets/` automatically serves pre-compressed `.br`/`.gz` sidecars (`Content-Encoding` + `Vary: Accept-Encoding`), emits `Cache-Control: public, max-age=31536000, immutable` for versioned (`*.v20.js`) or 8+ hex-hashed filenames (and `max-age=86400` otherwise) + `ETag`. `/uploads/` is never pre-compressed and is additionally sandboxed via `Content-Security-Policy: default-src 'none'; sandbox`.

- **Proxy Headers (`--trust-proxy`):** `X-Real-IP`, `X-Forwarded-For`, and `X-Forwarded-Proto` are only trusted from loopback proxies (`127.0.0.1`/`::1`) unless `--trust-proxy` is enabled.
- **SSRF & Outbound Limits (`⌘71` / `⌘72`):** Only public IPs are allowed by default for both HTTP fetches (`http://`/`https://`, `15s` timeout, `4 MB` max response, no redirects) and SMTP relays (`⌘72`). Use `--allow-private-fetch` only if private/loopback destinations are intentionally required.
- **WebSocket (`⌘15`):** Enforces a `64 KB` max message size, `60` messages per `10s` per-connection rate limit, `401 Unauthorized` at upgrade time when the route references `#1`/`#2` without a valid session, and live session revocation checks on incoming messages and broadcasts.
- **Key Rotation & Zero-Downtime Rekey:**
  - `ailanm seal-keypair` — Generate X25519 Seal Keypair (`ailanm_spk_...` / `ailanm_ssk_...`) for `◈AIW2` blind-sealing.
  - `ailanm rekey -i app.aiw -o app_new.aiw [--db data.db | --pg <dsn> | --seal-pk <ailanm_spk_...>]` — Rotate Master Token (`◈AIW1`) or Seal Keypair (`◈AIW2`) and re-wrap persistent `session_key_v1` (atomic write + `--seal-pk` blind rekey).
  - `ailanm rekey-vault [--db data.db | --pg <dsn>] --new-pk <ailanm_pk_...>` — Prompt for old `ailanm_sk_...`, zeroize it, and idempotently re-encrypt all `◈VAULT1` fields in a live DB with zero downtime.
- **Zero-Downtime Rolling Restarts (Default ON):** On Unix, `ailanm serve app.aiw ...` enables `SO_REUSEPORT` and automatic PID handover (`<input>.pid`, e.g. `app.pid`) **by default**. Starting a new `ailanm serve` instance binds the port first, atomically updates the PID file, and sends `SIGTERM` to the previous PID so it drains in-flight requests and checkpoints SQLite WAL with zero `502` downtime and zero user logouts. Override the path with `--pid-file <PATH>`, or disable with `--no-pid-file` / `--no-reuse-port`.
- **Secret Boot Flags (`serve` / `unseal`):** Supports `--token-stdin`, `--token-file <PATH>` (e.g. systemd credentials / `0400` root file), and `--token-env <VAR>` alongside interactive TTY prompt.
- **Machine-Readable CLI (`--json`):** Pass `--json` to `init`, `seal-keypair`, `compile`, `check`, `test`, `seal`, `unseal`, `rekey`, `vault-seal`, `vault-open`, `rekey-vault`, or `serve --daemon` for structured JSON output (including structured `{"ok":false,"error":"..."}` errors).
- **Direct Source Recovery (`unseal --ir1` / `unseal --ail`):** `ailanm unseal -i app.aiw --ir1` reconstructs canonical `◈IR1`, and `--ail` decompiles directly into human-readable `.ail` source.
- **Human-Readable `.ail` Compiler (`compile` & `spec --ail`):** `ailanm compile -i app.ail -o app.ir1` compiles `.ail` into canonical `◈IR1` with compile-time security checks (`[E201]` mandatory trust zones, `[E104]` `sealed`/`ephemeral` anti-leak checks, `[E305]` `secret` Argon2id enforcement), and `ailanm compile -i app.ir1 --ail -o app.ail` decompiles `◈IR1` directly into `.ail`. `check`, `test`, and `seal` auto-detect `.ail` and `◈IR1`.
- **CORS & Static Caching:** Setting `--cors-origin` automatically enables `OPTIONS` preflight (`204`) + `Vary: Origin`. Static `/assets/` and `/uploads/` automatically emit `ETag` and serve `304 Not Modified`.
- **Concurrency & Pool Tuning:** Rate limiting uses a 16-shard sliding window. Tune pools via `AILANM_SQLITE_READ_POOL_MAX` (default `8`), `AILANM_PG_POOL_MAX` (default `32`), and `AILANM_BRIDGE_MAX_CONCURRENT` (default `16`). `bridges.json` accepts both `["cmd", ...]` (one-shot) and `{"cmd": [...], "pool": 4, "max_requests": 100}` (persistent NDJSON worker pool).

---

## 6. Minimal Verified `◈IR1` Example

```text
◈IR1|⌘01:4869|⌘02[1,1,hex:]|⌘10[2F]{⌘20:01;⌘22(1,48656C6C6F)}
```

- `4869` = `"Hi"`, `2F` = `"/"`, `48656C6C6F` = `"Hello"`.
- Validate & Seal in one pipeline:
  `echo '◈IR1|...' | ./ailanm check && { echo "$MASTER_TOKEN"; echo '◈IR1|...'; } | ./ailanm seal --token-stdin -o app.aiw`

## Multi-File Imports, Atomic Transactions (`tx` / `⌘58`) & DB Security

- **Multi-file `.ail`:** `import "relative/file.ail"` at top level (max depth 16, max 64 files; `[E004]` blocks traversal/symlinks/cycles).
- **Atomic DB Transaction:** `.ail` `tx { ... }` compiles to `◈IR1` `⌘58{...}`. Automatically rolls back on error or `HTTP >= 400`.
- **DB Security CLI:** `ailanm sign-db --db data.db [--encrypt-db]`, `ailanm verify-db --db data.db [--decrypt-audit]`, `ailanm serve app.aiw --encrypt-db`, `ailanm unseal -i app.aiw --ail --out-dir ./src`, `ailanm seal -i app.ail -o app.aiw --strip-paths`.
