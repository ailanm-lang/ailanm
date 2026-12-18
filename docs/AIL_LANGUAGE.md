# AILanm (`.ail`) Human-Readable Zero-Trust Language Guide

`.ail` is the **human-auditable, AI-friendly source language** for AILanm. It compiles directly into machine-exact `◈IR1` and blind-seals into encrypted `◈AIW2` Braille artifacts — **zero plaintext source, zero credentials, and zero unencrypted PII ever reach your production server.**

```text
  app.ail (Human + AI Git PR) ──▶ ailanm compile ──▶ ◈IR1 ──▶ ailanm seal ──▶ app.aiw (◈AIW2)
```

All CLI commands (`check`, `test`, `seal`, `compile`) automatically detect `.ail` and `◈IR1` inputs.

---

## 1. Compile-Time Security & Privacy Guarantees

`.ail` does not weaken AILanm's zero-trust model — it **strengthens** it by rejecting common security mistakes at compile time before a build can ever be sealed:

| Error Code | Policy Enforced | What It Prevents |
| :--- | :--- | :--- |
| **`[E201]`** | Mandatory Trust Zones | Every route must declare `zone public`, `zone member`, `zone admin`, or `zone role("...")`. Protected zones automatically wrap the route body in fail-closed `401`/`403` guards. |
| **`[E104]`** | Anti-Leak Taint Check | Variables classified as `sealed` or `ephemeral` cannot be passed to `emit`, `json`, `text`, `h1..h3`, `title`, `msg`, `html`, `raw`, `audit`, `header`, `sse`, or `ws.*`. |
| **`[E305]`** | Secret Hashing Enforcement | Vault fields classified as `secret` (e.g., `pass_hash`) **must** be hashed with `hash.argon2id(...)`. Raw `ephemeral` values cannot be stored directly. |
| **Auto-Vault** | Automatic PII Encryption | Inserting into a `vault` table automatically wraps `sealed` fields with `◈VAULT1` (`X25519` offline-only decrypt) and generates `<field>_blind` (`⌘4B`) for `sealed + blind` fields. |

---

## 2. Complete Example: Zero-PII Register, Login & Admin Portal

```text
app "SecurePortal"

security {
  xss_escape: true
  csrf: true
  vault_pk: "ailanm_pk_YOUR_PUBLIC_KEY"
}

vault users {
  name:      sealed
  email:     sealed + blind
  pass_hash: secret
  role:      public
}

// Public registration: password is ephemeral, email/name auto-sealed with ◈VAULT1
zone public -> POST "/api/register" {
  let pw: ephemeral = req.password
  ensure len(pw) >= 12 else deny 400 "Password must be at least 12 characters"

  let existing = db.count("users", { email_blind: blind(req.email) })
  ensure existing == 0 else deny 409 "Account already exists"

  commit users.put({
    name:      req.name,
    email:     req.email,
    pass_hash: hash.argon2id(pw),
    role:      "member"
  })

  audit "register", "new_user"
  emit { ok: true }
}

// Public login: lookup via 128-bit keyed blind index (zero plaintext email in DB)
zone public -> POST "/api/login" {
  let pw: ephemeral = req.password
  let rows = db.select("users", { email_blind: blind(req.email), _limit: 1 })
  ensure len(rows) == 1 else deny 401 "Invalid credentials"

  let u = rows.0
  ensure hash.verify(pw, u.pass_hash) == 1 else deny 401 "Invalid credentials"

  session.issue u.id, u.role
  emit { ok: true, role: u.role }
}

// Member-only logout (auto-protected with fail-closed 401 guard)
zone member -> POST "/api/logout" {
  session.clear
  emit { ok: true }
}

// Admin-only endpoint (auto-protected with fail-closed 403 guard)
zone admin -> GET "/api/admin/users" {
  let rows = db.select("users", { _limit: 50 })
  emit { ok: true, count: len(rows), items: rows }
}
```

---

## 3. CLI Workflow

```bash
# Print the built-in .ail language specification
ailanm spec --ail

# Validate syntax & compile-time zero-trust security rules
ailanm check -i app.ail

# Dry-run test all GET routes against an in-memory SQLite DB
ailanm test -i app.ail

# Compile .ail into canonical ◈IR1 (optional inspection)
ailanm compile -i app.ail -o app.ir1          # .ail -> ◈IR1
ailanm compile -i app.ir1 --ail -o app.ail    # ◈IR1 -> .ail

# Blind-seal directly from .ail into encrypted ◈AIW2 Braille (no secret key needed)
ailanm seal -i app.ail --seal-pk ailanm_spk_... -o app.aiw

# Owner-only offline decompilation back to readable .ail
ailanm unseal -i app.aiw --ail
```

## Multi-File Modules (`import`) & Folder Recovery (v0.3.0)

Split large `.ail` apps across clean subdirectories using top-level `import`:

```ail
app "MySaaS"
security { xss_escape: true, csrf: true }

import "models/users.ail"
import "routes/auth.ail"
import "routes/admin.ail"
```

- **Compile-Time Safety (`[E004]`):** Blocks `..`, absolute paths, backslashes, symlink escapes outside the project directory, circular imports, depth > 16, and > 64 files.
- **One-Command Recovery:** `ailanm seal -i app.ail -o app.aiw` preserves relative module paths *inside* the encrypted `.aiw` payload (use `--strip-paths` to omit them). Recover the exact folder tree anytime with:
  ```bash
  ailanm unseal -i app.aiw --ail --out-dir ./recovered_src
  ```

## Atomic Transactions (`tx { ... }`) (v0.3.0)

Wrap multi-step database mutations in `tx { ... }` (`⌘58{...}` in `◈IR1`) for ACID atomicity with zero raw SQL:

```ail
zone admin -> POST "/admin/users/:id/update" {
  let target_id = param.id
  let new_role = body.role
  tx {
    db.update "users", { id: target_id }, { role: new_role }
    audit "admin.role_change", concat(session.user, " -> ", target_id, ":", new_role)
    session.revoke target_id
  }
  emit { ok: true }
}
```

- Any runtime error or `deny` (`HTTP >= 400`) inside `tx { ... }` automatically triggers `ROLLBACK` on both SQLite (`BEGIN IMMEDIATE`) and PostgreSQL (`BEGIN`).

## Zero-Trust Admin User Management Panel Pattern

Combine `zone admin`, `vault`, `tx { ... }`, `session.revoke`, and `row_mac` / `--encrypt-db`:
- **Route Isolation:** Every `/admin/*` route starts with `zone admin -> ...` (compile-time fail-closed `403 Forbidden` for non-admin sessions).
- **DB Tamper Blocking:** Even with direct DB file access, nobody can promote themselves to `admin` without the Master Token / Seal SK because `row_mac` verification fails closed on read.
- **Immediate Session Cut:** Password resets, role downgrades, and user deletions call `session.revoke target_id` inside `tx { ... }` so active cookies/WebSockets are invalidated immediately.
