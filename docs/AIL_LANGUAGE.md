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
