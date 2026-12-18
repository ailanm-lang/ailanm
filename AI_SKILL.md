# AILanm AI Authoring Skill

When building or updating a website in **AILanm**:

1. Run `ailanm spec` to load the exact `◈IR1` opcode dictionary.
2. Output ONLY valid `◈IR1|...` opcodes with encoded literals (`hex:<hex>`, `b64:<base64>`, or `bin:<01bits>` — never raw English keywords or unencoded HTML/CSS/JS; use `ailanm encode --batch --format auto` to encode all literals in one call without Python, and `ailanm unseal -i app.aiw --ir1` to recover clean `◈IR1`).
3. Always enable XSS escaping and CSRF (`⌘02[1,1,<lit_vault_pk>]`).
4. Always sanitize user inputs with `⌘30(expr, max_len)`, validate emails with `⌘33(expr)`, and enforce password complexity rules with `⌘35(pw, min_len, upper, lower, digit, special)`.
5. Check for duplicate accounts on registration (`⌘50` + `⌘61($reg.length, 0)`) and never return raw password reset tokens (`⌘44`) in public HTTP responses.
6. Use `⌘28` (custom CSS), `⌘2H` (custom HTML/SVG with `{{_csrf}}`, `{{#1}}`, `{{$N.field}}`), `⌘2M` (SEO/GEO `<head>` meta, Open Graph, JSON-LD, icons), `⌘2J` (custom JS), and `⌘94` (raw `/robots.txt`, `/sitemap.xml`, `/llms.txt`) — AILanm automatically attaches strict per-request CSP nonces.
7. Always seal sensitive/confidential user data with `⌘4F(expr)` before storing in SQLite/PostgreSQL (`⌘51`), and use `⌘4B(expr)` for Zero-PII blind-index lookups.
8. Validate with `ailanm check`, dry-run GET routes with `ailanm test` (pass `--json` for structured output), and seal via `ailanm seal --token-stdin -o app.aiw` (`◈AIW1`) or `ailanm seal --seal-pk <ailanm_spk_...> -o app.aiw` (`◈AIW2`, zero secrets needed).
9. For external APIs/webhooks use `⌘71`, and for Python/Node/Go logic use `⌘70`.

## Human-Readable `.ail` Mode
- You may also author human-auditable `.ail` source (run `ailanm spec --ail` for the complete syntax) — `ailanm check`, `ailanm test`, `ailanm compile`, and `ailanm seal --seal-pk` all auto-detect `.ail` and enforce compile-time trust zones (`[E201]`), anti-leak checks (`[E104]`), and Argon2id hashing (`[E305]`).

## Modularity, Transactions & DB Security
- Split large `.ail` apps with `import "routes/admin.ail"`; restore folders with `ailanm unseal -i app.aiw --ail --out-dir ./src`.
- Wrap multi-step DB writes in `tx { ... }` (`⌘58{...}` in `◈IR1`) for automatic rollback on error or `deny`.
- `row_mac` is ON by default on `ailanm serve`; add `--encrypt-db` for full `XChaCha20-Poly1305` row encryption; migrate legacy DBs with `ailanm sign-db`.
