# Contributing to AILanm

Thank you for helping improve **AILanm**!

## Development Setup

```bash
git clone https://github.com/ailanm-lang/ailanm.git
cd ailanm
cargo clippy --all-targets -- -D warnings
cargo test --locked
```

## Pull Request Checklist

1. Run `cargo clippy --all-targets -- -D warnings` with **zero warnings**.
2. Run `cargo test --locked` and add unit tests for any new opcode, CLI flag, or security guard.
3. Keep `src/ir.rs` (`print_ai_spec()`), `src/ail.rs` (`print_ail_spec()`), `docs/AIL_LANGUAGE.md`, `docs/AI_REFERENCE.md`, and `AI_SKILL.md` in sync whenever opcodes, `.ail` syntax, or CLI flags change.
4. Never commit `.aiw`, `.db`, `.pid`, `.log`, or secret key material.
5. For security vulnerabilities, please follow [SECURITY.md](SECURITY.md) instead of opening a public issue.
