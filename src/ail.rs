use crate::ir::{self, AppProgram, CronJob, Expr, LogicalOp, Route, Stmt, UserFn};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Component, Path, PathBuf};

const MAX_IMPORT_DEPTH: usize = 16;
const MAX_IMPORT_FILES: usize = 64;

/// Strictly validates a relative `.ail` module path (blocks path traversal,
/// absolute paths, backslashes, drive prefixes, null bytes, and non-`.ail` files).
pub fn is_safe_rel_ail_path(p: &str) -> bool {
    if p.is_empty() || p.len() > 256 || !p.ends_with(".ail") {
        return false;
    }
    if p.starts_with('/') || p.contains('\\') || p.contains('\0') || p.contains(':') {
        return false;
    }
    if p.split('/').any(|seg| seg.is_empty() || seg == "." || seg == "..") {
        return false;
    }
    if !p
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'.'))
    {
        return false;
    }
    let mut has_normal = false;
    for comp in Path::new(p).components() {
        match comp {
            Component::Normal(_) => has_normal = true,
            _ => return false,
        }
    }
    has_normal
}

struct ImportCtx {
    base_dir: Option<PathBuf>,
    root_canon: Option<PathBuf>,
    visited: HashSet<PathBuf>,
    active_stack: Vec<PathBuf>,
    depth: usize,
}

impl ImportCtx {
    fn new(base_dir: Option<&Path>) -> Self {
        let base = base_dir.map(|p| p.to_path_buf());
        let root_canon = base.as_ref().and_then(|p| std::fs::canonicalize(p).ok());
        Self {
            base_dir: base,
            root_canon,
            visited: HashSet::new(),
            active_stack: Vec::new(),
            depth: 0,
        }
    }
}

struct ProgramAccum {
    app_name: String,
    xss_escape: bool,
    csrf: bool,
    vault_pk: String,
    routes: Vec<Route>,
    crons: Vec<CronJob>,
    fns: Vec<UserFn>,
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Ident(String),
    Str(String),
    Int(i64),
    Float(f64),
    Arrow,    // ->
    EqEq,     // ==
    NotEq,    // !=
    GtEq,     // >=
    LtEq,     // <=
    AndAnd,   // &&
    OrOr,     // ||
    Plus,     // +
    Minus,    // -
    Star,     // *
    Slash,    // /
    Percent,  // %
    Bang,     // !
    Eq,       // =
    Gt,       // >
    Lt,       // <
    LBrace,   // {
    RBrace,   // }
    LParen,   // (
    RParen,   // )
    LBracket, // [
    RBracket, // ]
    Comma,    // ,
    Colon,    // :
    Semi,     // ;
    Dot,      // .
    Eof,
}

#[derive(Debug, Clone)]
struct Token {
    kind: Tok,
    line: usize,
}

fn err_at(code: &str, line: usize, msg: impl Into<String>) -> String {
    format!("error[{}] (line {}): {}", code, line, msg.into())
}

fn tokenize(src: &str) -> Result<Vec<Token>, String> {
    let chars: Vec<char> = src.chars().collect();
    let n = chars.len();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut out = Vec::new();

    while i < n {
        let c = chars[i];
        if c == '\n' {
            line += 1;
            i += 1;
            continue;
        }
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        // Line comment //
        if c == '/' && i + 1 < n && chars[i + 1] == '/' {
            i += 2;
            while i < n && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        // Block comment /* ... */
        if c == '/' && i + 1 < n && chars[i + 1] == '*' {
            let start_line = line;
            i += 2;
            let mut closed = false;
            while i + 1 < n {
                if chars[i] == '\n' {
                    line += 1;
                }
                if chars[i] == '*' && chars[i + 1] == '/' {
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err(err_at("E001", start_line, "unterminated block comment"));
            }
            continue;
        }
        // String literal "..."
        if c == '"' {
            let start_line = line;
            i += 1;
            let mut s = String::new();
            let mut closed = false;
            while i < n {
                let ch = chars[i];
                if ch == '"' {
                    i += 1;
                    closed = true;
                    break;
                }
                if ch == '\\' {
                    i += 1;
                    if i >= n {
                        return Err(err_at("E001", start_line, "unterminated string escape"));
                    }
                    match chars[i] {
                        'n' => s.push('\n'),
                        'r' => s.push('\r'),
                        't' => s.push('\t'),
                        '"' => s.push('"'),
                        '\\' => s.push('\\'),
                        other => s.push(other),
                    }
                    i += 1;
                } else {
                    if ch == '\n' {
                        line += 1;
                    }
                    s.push(ch);
                    i += 1;
                }
            }
            if !closed {
                return Err(err_at("E001", start_line, "unterminated string literal"));
            }
            out.push(Token {
                kind: Tok::Str(s),
                line: start_line,
            });
            continue;
        }
        // Numbers
        if c.is_ascii_digit() {
            let start = i;
            let mut is_float = false;
            while i < n && chars[i].is_ascii_digit() {
                i += 1;
            }
            if i + 1 < n && chars[i] == '.' && chars[i + 1].is_ascii_digit() {
                is_float = true;
                i += 1;
                while i < n && chars[i].is_ascii_digit() {
                    i += 1;
                }
            }
            let num_str: String = chars[start..i].iter().collect();
            if is_float {
                let f = num_str
                    .parse::<f64>()
                    .map_err(|_| err_at("E001", line, format!("invalid float '{}'", num_str)))?;
                out.push(Token {
                    kind: Tok::Float(f),
                    line,
                });
            } else {
                let v = num_str
                    .parse::<i64>()
                    .map_err(|_| err_at("E001", line, format!("invalid integer '{}'", num_str)))?;
                out.push(Token {
                    kind: Tok::Int(v),
                    line,
                });
            }
            continue;
        }
        // Identifiers / keywords
        if c.is_ascii_alphabetic() || c == '_' {
            let start = i;
            while i < n && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                i += 1;
            }
            let ident: String = chars[start..i].iter().collect();
            out.push(Token {
                kind: Tok::Ident(ident),
                line,
            });
            continue;
        }
        // Two-char operators
        if i + 1 < n {
            let two = (c, chars[i + 1]);
            let matched = match two {
                ('-', '>') => Some(Tok::Arrow),
                ('=', '=') => Some(Tok::EqEq),
                ('!', '=') => Some(Tok::NotEq),
                ('>', '=') => Some(Tok::GtEq),
                ('<', '=') => Some(Tok::LtEq),
                ('&', '&') => Some(Tok::AndAnd),
                ('|', '|') => Some(Tok::OrOr),
                _ => None,
            };
            if let Some(kind) = matched {
                out.push(Token { kind, line });
                i += 2;
                continue;
            }
        }
        // Single-char punctuation/operators
        let kind = match c {
            '+' => Tok::Plus,
            '-' => Tok::Minus,
            '*' => Tok::Star,
            '/' => Tok::Slash,
            '%' => Tok::Percent,
            '!' => Tok::Bang,
            '=' => Tok::Eq,
            '>' => Tok::Gt,
            '<' => Tok::Lt,
            '{' => Tok::LBrace,
            '}' => Tok::RBrace,
            '(' => Tok::LParen,
            ')' => Tok::RParen,
            '[' => Tok::LBracket,
            ']' => Tok::RBracket,
            ',' => Tok::Comma,
            ':' => Tok::Colon,
            ';' => Tok::Semi,
            '.' => Tok::Dot,
            other => {
                return Err(err_at(
                    "E001",
                    line,
                    format!("unexpected character '{}'", other),
                ));
            }
        };
        out.push(Token { kind, line });
        i += 1;
    }

    out.push(Token {
        kind: Tok::Eof,
        line,
    });
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VaultFieldKind {
    Public,
    Sealed,
    SealedBlind,
    Secret,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VarTaint {
    Public,
    Sealed,
    Ephemeral,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TrustZone {
    Public,
    Member,
    Admin,
    Role(String),
}

struct Scope {
    vars: HashMap<String, (usize, VarTaint)>,
    next_reg: usize,
}

impl Scope {
    fn new() -> Self {
        Self {
            vars: HashMap::new(),
            next_reg: 0,
        }
    }

    fn alloc(&mut self, name: &str, taint: VarTaint, line: usize) -> Result<usize, String> {
        if let Some(&(reg, _)) = self.vars.get(name) {
            self.vars.insert(name.to_string(), (reg, taint));
            return Ok(reg);
        }
        if self.next_reg >= 100 {
            return Err(err_at(
                "E003",
                line,
                "exceeded maximum 100 local variables ($0..$99) in scope",
            ));
        }
        let reg = self.next_reg;
        self.next_reg += 1;
        self.vars.insert(name.to_string(), (reg, taint));
        Ok(reg)
    }

    fn lookup(&self, name: &str) -> Option<(usize, VarTaint)> {
        self.vars.get(name).copied()
    }
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    vaults: HashMap<String, HashMap<String, VaultFieldKind>>,
    depth: usize,
    current_module: Option<String>,
}

impl Parser {
    fn new(tokens: Vec<Token>) -> Self {
        Self {
            tokens,
            pos: 0,
            vaults: HashMap::new(),
            depth: 0,
            current_module: None,
        }
    }

    fn peek(&self) -> &Tok {
        &self.tokens[self.pos].kind
    }

    fn line(&self) -> usize {
        self.tokens[self.pos].line
    }

    fn advance(&mut self) -> Token {
        let tok = self.tokens[self.pos].clone();
        if self.pos + 1 < self.tokens.len() {
            self.pos += 1;
        }
        tok
    }

    fn is_ident(&self, kw: &str) -> bool {
        matches!(self.peek(), Tok::Ident(s) if s == kw)
    }

    fn eat_ident(&mut self, kw: &str) -> bool {
        if self.is_ident(kw) {
            self.advance();
            true
        } else {
            false
        }
    }

    fn expect(&mut self, expected: Tok, label: &str) -> Result<usize, String> {
        let ln = self.line();
        if *self.peek() == expected {
            self.advance();
            Ok(ln)
        } else {
            Err(err_at(
                "E001",
                ln,
                format!("expected {}, found {:?}", label, self.peek()),
            ))
        }
    }

    fn expect_ident(&mut self, label: &str) -> Result<(String, usize), String> {
        let ln = self.line();
        match self.peek().clone() {
            Tok::Ident(s) => {
                self.advance();
                Ok((s, ln))
            }
            other => Err(err_at(
                "E001",
                ln,
                format!("expected {}, found {:?}", label, other),
            )),
        }
    }

    fn expect_str(&mut self, label: &str) -> Result<(String, usize), String> {
        let ln = self.line();
        match self.peek().clone() {
            Tok::Str(s) => {
                self.advance();
                Ok((s, ln))
            }
            other => Err(err_at(
                "E001",
                ln,
                format!("expected {} string, found {:?}", label, other),
            )),
        }
    }

    fn expect_int(&mut self, label: &str) -> Result<(i64, usize), String> {
        let ln = self.line();
        match self.peek().clone() {
            Tok::Int(v) => {
                self.advance();
                Ok((v, ln))
            }
            other => Err(err_at(
                "E001",
                ln,
                format!("expected {} integer, found {:?}", label, other),
            )),
        }
    }

    fn eat_optional_semi(&mut self) {
        while *self.peek() == Tok::Semi {
            self.advance();
        }
    }

    fn parse_program(&mut self, base_dir: Option<&Path>) -> Result<AppProgram, String> {
        let mut accum = ProgramAccum {
            app_name: String::new(),
            xss_escape: true,
            csrf: true,
            vault_pk: String::new(),
            routes: Vec::new(),
            crons: Vec::new(),
            fns: Vec::new(),
        };
        let mut import_ctx = ImportCtx::new(base_dir);
        self.parse_module_items(&mut accum, &mut import_ctx)?;

        if accum.app_name.is_empty() {
            return Err(err_at(
                "E001",
                1,
                "missing 'app \"Name\"' declaration at top of .ail file",
            ));
        }
        if accum.routes.is_empty() {
            return Err(err_at(
                "E001",
                1,
                "at least one 'zone ... -> METHOD \"/path\"' route is required",
            ));
        }

        Ok(AppProgram {
            name: accum.app_name,
            xss_escape: accum.xss_escape,
            csrf: accum.csrf,
            vault_pk: accum.vault_pk,
            routes: accum.routes,
            crons: accum.crons,
            fns: accum.fns,
        })
    }

    fn parse_module_items(
        &mut self,
        accum: &mut ProgramAccum,
        import_ctx: &mut ImportCtx,
    ) -> Result<(), String> {
        while *self.peek() != Tok::Eof {
            self.eat_optional_semi();
            if *self.peek() == Tok::Eof {
                break;
            }
            let ln = self.line();
            if self.eat_ident("app") {
                let (name, _) = self.expect_str("app name")?;
                accum.app_name = name;
                self.eat_optional_semi();
            } else if self.eat_ident("import") {
                let (rel_path, iln) = self.expect_str("import module path")?;
                self.eat_optional_semi();
                if !is_safe_rel_ail_path(&rel_path) {
                    return Err(err_at(
                        "E004",
                        iln,
                        format!(
                            "unsafe import path '{}' (must be a clean relative .ail path without '..' or leading '/')",
                            rel_path
                        ),
                    ));
                }
                let (Some(base_dir), Some(root_canon)) =
                    (import_ctx.base_dir.clone(), import_ctx.root_canon.clone())
                else {
                    return Err(err_at(
                        "E004",
                        iln,
                        format!(
                            "cannot resolve import '{}' without a filesystem base directory",
                            rel_path
                        ),
                    ));
                };
                if import_ctx.depth >= MAX_IMPORT_DEPTH {
                    return Err(err_at(
                        "E004",
                        iln,
                        format!("import depth limit ({}) exceeded at '{}'", MAX_IMPORT_DEPTH, rel_path),
                    ));
                }
                if import_ctx.visited.len() >= MAX_IMPORT_FILES {
                    return Err(err_at(
                        "E004",
                        iln,
                        format!("import file limit ({}) exceeded at '{}'", MAX_IMPORT_FILES, rel_path),
                    ));
                }
                let joined = base_dir.join(&rel_path);
                let canon = std::fs::canonicalize(&joined).map_err(|e| {
                    err_at(
                        "E004",
                        iln,
                        format!("failed to resolve import '{}': {}", rel_path, e),
                    )
                })?;
                if !canon.starts_with(&root_canon) {
                    return Err(err_at(
                        "E004",
                        iln,
                        format!(
                            "import '{}' escapes project root via symlink (blocked)",
                            rel_path
                        ),
                    ));
                }
                if import_ctx.active_stack.contains(&canon) {
                    return Err(err_at(
                        "E004",
                        iln,
                        format!("circular import detected for '{}'", rel_path),
                    ));
                }
                if import_ctx.visited.contains(&canon) {
                    continue;
                }
                import_ctx.visited.insert(canon.clone());
                import_ctx.active_stack.push(canon.clone());
                import_ctx.depth += 1;

                let child_src = std::fs::read_to_string(&canon).map_err(|e| {
                    err_at(
                        "E004",
                        iln,
                        format!("failed to read imported file '{}': {}", rel_path, e),
                    )
                })?;
                let child_tokens = tokenize(&child_src)
                    .map_err(|e| format!("in imported module '{}': {}", rel_path, e))?;
                let mut child = Parser::new(child_tokens);
                child.vaults = self.vaults.clone();
                child.current_module = Some(rel_path.clone());
                let res = child.parse_module_items(accum, import_ctx);

                import_ctx.depth -= 1;
                import_ctx.active_stack.pop();
                res.map_err(|e| format!("in imported module '{}': {}", rel_path, e))?;
                self.vaults = child.vaults;
            } else if self.eat_ident("security") {
                self.expect(Tok::LBrace, "'{'")?;
                while *self.peek() != Tok::RBrace && *self.peek() != Tok::Eof {
                    let (key, kln) = self.expect_ident("security option")?;
                    self.expect(Tok::Colon, "':'")?;
                    match key.as_str() {
                        "xss_escape" => accum.xss_escape = self.parse_bool_lit()?,
                        "csrf" => accum.csrf = self.parse_bool_lit()?,
                        "vault_pk" => {
                            let (pk, _) = self.expect_str("vault public key")?;
                            accum.vault_pk = pk;
                        }
                        other => {
                            return Err(err_at(
                                "E002",
                                kln,
                                format!("unknown security option '{}'", other),
                            ));
                        }
                    }
                    if *self.peek() == Tok::Comma || *self.peek() == Tok::Semi {
                        self.advance();
                    }
                }
                self.expect(Tok::RBrace, "'}'")?;
            } else if self.eat_ident("vault") {
                self.parse_vault_decl()?;
            } else if self.eat_ident("fn") {
                accum.fns.push(self.parse_fn_decl()?);
            } else if self.eat_ident("cron") {
                accum.crons.push(self.parse_cron_decl()?);
            } else if self.eat_ident("zone") {
                accum.routes.push(self.parse_zone_route()?);
            } else if matches!(
                self.peek(),
                Tok::Ident(s) if matches!(s.as_str(), "route" | "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "WS")
            ) {
                return Err(err_at(
                    "E201",
                    ln,
                    "missing trust zone declaration; every route must start with 'zone public|member|admin|role(\"...\") -> METHOD \"/path\"'",
                ));
            } else {
                return Err(err_at(
                    "E001",
                    ln,
                    format!("unexpected top-level token {:?}", self.peek()),
                ));
            }
        }
        Ok(())
    }

    fn parse_bool_lit(&mut self) -> Result<bool, String> {
        let ln = self.line();
        match self.peek().clone() {
            Tok::Ident(s) if s == "true" => {
                self.advance();
                Ok(true)
            }
            Tok::Ident(s) if s == "false" => {
                self.advance();
                Ok(false)
            }
            Tok::Int(1) => {
                self.advance();
                Ok(true)
            }
            Tok::Int(0) => {
                self.advance();
                Ok(false)
            }
            other => Err(err_at(
                "E001",
                ln,
                format!("expected true/false, found {:?}", other),
            )),
        }
    }

    fn parse_vault_decl(&mut self) -> Result<(), String> {
        let (table_name, _) = self.expect_ident("vault table name")?;
        self.expect(Tok::LBrace, "'{'")?;
        let mut fields = HashMap::new();
        while *self.peek() != Tok::RBrace && *self.peek() != Tok::Eof {
            let (fname, fln) = self.expect_ident("vault field name")?;
            self.expect(Tok::Colon, "':'")?;
            let (kind_kw, kln) = self.expect_ident("field security classification")?;
            let mut kind = match kind_kw.as_str() {
                "public" => VaultFieldKind::Public,
                "sealed" => VaultFieldKind::Sealed,
                "secret" => VaultFieldKind::Secret,
                other => {
                    return Err(err_at(
                        "E002",
                        kln,
                        format!(
                            "unknown vault field classification '{}' (expected public, sealed, or secret)",
                            other
                        ),
                    ));
                }
            };
            // Optional trailing type word like `text` or `argon2id`
            if matches!(self.peek(), Tok::Ident(s) if matches!(s.as_str(), "text" | "int" | "argon2id")) {
                self.advance();
            }
            // Optional `+ blind` on sealed fields
            if *self.peek() == Tok::Plus {
                self.advance();
                let (mod_kw, mln) = self.expect_ident("'blind'")?;
                if mod_kw != "blind" {
                    return Err(err_at(
                        "E002",
                        mln,
                        format!("unknown field modifier '+ {}' (expected '+ blind')", mod_kw),
                    ));
                }
                if kind != VaultFieldKind::Sealed {
                    return Err(err_at(
                        "E306",
                        fln,
                        "'+ blind' modifier is only valid on 'sealed' vault fields",
                    ));
                }
                kind = VaultFieldKind::SealedBlind;
            }
            fields.insert(fname, kind);
            if *self.peek() == Tok::Comma || *self.peek() == Tok::Semi {
                self.advance();
            }
        }
        self.expect(Tok::RBrace, "'}'")?;
        self.vaults.insert(table_name, fields);
        Ok(())
    }

    fn parse_fn_decl(&mut self) -> Result<UserFn, String> {
        let (name, _) = self.expect_ident("function name")?;
        let mut scope = Scope::new();
        self.expect(Tok::LParen, "'('")?;
        while *self.peek() != Tok::RParen && *self.peek() != Tok::Eof {
            let (param, pln) = self.expect_ident("parameter name")?;
            let mut taint = VarTaint::Public;
            if *self.peek() == Tok::Colon {
                self.advance();
                taint = self.parse_var_taint()?;
            }
            scope.alloc(&param, taint, pln)?;
            if *self.peek() == Tok::Comma {
                self.advance();
            } else {
                break;
            }
        }
        self.expect(Tok::RParen, "')'")?;
        let body = self.parse_block(&mut scope)?;
        Ok(UserFn { name, body, source_module: self.current_module.clone() })
    }

    fn parse_cron_decl(&mut self) -> Result<CronJob, String> {
        let (secs, sln) = self.expect_int("cron interval seconds")?;
        if secs <= 0 {
            return Err(err_at("E001", sln, "cron interval must be > 0 seconds"));
        }
        let mut scope = Scope::new();
        let body = self.parse_block(&mut scope)?;
        Ok(CronJob {
            interval_secs: secs as u64,
            body,
            source_module: self.current_module.clone(),
        })
    }

    fn parse_zone_route(&mut self) -> Result<Route, String> {
        let (zone_kw, zln) = self.expect_ident("trust zone (public, member, admin, role)")?;
        let zone = match zone_kw.as_str() {
            "public" => TrustZone::Public,
            "member" => TrustZone::Member,
            "admin" => TrustZone::Admin,
            "role" => {
                self.expect(Tok::LParen, "'('")?;
                let (rname, _) = self.expect_str("role name")?;
                self.expect(Tok::RParen, "')'")?;
                TrustZone::Role(rname)
            }
            other => {
                return Err(err_at(
                    "E201",
                    zln,
                    format!(
                        "unknown trust zone '{}' (expected public, member, admin, or role(\"...\"))",
                        other
                    ),
                ));
            }
        };
        self.expect(Tok::Arrow, "'->'")?;
        let (method, mln) = self.expect_ident("HTTP method (GET, POST, PUT, DELETE, PATCH, WS)")?;
        let (is_post, extra_method) = match method.as_str() {
            "GET" => (false, None),
            "POST" => (true, None),
            "PUT" => (true, Some("PUT".to_string())),
            "DELETE" => (true, Some("DELETE".to_string())),
            "PATCH" => (true, Some("PATCH".to_string())),
            "WS" => (false, Some("WS".to_string())),
            other => {
                return Err(err_at(
                    "E001",
                    mln,
                    format!("unsupported route method '{}'", other),
                ));
            }
        };
        let (path, _) = self.expect_str("route path")?;
        let mut scope = Scope::new();
        let raw_body = self.parse_block(&mut scope)?;

        // Fail-closed compile-time trust zone enforcement
        let body = match zone {
            TrustZone::Public => raw_body,
            TrustZone::Member => vec![Stmt::IfElse {
                cond: Expr::Call {
                    op: 0x7D, // !=
                    args: vec![Expr::SessionUser, Expr::HexStr(String::new())],
                },
                then_branch: raw_body,
                else_branch: vec![Stmt::HttpStatus(401, Expr::HexStr("Unauthorized".into()))],
            }],
            TrustZone::Admin => vec![Stmt::IfElse {
                cond: Expr::Call {
                    op: 0x6A, // AND
                    args: vec![
                        Expr::Call {
                            op: 0x7D,
                            args: vec![Expr::SessionUser, Expr::HexStr(String::new())],
                        },
                        Expr::Call {
                            op: 0x61, // ==
                            args: vec![Expr::SessionRole, Expr::HexStr("admin".into())],
                        },
                    ],
                },
                then_branch: raw_body,
                else_branch: vec![Stmt::HttpStatus(403, Expr::HexStr("Forbidden".into()))],
            }],
            TrustZone::Role(role_name) => vec![Stmt::IfElse {
                cond: Expr::Call {
                    op: 0x6A,
                    args: vec![
                        Expr::Call {
                            op: 0x7D,
                            args: vec![Expr::SessionUser, Expr::HexStr(String::new())],
                        },
                        Expr::Call {
                            op: 0x61,
                            args: vec![Expr::SessionRole, Expr::HexStr(role_name)],
                        },
                    ],
                },
                then_branch: raw_body,
                else_branch: vec![Stmt::HttpStatus(403, Expr::HexStr("Forbidden".into()))],
            }],
        };

        Ok(Route {
            is_post,
            extra_method,
            path,
            body,
            source_module: self.current_module.clone(),
        })
    }

    fn parse_var_taint(&mut self) -> Result<VarTaint, String> {
        let (kw, ln) = self.expect_ident("type classification (public, sealed, ephemeral)")?;
        let t = match kw.as_str() {
            "public" => VarTaint::Public,
            "sealed" => VarTaint::Sealed,
            "ephemeral" => VarTaint::Ephemeral,
            other => {
                return Err(err_at(
                    "E002",
                    ln,
                    format!(
                        "unknown variable classification '{}' (expected public, sealed, or ephemeral)",
                        other
                    ),
                ));
            }
        };
        if matches!(self.peek(), Tok::Ident(s) if s == "text") {
            self.advance();
        }
        Ok(t)
    }

    fn parse_block(&mut self, scope: &mut Scope) -> Result<Vec<Stmt>, String> {
        self.depth += 1;
        if self.depth > 24 {
            return Err(err_at(
                "E004",
                self.line(),
                "maximum block nesting depth (24) exceeded",
            ));
        }
        self.expect(Tok::LBrace, "'{'")?;
        let stmts = self.parse_stmt_seq(scope)?;
        self.expect(Tok::RBrace, "'}'")?;
        self.depth -= 1;
        Ok(stmts)
    }

    fn parse_stmt_seq(&mut self, scope: &mut Scope) -> Result<Vec<Stmt>, String> {
        let mut stmts = Vec::new();
        while *self.peek() != Tok::RBrace && *self.peek() != Tok::Eof {
            self.eat_optional_semi();
            if *self.peek() == Tok::RBrace || *self.peek() == Tok::Eof {
                break;
            }
            if self.eat_ident("ensure") {
                let (cond, _) = self.parse_expr(scope)?;
                if !self.eat_ident("else") {
                    return Err(err_at("E001", self.line(), "expected 'else' after ensure condition"));
                }
                if !self.eat_ident("deny") {
                    return Err(err_at("E001", self.line(), "expected 'deny <status> <msg>' after 'ensure ... else'"));
                }
                let (code, cln) = self.expect_int("HTTP status code")?;
                if !(100..=599).contains(&code) {
                    return Err(err_at("E001", cln, "HTTP status code must be 100..=599"));
                }
                let (msg_expr, msg_taint) = self.parse_expr(scope)?;
                self.check_no_sensitive_output(msg_taint, cln, "deny")?;
                self.eat_optional_semi();
                // Fail-closed: remaining statements only run if condition holds!
                let rest = self.parse_stmt_seq(scope)?;
                stmts.push(Stmt::IfElse {
                    cond,
                    then_branch: rest,
                    else_branch: vec![Stmt::HttpStatus(code as u16, msg_expr)],
                });
                return Ok(stmts);
            }
            let stmt = self.parse_single_stmt(scope)?;
            stmts.push(stmt);
            self.eat_optional_semi();
        }
        Ok(stmts)
    }

    fn check_no_sensitive_output(
        &self,
        taint: VarTaint,
        line: usize,
        sink: &str,
    ) -> Result<(), String> {
        match taint {
            VarTaint::Public => Ok(()),
            VarTaint::Sealed => Err(err_at(
                "E104",
                line,
                format!(
                    "cannot emit or output 'sealed' data in '{}' (data leak prevented at compile time)",
                    sink
                ),
            )),
            VarTaint::Ephemeral => Err(err_at(
                "E104",
                line,
                format!(
                    "cannot emit or output 'ephemeral' secret in '{}' (data leak prevented at compile time)",
                    sink
                ),
            )),
        }
    }

    fn parse_single_stmt(&mut self, scope: &mut Scope) -> Result<Stmt, String> {
        let ln = self.line();
        if self.eat_ident("tx") {
            let body = self.parse_block(scope)?;
            return Ok(Stmt::DbTx(body));
        }
        if self.eat_ident("let") {
            let (var_name, vln) = self.expect_ident("variable name")?;
            let mut declared_taint: Option<VarTaint> = None;
            if *self.peek() == Tok::Colon {
                self.advance();
                declared_taint = Some(self.parse_var_taint()?);
            }
            self.expect(Tok::Eq, "'='")?;

            // Special statement-producing RHS forms: db.select, db.count, bridge.call, http.fetch, smtp.send, call
            if self.is_ident("db") {
                let save_pos = self.pos;
                self.advance();
                if *self.peek() == Tok::Dot {
                    self.advance();
                    if self.eat_ident("select") {
                        self.expect(Tok::LParen, "'('")?;
                        let (tbl, _) = self.expect_str_or_ident("table name")?;
                        self.expect(Tok::Comma, "','")?;
                        let (filter, _) = self.parse_expr(scope)?;
                        self.expect(Tok::RParen, "')'")?;
                        let reg = scope.alloc(&var_name, declared_taint.unwrap_or(VarTaint::Public), vln)?;
                        return Ok(Stmt::DbSelect { reg, table: tbl, filter });
                    }
                    if self.eat_ident("count") {
                        self.expect(Tok::LParen, "'('")?;
                        let (tbl, _) = self.expect_str_or_ident("table name")?;
                        self.expect(Tok::Comma, "','")?;
                        let (filter, _) = self.parse_expr(scope)?;
                        self.expect(Tok::RParen, "')'")?;
                        let reg = scope.alloc(&var_name, declared_taint.unwrap_or(VarTaint::Public), vln)?;
                        return Ok(Stmt::DbCount { reg, table: tbl, filter });
                    }
                }
                self.pos = save_pos;
            }
            if self.is_ident("bridge") {
                self.advance();
                self.expect(Tok::Dot, "'.'")?;
                if !self.eat_ident("call") {
                    return Err(err_at("E001", self.line(), "expected 'bridge.call(...)'"));
                }
                self.expect(Tok::LParen, "'('")?;
                let (bname, _) = self.expect_str("bridge name")?;
                self.expect(Tok::Comma, "','")?;
                let (payload, _) = self.parse_expr(scope)?;
                self.expect(Tok::RParen, "')'")?;
                let reg = scope.alloc(&var_name, declared_taint.unwrap_or(VarTaint::Public), vln)?;
                return Ok(Stmt::ExtBridge {
                    reg,
                    bridge: bname,
                    payload,
                });
            }
            if self.is_ident("http") {
                self.advance();
                self.expect(Tok::Dot, "'.'")?;
                if !self.eat_ident("fetch") {
                    return Err(err_at("E001", self.line(), "expected 'http.fetch(...)'"));
                }
                self.expect(Tok::LParen, "'('")?;
                let (meth, _) = self.expect_str("HTTP method")?;
                self.expect(Tok::Comma, "','")?;
                let (url, _) = self.parse_expr(scope)?;
                self.expect(Tok::Comma, "','")?;
                let (headers, _) = self.parse_expr(scope)?;
                self.expect(Tok::Comma, "','")?;
                let (body, _) = self.parse_expr(scope)?;
                self.expect(Tok::RParen, "')'")?;
                let reg = scope.alloc(&var_name, declared_taint.unwrap_or(VarTaint::Public), vln)?;
                return Ok(Stmt::HttpFetch {
                    reg,
                    method: meth,
                    url,
                    headers,
                    body,
                });
            }
            if self.is_ident("smtp") {
                self.advance();
                self.expect(Tok::Dot, "'.'")?;
                if !self.eat_ident("send") {
                    return Err(err_at("E001", self.line(), "expected 'smtp.send(...)'"));
                }
                self.expect(Tok::LParen, "'('")?;
                let (cfg, _) = self.parse_expr(scope)?;
                self.expect(Tok::Comma, "','")?;
                let (to, _) = self.parse_expr(scope)?;
                self.expect(Tok::Comma, "','")?;
                let (subject, _) = self.parse_expr(scope)?;
                self.expect(Tok::Comma, "','")?;
                let (body, _) = self.parse_expr(scope)?;
                self.expect(Tok::RParen, "')'")?;
                let reg = scope.alloc(&var_name, declared_taint.unwrap_or(VarTaint::Public), vln)?;
                return Ok(Stmt::SmtpSend {
                    reg,
                    cfg,
                    to,
                    subject,
                    body,
                });
            }
            if self.eat_ident("call") {
                let (fname, _) = self.expect_ident("function name")?;
                let args = self.parse_call_args(scope)?;
                let reg = scope.alloc(&var_name, declared_taint.unwrap_or(VarTaint::Public), vln)?;
                return Ok(Stmt::CallFn {
                    reg: Some(reg),
                    name: fname,
                    args,
                });
            }

            let (expr, expr_taint) = self.parse_expr(scope)?;
            let final_taint = match (declared_taint, expr_taint) {
                (Some(t), _) => t,
                (None, t) => t,
            };
            let reg = scope.alloc(&var_name, final_taint, vln)?;
            return Ok(Stmt::Assign(reg, expr));
        }

        if self.eat_ident("push") {
            let (var_name, vln) = self.expect_ident("array variable name")?;
            let (reg, _) = scope
                .lookup(&var_name)
                .ok_or_else(|| err_at("E002", vln, format!("undefined variable '{}'", var_name)))?;
            self.expect(Tok::Comma, "','")?;
            let (val, _) = self.parse_expr(scope)?;
            return Ok(Stmt::ArrayPush(reg, val));
        }

        if self.eat_ident("if") {
            let (cond, _) = self.parse_expr(scope)?;
            let then_branch = self.parse_block(scope)?;
            let else_branch = if self.eat_ident("else") {
                if self.is_ident("if") {
                    vec![self.parse_single_stmt(scope)?]
                } else {
                    self.parse_block(scope)?
                }
            } else {
                Vec::new()
            };
            return Ok(Stmt::IfElse {
                cond,
                then_branch,
                else_branch,
            });
        }

        if self.eat_ident("for") {
            let (item_name, iln) = self.expect_ident("loop variable")?;
            if !self.eat_ident("in") {
                return Err(err_at("E001", self.line(), "expected 'in' in for loop"));
            }
            let (list_name, lln) = self.expect_ident("list variable")?;
            let (list_reg, _) = scope
                .lookup(&list_name)
                .ok_or_else(|| err_at("E002", lln, format!("undefined list variable '{}'", list_name)))?;
            let item_reg = scope.alloc(&item_name, VarTaint::Public, iln)?;
            let body = self.parse_block(scope)?;
            return Ok(Stmt::ForEach {
                list_reg,
                item_reg,
                body,
            });
        }

        if self.eat_ident("while") {
            let (cond, _) = self.parse_expr(scope)?;
            let body = self.parse_block(scope)?;
            return Ok(Stmt::WhileLoop { cond, body });
        }

        if self.eat_ident("return") {
            let (expr, _) = self.parse_expr(scope)?;
            return Ok(Stmt::ReturnVal(expr));
        }

        if self.eat_ident("call") {
            let (fname, _) = self.expect_ident("function name")?;
            let args = self.parse_call_args(scope)?;
            return Ok(Stmt::CallFn {
                reg: None,
                name: fname,
                args,
            });
        }

        if self.eat_ident("layout") {
            let (mode, mln) = self.expect_ident("layout (bare, dark, light)")?;
            let code = match mode.as_str() {
                "bare" => 0,
                "dark" => 1,
                "light" => 2,
                other => {
                    return Err(err_at(
                        "E001",
                        mln,
                        format!("unknown layout '{}' (expected bare, dark, or light)", other),
                    ));
                }
            };
            return Ok(Stmt::SetLayout(code));
        }

        if self.eat_ident("lang") {
            let (lang, _) = self.parse_expr(scope)?;
            self.expect(Tok::Comma, "','")?;
            let (dir, _) = self.parse_expr(scope)?;
            return Ok(Stmt::SetLang { lang, dir });
        }

        if self.eat_ident("title") {
            let (e, t) = self.parse_expr(scope)?;
            self.check_no_sensitive_output(t, ln, "title")?;
            return Ok(Stmt::SetTitle(e));
        }

        if self.eat_ident("h1") {
            let (e, t) = self.parse_expr(scope)?;
            self.check_no_sensitive_output(t, ln, "h1")?;
            return Ok(Stmt::Heading(1, e));
        }
        if self.eat_ident("h2") {
            let (e, t) = self.parse_expr(scope)?;
            self.check_no_sensitive_output(t, ln, "h2")?;
            return Ok(Stmt::Heading(2, e));
        }
        if self.eat_ident("h3") {
            let (e, t) = self.parse_expr(scope)?;
            self.check_no_sensitive_output(t, ln, "h3")?;
            return Ok(Stmt::Heading(3, e));
        }
        if self.eat_ident("text") {
            let (e, t) = self.parse_expr(scope)?;
            self.check_no_sensitive_output(t, ln, "text")?;
            return Ok(Stmt::Text(e));
        }
        if self.eat_ident("msg") {
            let (e, t) = self.parse_expr(scope)?;
            self.check_no_sensitive_output(t, ln, "msg")?;
            return Ok(Stmt::Message(e));
        }
        if self.eat_ident("link") {
            let (href, _) = self.expect_str("href")?;
            self.expect(Tok::Comma, "','")?;
            let (label, t) = self.parse_expr(scope)?;
            self.check_no_sensitive_output(t, ln, "link")?;
            return Ok(Stmt::Link { href, label });
        }
        if self.eat_ident("card") {
            let (title, t) = self.parse_expr(scope)?;
            self.check_no_sensitive_output(t, ln, "card")?;
            let body = self.parse_block(scope)?;
            return Ok(Stmt::Card { title, body });
        }
        if self.eat_ident("form") {
            let (meth, mln) = self.expect_ident("form method (GET or POST)")?;
            let mcode = match meth.as_str() {
                "GET" => 0u8,
                "POST" => 1u8,
                other => {
                    return Err(err_at("E001", mln, format!("form method must be GET or POST, found '{}'", other)));
                }
            };
            let (action, _) = self.expect_str("form action path")?;
            self.expect(Tok::LBrace, "'{'")?;
            let mut fields = Vec::new();
            while *self.peek() != Tok::RBrace && *self.peek() != Tok::Eof {
                self.eat_optional_semi();
                if *self.peek() == Tok::RBrace {
                    break;
                }
                if self.eat_ident("input") {
                    let (name, _) = self.expect_str("input name")?;
                    self.expect(Tok::Comma, "','")?;
                    let (label, _) = self.expect_str("input label")?;
                    let required = if *self.peek() == Tok::Comma {
                        self.advance();
                        self.eat_ident("required") || self.parse_bool_lit()?
                    } else {
                        false
                    };
                    fields.push(Stmt::Input {
                        name,
                        label,
                        required,
                        multiline: false,
                        password: false,
                    });
                } else if self.eat_ident("textarea") {
                    let (name, _) = self.expect_str("textarea name")?;
                    self.expect(Tok::Comma, "','")?;
                    let (label, _) = self.expect_str("textarea label")?;
                    let required = if *self.peek() == Tok::Comma {
                        self.advance();
                        self.eat_ident("required") || self.parse_bool_lit()?
                    } else {
                        false
                    };
                    fields.push(Stmt::Input {
                        name,
                        label,
                        required,
                        multiline: true,
                        password: false,
                    });
                } else if self.eat_ident("password") {
                    let (name, _) = self.expect_str("password input name")?;
                    self.expect(Tok::Comma, "','")?;
                    let (label, _) = self.expect_str("password input label")?;
                    let required = if *self.peek() == Tok::Comma {
                        self.advance();
                        self.eat_ident("required") || self.parse_bool_lit()?
                    } else {
                        true
                    };
                    fields.push(Stmt::Input {
                        name,
                        label,
                        required,
                        multiline: false,
                        password: true,
                    });
                } else if self.eat_ident("button") {
                    let (label, _) = self.expect_str("button label")?;
                    let style = if *self.peek() == Tok::Comma {
                        self.advance();
                        let (st, _) = self.expect_int("button style (1 or 2)")?;
                        st.clamp(1, 2) as u8
                    } else {
                        1
                    };
                    fields.push(Stmt::Button { label, style });
                } else {
                    return Err(err_at(
                        "E001",
                        self.line(),
                        "expected input, textarea, password, or button inside form block",
                    ));
                }
                self.eat_optional_semi();
            }
            self.expect(Tok::RBrace, "'}'")?;
            return Ok(Stmt::Form {
                action,
                method: mcode,
                fields,
            });
        }
        if self.eat_ident("css") {
            let (e, _) = self.parse_expr(scope)?;
            return Ok(Stmt::CustomCss(e));
        }
        if self.eat_ident("html") {
            let (e, t) = self.parse_expr(scope)?;
            self.check_no_sensitive_output(t, ln, "html")?;
            return Ok(Stmt::CustomHtml(e));
        }
        if self.eat_ident("head") {
            let (e, _) = self.parse_expr(scope)?;
            return Ok(Stmt::CustomHead(e));
        }
        if self.eat_ident("js") {
            let (e, _) = self.parse_expr(scope)?;
            return Ok(Stmt::CustomJs(e));
        }
        if self.eat_ident("header") {
            let (k, _) = self.parse_expr(scope)?;
            self.expect(Tok::Comma, "','")?;
            let (v, t) = self.parse_expr(scope)?;
            self.check_no_sensitive_output(t, ln, "header")?;
            return Ok(Stmt::SetHeader(k, v));
        }
        if self.eat_ident("redirect") {
            let (path, _) = self.expect_str("redirect path")?;
            return Ok(Stmt::Redirect(path));
        }
        if self.eat_ident("download") {
            let (path, _) = self.parse_expr(scope)?;
            self.expect(Tok::Comma, "','")?;
            let (filename, _) = self.parse_expr(scope)?;
            return Ok(Stmt::FileDownload { path, filename });
        }
        if self.eat_ident("emit") || self.eat_ident("json") {
            let (e, t) = self.parse_expr(scope)?;
            self.check_no_sensitive_output(t, ln, "emit/json")?;
            return Ok(Stmt::ReturnJson(e));
        }
        if self.eat_ident("deny") || self.eat_ident("status") {
            let (code, cln) = self.expect_int("HTTP status code")?;
            if !(100..=599).contains(&code) {
                return Err(err_at("E001", cln, "HTTP status code must be 100..=599"));
            }
            if *self.peek() == Tok::Comma {
                self.advance();
            }
            let (e, t) = self.parse_expr(scope)?;
            self.check_no_sensitive_output(t, ln, "deny/status")?;
            return Ok(Stmt::HttpStatus(code as u16, e));
        }
        if self.eat_ident("raw") {
            let (mime, _) = self.parse_expr(scope)?;
            self.expect(Tok::Comma, "','")?;
            let (body, t) = self.parse_expr(scope)?;
            self.check_no_sensitive_output(t, ln, "raw")?;
            return Ok(Stmt::ReturnRaw { mime, body });
        }
        if self.eat_ident("sse") {
            let (ev, _) = self.parse_expr(scope)?;
            self.expect(Tok::Comma, "','")?;
            let (dt, t) = self.parse_expr(scope)?;
            self.check_no_sensitive_output(t, ln, "sse")?;
            return Ok(Stmt::SseEvent(ev, dt));
        }
        if self.eat_ident("audit") {
            let (act, _) = self.parse_expr(scope)?;
            self.expect(Tok::Comma, "','")?;
            let (det, t) = self.parse_expr(scope)?;
            self.check_no_sensitive_output(t, ln, "audit")?;
            return Ok(Stmt::AuditLog(act, det));
        }
        if self.eat_ident("ws") {
            self.expect(Tok::Dot, "'.'")?;
            if self.eat_ident("send") {
                let (e, t) = self.parse_expr(scope)?;
                self.check_no_sensitive_output(t, ln, "ws.send")?;
                return Ok(Stmt::WsSend {
                    broadcast: false,
                    msg: e,
                });
            }
            if self.eat_ident("broadcast") {
                let (e, t) = self.parse_expr(scope)?;
                self.check_no_sensitive_output(t, ln, "ws.broadcast")?;
                return Ok(Stmt::WsSend {
                    broadcast: true,
                    msg: e,
                });
            }
            return Err(err_at("E001", self.line(), "expected ws.send or ws.broadcast"));
        }
        if self.eat_ident("session") {
            self.expect(Tok::Dot, "'.'")?;
            if self.eat_ident("issue") {
                let (uid, _) = self.parse_expr(scope)?;
                let role = if *self.peek() == Tok::Comma {
                    self.advance();
                    Some(self.parse_expr(scope)?.0)
                } else {
                    None
                };
                return Ok(Stmt::SetSession(uid, role));
            }
            if self.eat_ident("clear") {
                return Ok(Stmt::ClearSession);
            }
            if self.eat_ident("revoke_all") {
                let (uid, _) = self.parse_expr(scope)?;
                return Ok(Stmt::RevokeUserSessions(uid));
            }
            return Err(err_at(
                "E001",
                self.line(),
                "expected session.issue, session.clear, or session.revoke_all",
            ));
        }
        if self.eat_ident("commit") {
            let (table, tln) = self.expect_ident("vault table name")?;
            self.expect(Tok::Dot, "'.'")?;
            if !self.eat_ident("put") {
                return Err(err_at("E001", self.line(), "expected 'commit <table>.put({ ... })'"));
            }
            self.expect(Tok::LParen, "'('")?;
            let fields = self.parse_map_entries_for_insert(&table, tln, scope)?;
            self.expect(Tok::RParen, "')'")?;
            return Ok(Stmt::DbInsert { table, fields });
        }
        if self.eat_ident("db") {
            self.expect(Tok::Dot, "'.'")?;
            if self.eat_ident("insert") {
                let (table, tln) = self.expect_str_or_ident("table name")?;
                self.expect(Tok::Comma, "','")?;
                let fields = self.parse_map_entries_for_insert(&table, tln, scope)?;
                return Ok(Stmt::DbInsert { table, fields });
            }
            if self.eat_ident("update") {
                let (table, _) = self.expect_str_or_ident("table name")?;
                self.expect(Tok::Comma, "','")?;
                let (filter, _) = self.parse_expr(scope)?;
                self.expect(Tok::Comma, "','")?;
                let (updates, _) = self.parse_expr(scope)?;
                return Ok(Stmt::DbUpdate {
                    table,
                    filter,
                    updates,
                });
            }
            if self.eat_ident("delete") {
                let (table, _) = self.expect_str_or_ident("table name")?;
                self.expect(Tok::Comma, "','")?;
                let (filter, _) = self.parse_expr(scope)?;
                return Ok(Stmt::DbDelete { table, filter });
            }
            return Err(err_at(
                "E001",
                self.line(),
                "expected db.insert, db.update, or db.delete (use 'let x = db.select(...)' for queries)",
            ));
        }

        Err(err_at(
            "E001",
            ln,
            format!("unexpected statement starting with {:?}", self.peek()),
        ))
    }

    fn expect_str_or_ident(&mut self, label: &str) -> Result<(String, usize), String> {
        let ln = self.line();
        match self.peek().clone() {
            Tok::Str(s) | Tok::Ident(s) => {
                self.advance();
                Ok((s, ln))
            }
            other => Err(err_at(
                "E001",
                ln,
                format!("expected {}, found {:?}", label, other),
            )),
        }
    }

    fn parse_map_entries_for_insert(
        &mut self,
        table: &str,
        table_line: usize,
        scope: &Scope,
    ) -> Result<Vec<(String, Expr)>, String> {
        self.expect(Tok::LBrace, "'{'")?;
        let schema = self.vaults.get(table).cloned();
        let mut out = Vec::new();
        while *self.peek() != Tok::RBrace && *self.peek() != Tok::Eof {
            let (key, kln) = self.expect_str_or_ident("field name")?;
            self.expect(Tok::Colon, "':'")?;
            let (expr, expr_taint) = self.parse_expr(scope)?;
            let field_kind = schema
                .as_ref()
                .and_then(|m| m.get(&key).copied())
                .unwrap_or(VaultFieldKind::Public);

            match field_kind {
                VaultFieldKind::Public => {
                    if expr_taint == VarTaint::Ephemeral && !is_hashed_or_sealed(&expr) {
                        return Err(err_at(
                            "E305",
                            kln,
                            format!(
                                "cannot store 'ephemeral' value in field '{}'; wrap with hash.argon2id(...) or vault(...)",
                                key
                            ),
                        ));
                    }
                    out.push((key, expr));
                }
                VaultFieldKind::Secret => {
                    if !is_argon2_call(&expr) {
                        return Err(err_at(
                            "E305",
                            kln,
                            format!(
                                "vault field '{}.{}' is classified 'secret' and MUST be hashed with hash.argon2id(...)",
                                table, key
                            ),
                        ));
                    }
                    out.push((key, expr));
                }
                VaultFieldKind::Sealed => {
                    let wrapped = wrap_vault_seal(expr);
                    out.push((key, wrapped));
                }
                VaultFieldKind::SealedBlind => {
                    let blind_expr = Expr::Call {
                        op: 0x4B,
                        args: vec![expr.clone()],
                    };
                    let wrapped = wrap_vault_seal(expr);
                    let blind_key = format!("{}_blind", key);
                    out.push((key, wrapped));
                    out.push((blind_key, blind_expr));
                }
            }

            if *self.peek() == Tok::Comma {
                self.advance();
            } else {
                break;
            }
        }
        self.expect(Tok::RBrace, "'}'")?;
        if out.is_empty() {
            return Err(err_at(
                "E001",
                table_line,
                format!("insert into '{}' must contain at least one field", table),
            ));
        }
        Ok(out)
    }

    fn parse_call_args(&mut self, scope: &Scope) -> Result<Vec<Expr>, String> {
        self.expect(Tok::LParen, "'('")?;
        let mut args = Vec::new();
        while *self.peek() != Tok::RParen && *self.peek() != Tok::Eof {
            let (e, _) = self.parse_expr(scope)?;
            args.push(e);
            if *self.peek() == Tok::Comma {
                self.advance();
            } else {
                break;
            }
        }
        self.expect(Tok::RParen, "')'")?;
        Ok(args)
    }

    fn parse_expr(&mut self, scope: &Scope) -> Result<(Expr, VarTaint), String> {
        self.parse_or(scope)
    }

    fn parse_or(&mut self, scope: &Scope) -> Result<(Expr, VarTaint), String> {
        let (mut lhs, mut t) = self.parse_and(scope)?;
        while *self.peek() == Tok::OrOr {
            self.advance();
            let (rhs, rt) = self.parse_and(scope)?;
            t = merge_taint(t, rt);
            lhs = Expr::Call {
                op: 0x6B,
                args: vec![lhs, rhs],
            };
        }
        Ok((lhs, t))
    }

    fn parse_and(&mut self, scope: &Scope) -> Result<(Expr, VarTaint), String> {
        let (mut lhs, mut t) = self.parse_cmp(scope)?;
        while *self.peek() == Tok::AndAnd {
            self.advance();
            let (rhs, rt) = self.parse_cmp(scope)?;
            t = merge_taint(t, rt);
            lhs = Expr::Call {
                op: 0x6A,
                args: vec![lhs, rhs],
            };
        }
        Ok((lhs, t))
    }

    fn parse_cmp(&mut self, scope: &Scope) -> Result<(Expr, VarTaint), String> {
        let (mut lhs, mut t) = self.parse_add(scope)?;
        loop {
            let op = match self.peek() {
                Tok::EqEq => 0x61u8,
                Tok::NotEq => 0x7D,
                Tok::Gt => 0x68,
                Tok::Lt => 0x69,
                Tok::GtEq => 0x7E,
                Tok::LtEq => 0x7F,
                _ => break,
            };
            self.advance();
            let (rhs, rt) = self.parse_add(scope)?;
            t = merge_taint(t, rt);
            lhs = Expr::Call {
                op,
                args: vec![lhs, rhs],
            };
        }
        Ok((lhs, t))
    }

    fn parse_add(&mut self, scope: &Scope) -> Result<(Expr, VarTaint), String> {
        let (mut lhs, mut t) = self.parse_mul(scope)?;
        loop {
            let op = match self.peek() {
                Tok::Plus => 0x64u8,
                Tok::Minus => 0x65,
                _ => break,
            };
            self.advance();
            let (rhs, rt) = self.parse_mul(scope)?;
            t = merge_taint(t, rt);
            lhs = Expr::Call {
                op,
                args: vec![lhs, rhs],
            };
        }
        Ok((lhs, t))
    }

    fn parse_mul(&mut self, scope: &Scope) -> Result<(Expr, VarTaint), String> {
        let (mut lhs, mut t) = self.parse_unary(scope)?;
        loop {
            let op = match self.peek() {
                Tok::Star => 0x66u8,
                Tok::Slash => 0x67,
                Tok::Percent => 0x7A,
                _ => break,
            };
            self.advance();
            let (rhs, rt) = self.parse_unary(scope)?;
            t = merge_taint(t, rt);
            lhs = Expr::Call {
                op,
                args: vec![lhs, rhs],
            };
        }
        Ok((lhs, t))
    }

    fn parse_unary(&mut self, scope: &Scope) -> Result<(Expr, VarTaint), String> {
        if *self.peek() == Tok::Bang {
            self.advance();
            let (inner, t) = self.parse_unary(scope)?;
            return Ok((
                Expr::Call {
                    op: 0x6C,
                    args: vec![inner],
                },
                t,
            ));
        }
        if *self.peek() == Tok::Minus {
            self.advance();
            let (inner, t) = self.parse_unary(scope)?;
            if let Expr::Int(v) = inner {
                return Ok((Expr::Int(-v), t));
            }
            if let Expr::Float(f) = inner {
                return Ok((Expr::Float(-f), t));
            }
            return Ok((
                Expr::Call {
                    op: 0x65,
                    args: vec![Expr::Int(0), inner],
                },
                t,
            ));
        }
        self.parse_primary(scope)
    }

    fn parse_primary(&mut self, scope: &Scope) -> Result<(Expr, VarTaint), String> {
        let ln = self.line();
        match self.peek().clone() {
            Tok::Str(s) => {
                self.advance();
                Ok((Expr::HexStr(s), VarTaint::Public))
            }
            Tok::Int(n) => {
                self.advance();
                Ok((Expr::Int(n), VarTaint::Public))
            }
            Tok::Float(f) => {
                self.advance();
                Ok((Expr::Float(f), VarTaint::Public))
            }
            Tok::LParen => {
                self.advance();
                let res = self.parse_expr(scope)?;
                self.expect(Tok::RParen, "')'")?;
                Ok(res)
            }
            Tok::LBracket => {
                self.advance();
                let mut items = Vec::new();
                let mut taint = VarTaint::Public;
                while *self.peek() != Tok::RBracket && *self.peek() != Tok::Eof {
                    let (e, t) = self.parse_expr(scope)?;
                    taint = merge_taint(taint, t);
                    items.push(e);
                    if *self.peek() == Tok::Comma {
                        self.advance();
                    } else {
                        break;
                    }
                }
                self.expect(Tok::RBracket, "']'")?;
                Ok((
                    Expr::Call {
                        op: 0x7B,
                        args: items,
                    },
                    taint,
                ))
            }
            Tok::LBrace => {
                self.advance();
                let mut entries = Vec::new();
                let mut taint = VarTaint::Public;
                while *self.peek() != Tok::RBrace && *self.peek() != Tok::Eof {
                    let (k, _) = self.expect_str_or_ident("map key")?;
                    self.expect(Tok::Colon, "':'")?;
                    let (v, t) = self.parse_expr(scope)?;
                    taint = merge_taint(taint, t);
                    entries.push((k, v));
                    if *self.peek() == Tok::Comma {
                        self.advance();
                    } else {
                        break;
                    }
                }
                self.expect(Tok::RBrace, "'}'")?;
                Ok((Expr::Map(entries), taint))
            }
            Tok::Ident(name) => {
                self.advance();
                if name == "true" {
                    return Ok((Expr::Int(1), VarTaint::Public));
                }
                if name == "false" {
                    return Ok((Expr::Int(0), VarTaint::Public));
                }
                if name == "none" {
                    return Ok((Expr::HexStr(String::new()), VarTaint::Public));
                }
                if name == "req" {
                    self.expect(Tok::Dot, "'.'")?;
                    let (field, _) = self.expect_ident("request field")?;
                    return Ok((Expr::ReqField(field), VarTaint::Public));
                }
                if name == "hdr" {
                    self.expect(Tok::Dot, "'.'")?;
                    let (hname, _) = self.expect_str_or_ident("header name")?;
                    return Ok((Expr::ReqHeader(hname.to_ascii_lowercase()), VarTaint::Public));
                }
                if name == "session" {
                    self.expect(Tok::Dot, "'.'")?;
                    let (prop, pln) = self.expect_ident("'user' or 'role'")?;
                    return match prop.as_str() {
                        "user" => Ok((Expr::SessionUser, VarTaint::Public)),
                        "role" => Ok((Expr::SessionRole, VarTaint::Public)),
                        other => Err(err_at(
                            "E002",
                            pln,
                            format!("unknown session property '{}' (expected user or role)", other),
                        )),
                    };
                }
                // Namespaced built-in calls: hash.*, reset.*, otp.*, hmac.*
                if matches!(name.as_str(), "hash" | "reset" | "otp" | "hmac")
                    && *self.peek() == Tok::Dot
                {
                    self.advance();
                    let (method, mln) = self.expect_ident("builtin method")?;
                    let full = format!("{}.{}", name, method);
                    return self.parse_builtin_call(&full, mln, scope);
                }
                // Direct built-in calls: vault(...), blind(...), clean(...), etc.
                if *self.peek() == Tok::LParen {
                    return self.parse_builtin_call(&name, ln, scope);
                }
                // Local variable (with optional `.field` / `.0` chain)
                let (reg, taint) = scope.lookup(&name).ok_or_else(|| {
                    err_at("E002", ln, format!("undefined variable '{}'", name))
                })?;
                let mut fields = Vec::new();
                while *self.peek() == Tok::Dot {
                    self.advance();
                    match self.peek().clone() {
                        Tok::Ident(f) => {
                            self.advance();
                            fields.push(f);
                        }
                        Tok::Int(idx) if idx >= 0 => {
                            self.advance();
                            fields.push(idx.to_string());
                        }
                        other => {
                            return Err(err_at(
                                "E001",
                                self.line(),
                                format!("expected field name or index after '.', found {:?}", other),
                            ));
                        }
                    }
                }
                if fields.is_empty() {
                    Ok((Expr::Reg(reg), taint))
                } else {
                    Ok((Expr::RegField(reg, fields), taint))
                }
            }
            other => Err(err_at(
                "E001",
                ln,
                format!("unexpected token {:?} in expression", other),
            )),
        }
    }

    fn parse_builtin_call(
        &mut self,
        name: &str,
        line: usize,
        scope: &Scope,
    ) -> Result<(Expr, VarTaint), String> {
        let args = self.parse_call_args(scope)?;
        let expect_arity = |want: usize| -> Result<(), String> {
            if args.len() != want {
                Err(err_at(
                    "E001",
                    line,
                    format!("'{}' requires {} argument(s), got {}", name, want, args.len()),
                ))
            } else {
                Ok(())
            }
        };

        let (op, out_taint) = match name {
            "vault" => {
                expect_arity(1)?;
                (LogicalOp::VaultSeal as u8, VarTaint::Public)
            }
            "blind" => {
                expect_arity(1)?;
                (0x4B, VarTaint::Public)
            }
            "clean" => {
                expect_arity(2)?;
                (LogicalOp::ValidateText as u8, VarTaint::Public)
            }
            "email" => {
                expect_arity(1)?;
                (0x33, VarTaint::Public)
            }
            "pw_policy" => {
                expect_arity(6)?;
                (0x35, VarTaint::Public)
            }
            "hash.argon2id" => {
                expect_arity(1)?;
                (0x40, VarTaint::Public)
            }
            "hash.verify" => {
                expect_arity(2)?;
                (0x41, VarTaint::Public)
            }
            "reset.create" => {
                expect_arity(1)?;
                (0x44, VarTaint::Public)
            }
            "reset.consume" => {
                expect_arity(1)?;
                (0x45, VarTaint::Public)
            }
            "otp.create" => {
                expect_arity(1)?;
                (0x47, VarTaint::Public)
            }
            "otp.verify" => {
                expect_arity(2)?;
                (0x48, VarTaint::Public)
            }
            "hmac.verify" => {
                expect_arity(3)?;
                (0x49, VarTaint::Public)
            }
            "now" => {
                expect_arity(0)?;
                (0x60, VarTaint::Public)
            }
            "truthy" => {
                expect_arity(1)?;
                (0x62, VarTaint::Public)
            }
            "concat" => {
                if args.is_empty() {
                    return Err(err_at("E001", line, "'concat' requires at least 1 argument"));
                }
                (0x63, VarTaint::Public)
            }
            "len" => {
                expect_arity(1)?;
                (0x6D, VarTaint::Public)
            }
            "split" => {
                expect_arity(2)?;
                (0x6E, VarTaint::Public)
            }
            "replace" => {
                expect_arity(3)?;
                (0x6F, VarTaint::Public)
            }
            "contains" => {
                expect_arity(2)?;
                (0x7C, VarTaint::Public)
            }
            "json_parse" => {
                expect_arity(1)?;
                (0x79, VarTaint::Public)
            }
            other => {
                return Err(err_at(
                    "E002",
                    line,
                    format!("unknown built-in function '{}'", other),
                ));
            }
        };

        Ok((Expr::Call { op, args }, out_taint))
    }
}

fn merge_taint(a: VarTaint, b: VarTaint) -> VarTaint {
    match (a, b) {
        (VarTaint::Ephemeral, _) | (_, VarTaint::Ephemeral) => VarTaint::Ephemeral,
        (VarTaint::Sealed, _) | (_, VarTaint::Sealed) => VarTaint::Sealed,
        _ => VarTaint::Public,
    }
}

fn is_argon2_call(e: &Expr) -> bool {
    matches!(e, Expr::Call { op: 0x40, .. })
}

fn is_hashed_or_sealed(e: &Expr) -> bool {
    matches!(e, Expr::Call { op: 0x40 | 0x4F | 0x4B, .. })
}

fn wrap_vault_seal(e: Expr) -> Expr {
    if matches!(e, Expr::Call { op: 0x4F, .. }) {
        e
    } else {
        Expr::Call {
            op: LogicalOp::VaultSeal as u8,
            args: vec![e],
        }
    }
}

/// Parse human-readable `.ail` source code into a validated `AppProgram`.
#[allow(dead_code)]
pub fn parse_ail(input: &str) -> Result<AppProgram, String> {
    parse_ail_with_base(input, None)
}

/// Parse human-readable `.ail` source code, resolving `import "..."` modules relative to `base_dir`.
pub fn parse_ail_with_base(input: &str, base_dir: Option<&Path>) -> Result<AppProgram, String> {
    let tokens = tokenize(input)?;
    let mut parser = Parser::new(tokens);
    parser.parse_program(base_dir)
}

/// Auto-detect `◈IR1` vs `.ail` source and parse into `AppProgram`.
#[allow(dead_code)]
pub fn parse_source(input: &str) -> Result<AppProgram, String> {
    parse_source_with_base(input, None)
}

/// Auto-detect `◈IR1` vs `.ail` source and parse into `AppProgram`, resolving `.ail` imports from `base_dir`.
pub fn parse_source_with_base(input: &str, base_dir: Option<&Path>) -> Result<AppProgram, String> {
    let trimmed = input.trim_start_matches('\u{feff}').trim_start();
    if trimmed.starts_with("◈IR1") {
        ir::parse_ir1(trimmed).map_err(|e| e.to_string())
    } else {
        parse_ail_with_base(input, base_dir)
    }
}

/// Compile `.ail` (or `◈IR1`) source into canonical `◈IR1`.
#[allow(dead_code)]
pub fn compile_to_ir1(input: &str) -> Result<String, String> {
    compile_to_ir1_with_base(input, None)
}

/// Compile `.ail` (or `◈IR1`) source into canonical `◈IR1`, resolving `.ail` imports from `base_dir`.
pub fn compile_to_ir1_with_base(input: &str, base_dir: Option<&Path>) -> Result<String, String> {
    let app = parse_source_with_base(input, base_dir)?;
    ir::program_to_ir1(&app).map_err(|e| e.to_string())
}

fn esc_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn fmt_expr_ail(e: &Expr) -> String {
    match e {
        Expr::HexStr(s) => esc_str(s),
        Expr::Int(n) => n.to_string(),
        Expr::Float(f) => {
            let s = f.to_string();
            if s.contains('.') {
                s
            } else {
                format!("{}.0", s)
            }
        }
        Expr::Reg(r) => format!("v{}", r),
        Expr::RegField(r, parts) => format!("v{}.{}", r, parts.join(".")),
        Expr::ReqField(f) => format!("req.{}", f),
        Expr::ReqHeader(h) => format!("hdr.{}", esc_str(h)),
        Expr::SessionUser => "session.user".into(),
        Expr::SessionRole => "session.role".into(),
        Expr::Map(entries) => {
            let inner: Vec<String> = entries
                .iter()
                .map(|(k, v)| format!("{}: {}", esc_str(k), fmt_expr_ail(v)))
                .collect();
            format!("{{ {} }}", inner.join(", "))
        }
        Expr::Call { op, args } => {
            let fa: Vec<String> = args.iter().map(fmt_expr_ail).collect();
            match *op {
                0x30 => format!("clean({})", fa.join(", ")),
                0x33 => format!("email({})", fa.join(", ")),
                0x35 => format!("pw_policy({})", fa.join(", ")),
                0x40 => format!("hash.argon2id({})", fa.join(", ")),
                0x41 => format!("hash.verify({})", fa.join(", ")),
                0x44 => format!("reset.create({})", fa.join(", ")),
                0x45 => format!("reset.consume({})", fa.join(", ")),
                0x47 => format!("otp.create({})", fa.join(", ")),
                0x48 => format!("otp.verify({})", fa.join(", ")),
                0x49 => format!("hmac.verify({})", fa.join(", ")),
                0x4B => format!("blind({})", fa.join(", ")),
                0x4F => format!("vault({})", fa.join(", ")),
                0x60 => "now()".into(),
                0x61 if fa.len() == 2 => format!("({} == {})", fa[0], fa[1]),
                0x7D if fa.len() == 2 => format!("({} != {})", fa[0], fa[1]),
                0x68 if fa.len() == 2 => format!("({} > {})", fa[0], fa[1]),
                0x69 if fa.len() == 2 => format!("({} < {})", fa[0], fa[1]),
                0x7E if fa.len() == 2 => format!("({} >= {})", fa[0], fa[1]),
                0x7F if fa.len() == 2 => format!("({} <= {})", fa[0], fa[1]),
                0x62 => format!("truthy({})", fa.join(", ")),
                0x63 => format!("concat({})", fa.join(", ")),
                0x64 if fa.len() == 2 => format!("({} + {})", fa[0], fa[1]),
                0x65 if fa.len() == 2 => format!("({} - {})", fa[0], fa[1]),
                0x66 if fa.len() == 2 => format!("({} * {})", fa[0], fa[1]),
                0x67 if fa.len() == 2 => format!("({} / {})", fa[0], fa[1]),
                0x7A if fa.len() == 2 => format!("({} % {})", fa[0], fa[1]),
                0x6A if fa.len() == 2 => format!("({} && {})", fa[0], fa[1]),
                0x6B if fa.len() == 2 => format!("({} || {})", fa[0], fa[1]),
                0x6C if fa.len() == 1 => format!("!({})", fa[0]),
                0x6D => format!("len({})", fa.join(", ")),
                0x6E => format!("split({})", fa.join(", ")),
                0x6F => format!("replace({})", fa.join(", ")),
                0x79 => format!("json_parse({})", fa.join(", ")),
                0x7B => format!("[{}]", fa.join(", ")),
                0x7C => format!("contains({})", fa.join(", ")),
                other => format!("/* op 0x{:02X} */ ({})", other, fa.join(", ")),
            }
        }
    }
}

fn fmt_stmts_ail(stmts: &[Stmt], indent: usize) -> String {
    let pad = "  ".repeat(indent);
    let mut lines = Vec::new();
    for s in stmts {
        match s {
            Stmt::SetLayout(0) => lines.push(format!("{}layout bare", pad)),
            Stmt::SetLayout(1) => lines.push(format!("{}layout dark", pad)),
            Stmt::SetLayout(_) => lines.push(format!("{}layout light", pad)),
            Stmt::SetLang { lang, dir } => {
                lines.push(format!("{}lang {}, {}", pad, fmt_expr_ail(lang), fmt_expr_ail(dir)))
            }
            Stmt::SetTitle(e) => lines.push(format!("{}title {}", pad, fmt_expr_ail(e))),
            Stmt::Heading(1, e) => lines.push(format!("{}h1 {}", pad, fmt_expr_ail(e))),
            Stmt::Heading(2, e) => lines.push(format!("{}h2 {}", pad, fmt_expr_ail(e))),
            Stmt::Heading(_, e) => lines.push(format!("{}h3 {}", pad, fmt_expr_ail(e))),
            Stmt::Text(e) => lines.push(format!("{}text {}", pad, fmt_expr_ail(e))),
            Stmt::Message(e) => lines.push(format!("{}msg {}", pad, fmt_expr_ail(e))),
            Stmt::Link { href, label } => {
                lines.push(format!("{}link {}, {}", pad, esc_str(href), fmt_expr_ail(label)))
            }
            Stmt::Card { title, body } => {
                lines.push(format!("{}card {} {{\n{}{}}}", pad, fmt_expr_ail(title), fmt_stmts_ail(body, indent + 1), pad));
            }
            Stmt::Form { action, method, fields } => {
                let m = if *method == 0 { "GET" } else { "POST" };
                lines.push(format!("{}form {} {} {{\n{}{}}}", pad, m, esc_str(action), fmt_stmts_ail(fields, indent + 1), pad));
            }
            Stmt::Input { name, label, required, multiline, password } => {
                let kw = if *password {
                    "password"
                } else if *multiline {
                    "textarea"
                } else {
                    "input"
                };
                if *required {
                    lines.push(format!("{}{} {}, {}, required", pad, kw, esc_str(name), esc_str(label)));
                } else if *password {
                    lines.push(format!("{}{} {}, {}, false", pad, kw, esc_str(name), esc_str(label)));
                } else {
                    lines.push(format!("{}{} {}, {}", pad, kw, esc_str(name), esc_str(label)));
                }
            }
            Stmt::Button { label, style } => {
                lines.push(format!("{}button {}, {}", pad, esc_str(label), style))
            }
            Stmt::CustomCss(e) => lines.push(format!("{}css {}", pad, fmt_expr_ail(e))),
            Stmt::CustomHtml(e) => lines.push(format!("{}html {}", pad, fmt_expr_ail(e))),
            Stmt::CustomHead(e) => lines.push(format!("{}head {}", pad, fmt_expr_ail(e))),
            Stmt::CustomJs(e) => lines.push(format!("{}js {}", pad, fmt_expr_ail(e))),
            Stmt::FileDownload { path, filename } => {
                lines.push(format!("{}download {}, {}", pad, fmt_expr_ail(path), fmt_expr_ail(filename)))
            }
            Stmt::SetHeader(k, v) => {
                lines.push(format!("{}header {}, {}", pad, fmt_expr_ail(k), fmt_expr_ail(v)))
            }
            Stmt::HttpStatus(code, e) => {
                lines.push(format!("{}deny {} {}", pad, code, fmt_expr_ail(e)))
            }
            Stmt::Redirect(p) => lines.push(format!("{}redirect {}", pad, esc_str(p))),
            Stmt::Assign(r, e) => lines.push(format!("{}let v{} = {}", pad, r, fmt_expr_ail(e))),
            Stmt::ArrayPush(r, e) => lines.push(format!("{}push v{}, {}", pad, r, fmt_expr_ail(e))),
            Stmt::IfElse { cond, then_branch, else_branch } => {
                if else_branch.is_empty() {
                    lines.push(format!("{}if {} {{\n{}{}}}", pad, fmt_expr_ail(cond), fmt_stmts_ail(then_branch, indent + 1), pad));
                } else {
                    lines.push(format!(
                        "{}if {} {{\n{}{}}} else {{\n{}{}}}",
                        pad,
                        fmt_expr_ail(cond),
                        fmt_stmts_ail(then_branch, indent + 1),
                        pad,
                        fmt_stmts_ail(else_branch, indent + 1),
                        pad
                    ));
                }
            }
            Stmt::ForEach { list_reg, item_reg, body } => {
                lines.push(format!("{}for v{} in v{} {{\n{}{}}}", pad, item_reg, list_reg, fmt_stmts_ail(body, indent + 1), pad));
            }
            Stmt::WhileLoop { cond, body } => {
                lines.push(format!("{}while {} {{\n{}{}}}", pad, fmt_expr_ail(cond), fmt_stmts_ail(body, indent + 1), pad));
            }
            Stmt::CallFn { reg, name, args } => {
                let fa: Vec<String> = args.iter().map(fmt_expr_ail).collect();
                if let Some(r) = reg {
                    lines.push(format!("{}let v{} = call {}({})", pad, r, name, fa.join(", ")));
                } else {
                    lines.push(format!("{}call {}({})", pad, name, fa.join(", ")));
                }
            }
            Stmt::ReturnVal(e) => lines.push(format!("{}return {}", pad, fmt_expr_ail(e))),
            Stmt::SetSession(uid, role) => {
                if let Some(r) = role {
                    lines.push(format!("{}session.issue {}, {}", pad, fmt_expr_ail(uid), fmt_expr_ail(r)));
                } else {
                    lines.push(format!("{}session.issue {}", pad, fmt_expr_ail(uid)));
                }
            }
            Stmt::ClearSession => lines.push(format!("{}session.clear", pad)),
            Stmt::RevokeUserSessions(uid) => {
                lines.push(format!("{}session.revoke_all {}", pad, fmt_expr_ail(uid)))
            }
            Stmt::AuditLog(a, d) => {
                lines.push(format!("{}audit {}, {}", pad, fmt_expr_ail(a), fmt_expr_ail(d)))
            }
            Stmt::DbInsert { table, fields } => {
                let fstr: Vec<String> = fields
                    .iter()
                    .map(|(k, v)| format!("{}: {}", esc_str(k), fmt_expr_ail(v)))
                    .collect();
                lines.push(format!("{}db.insert {}, {{ {} }}", pad, esc_str(table), fstr.join(", ")));
            }
            Stmt::DbSelect { reg, table, filter } => {
                lines.push(format!("{}let v{} = db.select({}, {})", pad, reg, esc_str(table), fmt_expr_ail(filter)));
            }
            Stmt::DbCount { reg, table, filter } => {
                lines.push(format!("{}let v{} = db.count({}, {})", pad, reg, esc_str(table), fmt_expr_ail(filter)));
            }
            Stmt::DbUpdate { table, filter, updates } => {
                lines.push(format!("{}db.update {}, {}, {}", pad, esc_str(table), fmt_expr_ail(filter), fmt_expr_ail(updates)));
            }
            Stmt::DbDelete { table, filter } => {
                lines.push(format!("{}db.delete {}, {}", pad, esc_str(table), fmt_expr_ail(filter)));
            }
            Stmt::DbTx(body) => {
                lines.push(format!("{}tx {{\n{}{}}}", pad, fmt_stmts_ail(body, indent + 1), pad));
            }
            Stmt::ExtBridge { reg, bridge, payload } => {
                lines.push(format!("{}let v{} = bridge.call({}, {})", pad, reg, esc_str(bridge), fmt_expr_ail(payload)));
            }
            Stmt::HttpFetch { reg, method, url, headers, body } => {
                lines.push(format!(
                    "{}let v{} = http.fetch({}, {}, {}, {})",
                    pad,
                    reg,
                    esc_str(method),
                    fmt_expr_ail(url),
                    fmt_expr_ail(headers),
                    fmt_expr_ail(body)
                ));
            }
            Stmt::SmtpSend { reg, cfg, to, subject, body } => {
                lines.push(format!(
                    "{}let v{} = smtp.send({}, {}, {}, {})",
                    pad,
                    reg,
                    fmt_expr_ail(cfg),
                    fmt_expr_ail(to),
                    fmt_expr_ail(subject),
                    fmt_expr_ail(body)
                ));
            }
            Stmt::SseEvent(ev, dt) => {
                lines.push(format!("{}sse {}, {}", pad, fmt_expr_ail(ev), fmt_expr_ail(dt)))
            }
            Stmt::WsSend { broadcast, msg } => {
                let kw = if *broadcast { "ws.broadcast" } else { "ws.send" };
                lines.push(format!("{}{} {}", pad, kw, fmt_expr_ail(msg)));
            }
            Stmt::ReturnJson(e) => lines.push(format!("{}emit {}", pad, fmt_expr_ail(e))),
            Stmt::ReturnRaw { mime, body } => {
                lines.push(format!("{}raw {}, {}", pad, fmt_expr_ail(mime), fmt_expr_ail(body)))
            }
        }
    }
    if lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", lines.join("\n"))
    }
}

fn collect_expr_unassigned_regs(e: &Expr, assigned: &HashSet<usize>, max_param: &mut Option<usize>) {
    match e {
        Expr::Reg(r) | Expr::RegField(r, _) => {
            if !assigned.contains(r) {
                *max_param = Some(max_param.map_or(*r, |m| m.max(*r)));
            }
        }
        Expr::Map(entries) => {
            for (_, v) in entries {
                collect_expr_unassigned_regs(v, assigned, max_param);
            }
        }
        Expr::Call { args, .. } => {
            for a in args {
                collect_expr_unassigned_regs(a, assigned, max_param);
            }
        }
        _ => {}
    }
}

fn collect_stmts_unassigned_regs(
    stmts: &[Stmt],
    assigned: &mut HashSet<usize>,
    max_param: &mut Option<usize>,
) {
    for s in stmts {
        match s {
            Stmt::SetLang { lang, dir } => {
                collect_expr_unassigned_regs(lang, assigned, max_param);
                collect_expr_unassigned_regs(dir, assigned, max_param);
            }
            Stmt::SetTitle(e)
            | Stmt::Heading(_, e)
            | Stmt::Text(e)
            | Stmt::Message(e)
            | Stmt::CustomCss(e)
            | Stmt::CustomHtml(e)
            | Stmt::CustomHead(e)
            | Stmt::CustomJs(e)
            | Stmt::HttpStatus(_, e)
            | Stmt::ReturnVal(e)
            | Stmt::RevokeUserSessions(e)
            | Stmt::WsSend { msg: e, .. }
            | Stmt::ReturnJson(e) => collect_expr_unassigned_regs(e, assigned, max_param),
            Stmt::Link { label, .. } => collect_expr_unassigned_regs(label, assigned, max_param),
            Stmt::Card { title, body } => {
                collect_expr_unassigned_regs(title, assigned, max_param);
                collect_stmts_unassigned_regs(body, assigned, max_param);
            }
            Stmt::FileDownload { path, filename } => {
                collect_expr_unassigned_regs(path, assigned, max_param);
                collect_expr_unassigned_regs(filename, assigned, max_param);
            }
            Stmt::SetHeader(k, v) | Stmt::AuditLog(k, v) | Stmt::SseEvent(k, v) => {
                collect_expr_unassigned_regs(k, assigned, max_param);
                collect_expr_unassigned_regs(v, assigned, max_param);
            }
            Stmt::Assign(r, e) => {
                collect_expr_unassigned_regs(e, assigned, max_param);
                assigned.insert(*r);
            }
            Stmt::ArrayPush(r, e) => {
                if !assigned.contains(r) {
                    *max_param = Some(max_param.map_or(*r, |m| m.max(*r)));
                }
                collect_expr_unassigned_regs(e, assigned, max_param);
            }
            Stmt::IfElse { cond, then_branch, else_branch } => {
                collect_expr_unassigned_regs(cond, assigned, max_param);
                let mut then_assigned = assigned.clone();
                collect_stmts_unassigned_regs(then_branch, &mut then_assigned, max_param);
                let mut else_assigned = assigned.clone();
                collect_stmts_unassigned_regs(else_branch, &mut else_assigned, max_param);
            }
            Stmt::ForEach { list_reg, item_reg, body } => {
                if !assigned.contains(list_reg) {
                    *max_param = Some(max_param.map_or(*list_reg, |m| m.max(*list_reg)));
                }
                let mut loop_assigned = assigned.clone();
                loop_assigned.insert(*item_reg);
                collect_stmts_unassigned_regs(body, &mut loop_assigned, max_param);
            }
            Stmt::WhileLoop { cond, body } => {
                collect_expr_unassigned_regs(cond, assigned, max_param);
                let mut loop_assigned = assigned.clone();
                collect_stmts_unassigned_regs(body, &mut loop_assigned, max_param);
            }
            Stmt::CallFn { reg, args, .. } => {
                for a in args {
                    collect_expr_unassigned_regs(a, assigned, max_param);
                }
                if let Some(r) = reg {
                    assigned.insert(*r);
                }
            }
            Stmt::SetSession(uid, role) => {
                collect_expr_unassigned_regs(uid, assigned, max_param);
                if let Some(r) = role {
                    collect_expr_unassigned_regs(r, assigned, max_param);
                }
            }
            Stmt::DbInsert { fields, .. } => {
                for (_, v) in fields {
                    collect_expr_unassigned_regs(v, assigned, max_param);
                }
            }
            Stmt::DbSelect { reg, filter, .. } | Stmt::DbCount { reg, filter, .. } => {
                collect_expr_unassigned_regs(filter, assigned, max_param);
                assigned.insert(*reg);
            }
            Stmt::DbUpdate { filter, updates, .. } => {
                collect_expr_unassigned_regs(filter, assigned, max_param);
                collect_expr_unassigned_regs(updates, assigned, max_param);
            }
            Stmt::DbDelete { filter, .. } => {
                collect_expr_unassigned_regs(filter, assigned, max_param);
            }
            Stmt::DbTx(body) => {
                collect_stmts_unassigned_regs(body, assigned, max_param);
            }
            Stmt::ExtBridge { reg, payload, .. } => {
                collect_expr_unassigned_regs(payload, assigned, max_param);
                assigned.insert(*reg);
            }
            Stmt::HttpFetch { reg, url, headers, body, .. } => {
                collect_expr_unassigned_regs(url, assigned, max_param);
                collect_expr_unassigned_regs(headers, assigned, max_param);
                collect_expr_unassigned_regs(body, assigned, max_param);
                assigned.insert(*reg);
            }
            Stmt::SmtpSend { reg, cfg, to, subject, body } => {
                collect_expr_unassigned_regs(cfg, assigned, max_param);
                collect_expr_unassigned_regs(to, assigned, max_param);
                collect_expr_unassigned_regs(subject, assigned, max_param);
                collect_expr_unassigned_regs(body, assigned, max_param);
                assigned.insert(*reg);
            }
            Stmt::ReturnRaw { mime, body } => {
                collect_expr_unassigned_regs(mime, assigned, max_param);
                collect_expr_unassigned_regs(body, assigned, max_param);
            }
            Stmt::SetLayout(_)
            | Stmt::Form { .. }
            | Stmt::Input { .. }
            | Stmt::Button { .. }
            | Stmt::Redirect(_)
            | Stmt::ClearSession => {}
        }
    }
}

fn infer_fn_param_list(body: &[Stmt]) -> String {
    let mut assigned = HashSet::new();
    let mut max_param: Option<usize> = None;
    collect_stmts_unassigned_regs(body, &mut assigned, &mut max_param);
    match max_param {
        Some(n) => (0..=n)
            .map(|i| format!("v{}", i))
            .collect::<Vec<_>>()
            .join(", "),
        None => String::new(),
    }
}

fn is_nonempty_session_user_cond(e: &Expr) -> bool {
    matches!(
        e,
        Expr::Call { op: 0x7D, args }
            if args.len() == 2
                && matches!(&args[0], Expr::SessionUser)
                && matches!(&args[1], Expr::HexStr(s) if s.is_empty())
    )
}

fn extract_canonical_zone(body: &[Stmt]) -> (String, &[Stmt]) {
    let [Stmt::IfElse {
        cond,
        then_branch,
        else_branch,
    }] = body
    else {
        return ("public".into(), body);
    };
    match else_branch.as_slice() {
        [Stmt::HttpStatus(401, _)] if is_nonempty_session_user_cond(cond) => {
            ("member".into(), then_branch.as_slice())
        }
        [Stmt::HttpStatus(403, _)] => {
            let Expr::Call { op: 0x6A, args } = cond else {
                return ("public".into(), body);
            };
            let [lhs, rhs] = args.as_slice() else {
                return ("public".into(), body);
            };
            if !is_nonempty_session_user_cond(lhs) {
                return ("public".into(), body);
            }
            let Expr::Call { op: 0x61, args: rargs } = rhs else {
                return ("public".into(), body);
            };
            let [Expr::SessionRole, Expr::HexStr(role_name)] = rargs.as_slice() else {
                return ("public".into(), body);
            };
            if role_name == "admin" {
                ("admin".into(), then_branch.as_slice())
            } else {
                (format!("role({})", esc_str(role_name)), then_branch.as_slice())
            }
        }
        _ => ("public".into(), body),
    }
}

/// Decompile an `AppProgram` back into clean, human-readable `.ail` source.
pub fn program_to_ail(app: &AppProgram) -> String {
    let mut out = String::new();
    out.push_str(&format!("app {}\n\n", esc_str(&app.name)));
    out.push_str("security {\n");
    out.push_str(&format!("  xss_escape: {}\n", app.xss_escape));
    out.push_str(&format!("  csrf: {}\n", app.csrf));
    if !app.vault_pk.is_empty() {
        out.push_str(&format!("  vault_pk: {}\n", esc_str(&app.vault_pk)));
    }
    out.push_str("}\n");

    for f in &app.fns {
        let params = infer_fn_param_list(&f.body);
        out.push_str(&format!(
            "\nfn {}({}) {{\n{}}}\n",
            f.name,
            params,
            fmt_stmts_ail(&f.body, 1)
        ));
    }
    for c in &app.crons {
        out.push_str(&format!("\ncron {} {{\n{}}}\n", c.interval_secs, fmt_stmts_ail(&c.body, 1)));
    }
    for r in &app.routes {
        let meth = match r.extra_method.as_deref() {
            Some(m) => m,
            None if r.is_post => "POST",
            None => "GET",
        };
        let (zone_label, inner_body) = extract_canonical_zone(&r.body);
        out.push_str(&format!(
            "\nzone {} -> {} {} {{\n{}}}\n",
            zone_label,
            meth,
            esc_str(&r.path),
            fmt_stmts_ail(inner_body, 1)
        ));
    }
    out
}

fn format_fn_ail(f: &UserFn) -> String {
    let params = infer_fn_param_list(&f.body);
    format!("\nfn {}({}) {{\n{}}}\n", f.name, params, fmt_stmts_ail(&f.body, 1))
}

fn format_cron_ail(c: &CronJob) -> String {
    format!("\ncron {} {{\n{}}}\n", c.interval_secs, fmt_stmts_ail(&c.body, 1))
}

fn format_route_ail(r: &Route) -> String {
    let meth = match r.extra_method.as_deref() {
        Some(m) => m,
        None if r.is_post => "POST",
        None => "GET",
    };
    let (zone_label, inner_body) = extract_canonical_zone(&r.body);
    format!(
        "\nzone {} -> {} {} {{\n{}}}\n",
        zone_label,
        meth,
        esc_str(&r.path),
        fmt_stmts_ail(inner_body, 1)
    )
}

/// Decompile an `AppProgram` into its original multi-file `.ail` layout
/// (`app.ail` + any `source_module` files preserved inside encrypted `.aiw`).
pub fn program_to_ail_files(app: &AppProgram) -> BTreeMap<String, String> {
    let mut modules: BTreeSet<String> = BTreeSet::new();
    for f in &app.fns {
        if let Some(m) = f.source_module.as_deref().filter(|m| is_safe_rel_ail_path(m)) {
            modules.insert(m.to_string());
        }
    }
    for c in &app.crons {
        if let Some(m) = c.source_module.as_deref().filter(|m| is_safe_rel_ail_path(m)) {
            modules.insert(m.to_string());
        }
    }
    for r in &app.routes {
        if let Some(m) = r.source_module.as_deref().filter(|m| is_safe_rel_ail_path(m)) {
            modules.insert(m.to_string());
        }
    }

    let mut files: BTreeMap<String, String> = BTreeMap::new();

    let mut root = String::new();
    root.push_str(&format!("app {}\n\n", esc_str(&app.name)));
    root.push_str("security {\n");
    root.push_str(&format!("  xss_escape: {}\n", app.xss_escape));
    root.push_str(&format!("  csrf: {}\n", app.csrf));
    if !app.vault_pk.is_empty() {
        root.push_str(&format!("  vault_pk: {}\n", esc_str(&app.vault_pk)));
    }
    root.push_str("}\n");
    if !modules.is_empty() {
        root.push('\n');
        for m in &modules {
            root.push_str(&format!("import {}\n", esc_str(m)));
        }
    }
    for f in app.fns.iter().filter(|x| x.source_module.is_none()) {
        root.push_str(&format_fn_ail(f));
    }
    for c in app.crons.iter().filter(|x| x.source_module.is_none()) {
        root.push_str(&format_cron_ail(c));
    }
    for r in app.routes.iter().filter(|x| x.source_module.is_none()) {
        root.push_str(&format_route_ail(r));
    }
    files.insert("app.ail".to_string(), root);

    for m in modules {
        let mut buf = format!("// AILanm module: {}\n", m);
        for f in app.fns.iter().filter(|x| x.source_module.as_deref() == Some(m.as_str())) {
            buf.push_str(&format_fn_ail(f));
        }
        for c in app.crons.iter().filter(|x| x.source_module.as_deref() == Some(m.as_str())) {
            buf.push_str(&format_cron_ail(c));
        }
        for r in app.routes.iter().filter(|x| x.source_module.as_deref() == Some(m.as_str())) {
            buf.push_str(&format_route_ail(r));
        }
        files.insert(m, buf);
    }

    files
}

/// Safely write decompiled `.ail` files into `out_dir`, blocking any path traversal or symlink escape.
pub fn write_ail_files_safe(
    out_dir: &Path,
    files: &BTreeMap<String, String>,
) -> Result<Vec<PathBuf>, String> {
    std::fs::create_dir_all(out_dir)
        .map_err(|e| format!("failed to create output directory {}: {}", out_dir.display(), e))?;
    let out_canon = std::fs::canonicalize(out_dir)
        .map_err(|e| format!("failed to canonicalize {}: {}", out_dir.display(), e))?;
    let mut written = Vec::with_capacity(files.len());
    for (rel, content) in files {
        if !is_safe_rel_ail_path(rel) {
            return Err(format!("refusing to write unsafe module path '{}'", rel));
        }
        let dest = out_dir.join(rel);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                format!("failed to create parent directory {}: {}", parent.display(), e)
            })?;
            let parent_canon = std::fs::canonicalize(parent).map_err(|e| {
                format!("failed to canonicalize {}: {}", parent.display(), e)
            })?;
            if !parent_canon.starts_with(&out_canon) {
                return Err(format!(
                    "refusing to write '{}' outside output directory (symlink escape blocked)",
                    rel
                ));
            }
        }
        std::fs::write(&dest, content)
            .map_err(|e| format!("failed to write {}: {}", dest.display(), e))?;
        written.push(dest);
    }
    Ok(written)
}

pub fn print_ail_spec() -> &'static str {
    r#"=== AILanm (.ail) Human-Readable Zero-Trust Language Specification ===
Pipeline:  app.ail (Human + AI auditable) -> ailanm compile -> ◈IR1 -> ailanm seal -> app.aiw (◈AIW2)
Decompile: ailanm compile -i app.ir1 --ail -o app.ail  |  ailanm unseal -i app.aiw --ail [--out-dir ./src]
All CLI commands (`check`, `test`, `seal`, `compile`) auto-detect `.ail` and `◈IR1`.

1. Top-Level Declarations:
  app "MyApp"                                     Required application name
  import "routes/admin.ail"                       Safe relative module import (cycle/traversal blocked)
  security { xss_escape: true, csrf: true, vault_pk: "ailanm_pk_..." }
  vault <table> {                                 Zero-trust table schema (compile-time enforced)
    name: sealed                                  Auto-wraps with ◈VAULT1 (X25519 offline-only)
    email: sealed + blind                         Auto-wraps ◈VAULT1 + emits email_blind (⌘4B)
    pass_hash: secret                             Compile error [E305] unless hashed with hash.argon2id()
    role: public                                  Plaintext field
  }
  fn <name>(arg0, arg1) { ... }                   Reusable function
  cron <seconds> { ... }                          Periodic background job
  zone <trust> -> <METHOD> "/path" { ... }        Mandatory trust zone (error [E201] if omitted)
    <trust>:  public | member | admin | role("editor")
    <METHOD>: GET | POST | PUT | DELETE | PATCH | WS

2. Compile-Time Security Guarantees:
  [E104] Anti-Leak:   Variables typed `sealed` or `ephemeral` cannot be passed to `emit`, `json`,
                      `text`, `h1..h3`, `title`, `msg`, `html`, `raw`, `audit`, `header`, `sse`, `ws.*`.
  [E201] Trust Zone:  Every route must explicitly declare `zone public|member|admin|role(...)`.
                      Non-public zones automatically wrap the route body in fail-closed 401/403 guards.
  [E004] Import Guard: `import` blocks `..`, absolute paths, symlinks escaping root, cycles, depth > 16, > 64 files.
  [E305] Secret Hash: `secret` vault fields and `ephemeral` values cannot be stored unhashed.

3. Statements:
  let x = <expr>  |  let x: ephemeral = req.password  |  let x: sealed = req.email
  ensure <cond> else deny <status> <msg>          Fail-closed guard (rest of block only runs if true)
  if <cond> { ... } else { ... }  |  for item in list { ... }  |  while <cond> { ... }
  commit <table>.put({ k: v, ... })               Schema-enforced DB insert (auto vault + blind)
  let rows = db.select("tbl", { ... })            Query DB (supports _search, _limit, _offset, _asc)
  let n = db.count("tbl", { ... })                Count matching rows
  db.insert "tbl", { ... }  |  db.update "tbl", <filter>, <updates>  |  db.delete "tbl", <filter>
  tx { ... }                                      Atomic DB transaction (auto-ROLLBACK on error or HTTP >= 400)
  call <fn>(...)  |  let r = call <fn>(...)  |  return <expr>  |  push <arr>, <val>
  session.issue <uid>[, <role>]  |  session.clear  |  session.revoke_all <uid>
  audit <action>, <detail>
  let r = bridge.call("name", <payload>)          One-shot or pooled NDJSON bridge (⌘70)
  let r = http.fetch("GET", <url>, <hdrs>, <body>)
  let r = smtp.send(<cfg>, <to>, <subj>, <body>)
  emit <expr>  |  deny <code> <msg>  |  raw <mime>, <body>  |  redirect "/path"  |  download <path>, <name>
  sse <event>, <data>  |  ws.send <msg>  |  ws.broadcast <msg>  |  header <k>, <v>
  layout bare|dark|light  |  lang <l>, <dir>  |  title/h1/h2/h3/text/msg/link/card/form/css/html/head/js

4. Built-In Expressions:
  req.<field>  |  hdr.<name>  |  session.user  |  session.role
  vault(x)  |  blind(x)  |  clean(x, max)  |  email(x)  |  pw_policy(pw, min, up, lo, dig, spc)
  hash.argon2id(pw)  |  hash.verify(pw, h)  |  otp.create(t)  |  otp.verify(t, c)
  reset.create(e)  |  reset.consume(tok)  |  hmac.verify(sec, body, sig)
  now()  |  truthy(x)  |  concat(a, b, ...)  |  len(x)  |  split(s, sep)  |  replace(s, a, b)  |  contains(h, n)  |  json_parse(s)
"#
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ail_compile_roundtrip_and_auto_vault() {
        let src = r#"
            app "Tizuvo"
            security {
                xss_escape: true
                csrf: true
                vault_pk: "ailanm_pk_test"
            }
            vault users {
                name: sealed
                email: sealed + blind
                pass_hash: secret
                role: public
            }
            zone public -> POST "/api/register" {
                let pw: ephemeral = req.password
                ensure len(pw) >= 12 else deny 400 "Password too short"
                commit users.put({
                    name: req.name,
                    email: req.email,
                    pass_hash: hash.argon2id(pw),
                    role: "member"
                })
                emit { ok: true }
            }
            zone admin -> GET "/admin" {
                let rows = db.select("users", { _limit: 10 })
                emit { ok: true, items: rows }
            }
        "#;

        let app = parse_ail(src).expect("valid .ail should compile");
        assert_eq!(app.name, "Tizuvo");
        assert_eq!(app.routes.len(), 2);

        // Round-trip through canonical ◈IR1
        let ir1 = ir::program_to_ir1(&app).expect("program_to_ir1");
        assert!(ir1.starts_with("◈IR1|"));
        let reparsed = ir::parse_ir1(&ir1).expect("parse_ir1 roundtrip");
        assert_eq!(app, reparsed);

        // Verify decompiler produces valid .ail output
        let decompiled = program_to_ail(&app);
        assert!(decompiled.contains("app \"Tizuvo\""));
        assert!(decompiled.contains("zone public -> POST \"/api/register\""));
    }

    #[test]
    fn test_ail_rejects_missing_zone() {
        let src = r#"
            app "Bad"
            GET "/" {
                emit { ok: true }
            }
        "#;
        let err = parse_ail(src).unwrap_err();
        assert!(err.contains("E201"), "expected E201, got: {}", err);
    }

    #[test]
    fn test_ail_rejects_ephemeral_leak() {
        let src = r#"
            app "Leak"
            zone public -> POST "/leak" {
                let pw: ephemeral = req.password
                emit { leaked: pw }
            }
        "#;
        let err = parse_ail(src).unwrap_err();
        assert!(err.contains("E104"), "expected E104, got: {}", err);
    }

    #[test]
    fn test_ail_rejects_unhashed_secret_field() {
        let src = r#"
            app "Unhashed"
            vault users {
                pass_hash: secret
            }
            zone public -> POST "/reg" {
                commit users.put({ pass_hash: req.password })
                emit { ok: true }
            }
        "#;
        let err = parse_ail(src).unwrap_err();
        assert!(err.contains("E305"), "expected E305, got: {}", err);
    }

    #[test]
    fn test_ail_decompile_fn_params_zones_and_password_roundtrip() {
        let src = r#"
app "RoundTrip"
security { xss_escape: true, csrf: true }

fn greet(who, role) {
  return concat(who, ":", role)
}

zone member -> GET "/me" {
  let msg = call greet(session.user, session.role)
  emit { ok: true, msg: msg }
}

zone admin -> GET "/admin" {
  form POST "/admin/pw" {
    password "opt_pw", "Optional Password", false
    button "Save", 1
  }
}
"#;
        let prog1 = parse_ail(src).expect("initial .ail parse");
        let decompiled = program_to_ail(&prog1);
        assert!(decompiled.contains("fn greet(v0, v1)"), "missing inferred fn params: {}", decompiled);
        assert!(decompiled.contains("zone member -> GET \"/me\""), "missing member zone: {}", decompiled);
        assert!(decompiled.contains("zone admin -> GET \"/admin\""), "missing admin zone: {}", decompiled);
        assert!(decompiled.contains("password \"opt_pw\", \"Optional Password\", false"), "missing false flag: {}", decompiled);

        let prog2 = parse_ail(&decompiled).expect("re-parse decompiled .ail");
        assert_eq!(prog1, prog2);
    }

    #[test]
    fn test_ail_tx_roundtrip() {
        let src = r#"
app "TxApp"
security { xss_escape: true, csrf: true }

zone member -> POST "/transfer" {
  tx {
    db.update "accounts", { id: "a1" }, { bal: 90 }
    db.update "accounts", { id: "a2" }, { bal: 110 }
  }
  emit { ok: true }
}
"#;
        let prog1 = parse_ail(src).expect("parse tx");
        let ir = ir::program_to_ir1(&prog1).expect("to ir1");
        assert!(ir.contains("⌘58{"), "expected ⌘58 in IR1: {}", ir);
        let decompiled = program_to_ail(&prog1);
        assert!(decompiled.contains("tx {"), "expected tx block in .ail: {}", decompiled);
        let prog2 = parse_ail(&decompiled).expect("re-parse tx");
        assert_eq!(prog1, prog2);
    }

    #[test]
    fn test_ail_multifile_import_recovery_and_traversal_block() {
        assert!(!is_safe_rel_ail_path("../secret.ail"));
        assert!(!is_safe_rel_ail_path("/etc/passwd.ail"));
        assert!(!is_safe_rel_ail_path("routes\\admin.ail"));
        assert!(!is_safe_rel_ail_path("routes/admin.txt"));
        assert!(is_safe_rel_ail_path("routes/admin.ail"));

        let tmp = std::env::temp_dir().join(format!(
            "ailanm_import_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let routes_dir = tmp.join("routes");
        std::fs::create_dir_all(&routes_dir).unwrap();
        std::fs::write(
            routes_dir.join("admin.ail"),
            r#"zone admin -> GET "/admin/users" { emit { ok: true } }"#,
        )
        .unwrap();
        let root_src = r#"
app "MultiFile"
security { xss_escape: true, csrf: true }
import "routes/admin.ail"
zone public -> GET "/" { emit { ok: true } }
"#;
        std::fs::write(tmp.join("app.ail"), root_src).unwrap();

        let prog = parse_ail_with_base(root_src, Some(&tmp)).expect("multi-file parse");
        assert_eq!(prog.routes.len(), 2);
        let files = program_to_ail_files(&prog);
        assert!(files.contains_key("app.ail"));
        assert!(files.contains_key("routes/admin.ail"));
        assert!(files["app.ail"].contains(r#"import "routes/admin.ail""#));

        let out_dir = tmp.join("recovered");
        write_ail_files_safe(&out_dir, &files).expect("safe write");
        assert!(out_dir.join("app.ail").exists());
        assert!(out_dir.join("routes/admin.ail").exists());

        // Path traversal must fail with E004
        let bad = r#"app "Bad" import "../outside.ail" zone public -> GET "/" { emit { ok: true } }"#;
        let err = parse_ail_with_base(bad, Some(&tmp)).unwrap_err();
        assert!(err.contains("E004"), "expected E004, got: {}", err);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
