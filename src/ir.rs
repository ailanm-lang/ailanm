use base64::{engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64U}, Engine as _};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::cell::Cell;

thread_local! {
    static PARSE_DEPTH: Cell<usize> = const { Cell::new(0) };
}

struct DepthGuard;

impl DepthGuard {
    fn enter() -> Result<Self, IrError> {
        let cur = PARSE_DEPTH.with(|d| {
            let v = d.get() + 1;
            d.set(v);
            v
        });
        if cur > 24 {
            PARSE_DEPTH.with(|d| d.set(d.get().saturating_sub(1)));
            return Err(IrError {
                code: "ERR_DEPTH",
                detail: "maximum IR nesting depth (24) exceeded".into(),
            });
        }
        Ok(Self)
    }
}

impl Drop for DepthGuard {
    fn drop(&mut self) {
        PARSE_DEPTH.with(|d| d.set(d.get().saturating_sub(1)));
    }
}

/// Logical VM opcodes before per-build Fisher-Yates permutation.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LogicalOp {
    AppHeader = 0x01,
    SecurityCfg = 0x02,
    RouteGet = 0x10,
    RoutePost = 0x11,
    SetLayout = 0x20,
    SetTitle = 0x21,
    Heading = 0x22,
    Text = 0x23,
    FormStart = 0x2A,
    InputText = 0x2B,
    InputArea = 0x2C,
    Button = 0x2D,
    Message = 0x2E,
    IfElse = 0x2F,
    ValidateText = 0x30,
    VaultSeal = 0x4F,
    DbSelect = 0x50,
    DbInsert = 0x51,
    ExtBridge = 0x70,
    AssignReg = 0x80,
    ReturnJson = 0x90,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum Expr {
    HexStr(String),
    Int(i64),
    Float(f64),
    Reg(usize),
    RegField(usize, Vec<String>),
    ReqField(String),
    ReqHeader(String),
    SessionUser,
    SessionRole,
    Call { op: u8, args: Vec<Expr> },
    Map(Vec<(String, Expr)>),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum Stmt {
    SetLayout(u8),
    SetTitle(Expr),
    Heading(u8, Expr),
    Text(Expr),
    Link {
        href: String,
        label: Expr,
    },
    Card {
        title: Expr,
        body: Vec<Stmt>,
    },
    Form {
        action: String,
        method: u8, // 0 = GET, 1 = POST
        fields: Vec<Stmt>,
    },
    Input {
        name: String,
        label: String,
        required: bool,
        multiline: bool,
        password: bool,
    },
    Button {
        label: String,
        style: u8,
    },
    CustomCss(Expr),
    CustomHtml(Expr),
    CustomHead(Expr),
    CustomJs(Expr),
    SetLang {
        lang: Expr,
        dir: Expr,
    },
    FileDownload {
        path: Expr,
        filename: Expr,
    },
    SetHeader(Expr, Expr),
    HttpStatus(u16, Expr),
    Message(Expr),
    Redirect(String),
    Assign(usize, Expr),
    ArrayPush(usize, Expr),
    IfElse {
        cond: Expr,
        then_branch: Vec<Stmt>,
        else_branch: Vec<Stmt>,
    },
    ForEach {
        list_reg: usize,
        item_reg: usize,
        body: Vec<Stmt>,
    },
    WhileLoop {
        cond: Expr,
        body: Vec<Stmt>,
    },
    CallFn {
        reg: Option<usize>,
        name: String,
        args: Vec<Expr>,
    },
    ReturnVal(Expr),
    SetSession(Expr, Option<Expr>),
    ClearSession,
    RevokeUserSessions(Expr),
    AuditLog(Expr, Expr),
    DbInsert {
        table: String,
        fields: Vec<(String, Expr)>,
    },
    DbSelect {
        reg: usize,
        table: String,
        filter: Expr,
    },
    DbCount {
        reg: usize,
        table: String,
        filter: Expr,
    },
    DbUpdate {
        table: String,
        filter: Expr,
        updates: Expr,
    },
    DbDelete {
        table: String,
        filter: Expr,
    },
    /// ⌘58{<stmts>} — Atomic database transaction (auto-rollback on error or HTTP >= 400)
    DbTx(Vec<Stmt>),
    ExtBridge {
        reg: usize,
        bridge: String,
        payload: Expr,
    },
    HttpFetch {
        reg: usize,
        method: String,
        url: Expr,
        headers: Expr,
        body: Expr,
    },
    SmtpSend {
        reg: usize,
        cfg: Expr,
        to: Expr,
        subject: Expr,
        body: Expr,
    },
    SseEvent(Expr, Expr),
    WsSend {
        broadcast: bool,
        msg: Expr,
    },
    ReturnJson(Expr),
    ReturnRaw {
        mime: Expr,
        body: Expr,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Route {
    pub is_post: bool,
    #[serde(default)]
    pub extra_method: Option<String>,
    pub path: String,
    pub body: Vec<Stmt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_module: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CronJob {
    pub interval_secs: u64,
    pub body: Vec<Stmt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_module: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UserFn {
    pub name: String,
    pub body: Vec<Stmt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_module: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AppProgram {
    pub name: String,
    pub xss_escape: bool,
    pub csrf: bool,
    pub vault_pk: String,
    pub routes: Vec<Route>,
    #[serde(default)]
    pub crons: Vec<CronJob>,
    #[serde(default)]
    pub fns: Vec<UserFn>,
}

impl AppProgram {
    pub fn strip_source_modules(&mut self) {
        for r in &mut self.routes {
            r.source_module = None;
        }
        for c in &mut self.crons {
            c.source_module = None;
        }
        for f in &mut self.fns {
            f.source_module = None;
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShuffledBuild {
    pub build_salt: [u8; 32],
    /// Maps LogicalOp (u8) -> Per-Build Shuffled Bytecode (u8)
    pub opcode_map: Vec<u8>,
    #[serde(default)]
    pub ops_shuffled: bool,
    pub app: AppProgram,
}

#[derive(Debug)]
pub struct IrError {
    pub code: &'static str,
    pub detail: String,
}

impl std::fmt::Display for IrError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.detail)
    }
}

impl std::error::Error for IrError {}

pub fn decode_hex_utf8(h: &str) -> Result<String, IrError> {
    let t = h.trim();
    if let Some(hex_part) = t.strip_prefix("hex:") {
        let bytes = hex::decode(hex_part).map_err(|e| IrError {
            code: "ERR_HEX_LITERAL",
            detail: format!("invalid hex '{}': {}", hex_part, e),
        })?;
        return String::from_utf8(bytes).map_err(|e| IrError {
            code: "ERR_UTF8_LITERAL",
            detail: format!("invalid utf8: {}", e),
        });
    }
    if let Some(b64_part) = t.strip_prefix("b64:") {
        let bytes = B64
            .decode(b64_part)
            .or_else(|_| B64U.decode(b64_part))
            .map_err(|e| IrError {
                code: "ERR_B64_LITERAL",
                detail: format!("invalid base64 '{}': {}", t, e),
            })?;
        return String::from_utf8(bytes).map_err(|e| IrError {
            code: "ERR_UTF8_LITERAL",
            detail: format!("invalid utf8: {}", e),
        });
    }
    if let Some(bin_part) = t.strip_prefix("bin:") {
        let bits: String = bin_part.chars().filter(|c| !c.is_whitespace()).collect();
        if !bits.len().is_multiple_of(8) || !bits.chars().all(|c| c == '0' || c == '1') {
            return Err(IrError {
                code: "ERR_BIN_LITERAL",
                detail: "binary literal must be 8-bit multiples of '0' and '1' only".into(),
            });
        }
        let mut bytes = Vec::with_capacity(bits.len() / 8);
        for chunk in bits.as_bytes().chunks(8) {
            let s = std::str::from_utf8(chunk).unwrap();
            let b = u8::from_str_radix(s, 2).map_err(|_| IrError {
                code: "ERR_BIN_LITERAL",
                detail: "bad binary byte".into(),
            })?;
            bytes.push(b);
        }
        return String::from_utf8(bytes).map_err(|e| IrError {
            code: "ERR_UTF8_LITERAL",
            detail: format!("invalid utf8: {}", e),
        });
    }
    let bytes = hex::decode(t).map_err(|e| IrError {
        code: "ERR_HEX_LITERAL",
        detail: format!("invalid hex '{}': {}", h, e),
    })?;
    String::from_utf8(bytes).map_err(|e| IrError {
        code: "ERR_UTF8_LITERAL",
        detail: format!("invalid utf8: {}", e),
    })
}

/// Generate a deterministic-from-salt Fisher-Yates permutation of 0..=255.
/// Every build uses a fresh random 256-bit salt, so every build has unique opcode values.
pub fn generate_build_permutation() -> ([u8; 32], Vec<u8>) {
    let mut salt = [0u8; 32];
    OsRng.fill_bytes(&mut salt);

    let mut table: Vec<u8> = (0u8..=255u8).collect();
    let mut rng_state = blake3::Hasher::new();
    rng_state.update(b"AILanm::OpShuffle::v1");
    rng_state.update(&salt);
    let mut xof = rng_state.finalize_xof();
    let mut buf = [0u8; 2048];
    xof.fill(&mut buf);

    let mut pos = 0usize;
    for i in (1..256).rev() {
        let bound = (i + 1) as u32;
        let limit = u32::MAX - (u32::MAX % bound);
        let j = loop {
            if pos + 4 > buf.len() {
                xof.fill(&mut buf);
                pos = 0;
            }
            let r = u32::from_le_bytes([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]]);
            pos += 4;
            if r < limit {
                break (r % bound) as usize;
            }
        };
        table.swap(i, j);
    }
    (salt, table)
}

/// Parse compact `◈IR1|...` AI-only source into a validated `AppProgram`.
pub fn parse_ir1(input: &str) -> Result<AppProgram, IrError> {
    PARSE_DEPTH.with(|d| d.set(0));
    let trimmed = input.trim();
    let body = trimmed.strip_prefix("◈IR1|").ok_or(IrError {
        code: "ERR_HEADER",
        detail: "source must start with '◈IR1|'".into(),
    })?;

    let top_segments = split_top_level(body, '|');
    let mut app_name = String::new();
    let mut xss_escape = true;
    let mut csrf = true;
    let mut vault_pk = String::new();
    let mut routes = Vec::new();
    let mut crons = Vec::new();
    let mut fns = Vec::new();

    for seg in top_segments {
        let seg = seg.trim();
        if seg.is_empty() {
            continue;
        }
        if let Some(hex_name) = seg.strip_prefix("⌘01:") {
            app_name = decode_hex_utf8(hex_name)?;
        } else if let Some(cfg) = seg.strip_prefix("⌘02[") {
            let inner = cfg.strip_suffix(']').ok_or(IrError {
                code: "ERR_OP_02",
                detail: "missing ']' in ⌘02".into(),
            })?;
            let parts: Vec<&str> = inner.split(',').collect();
            if parts.len() != 3 {
                return Err(IrError {
                    code: "ERR_OP_02",
                    detail: "⌘02 requires 3 args: [xss_0_1,csrf_0_1,hex_vault_pk]".into(),
                });
            }
            let xss_s = parts[0].trim();
            let csrf_s = parts[1].trim();
            if !matches!(xss_s, "0" | "1") || !matches!(csrf_s, "0" | "1") {
                return Err(IrError {
                    code: "ERR_OP_02",
                    detail: "⌘02 flags must be 0 or 1: [xss_0_1,csrf_0_1,hex_vault_pk]".into(),
                });
            }
            xss_escape = xss_s == "1";
            csrf = csrf_s == "1";
            vault_pk = decode_hex_utf8(parts[2])?;
        } else if let Some(rest) = seg.strip_prefix("⌘10[") {
            routes.push(parse_route(false, None, rest)?);
        } else if let Some(rest) = seg.strip_prefix("⌘11[") {
            routes.push(parse_route(true, None, rest)?);
        } else if let Some(rest) = seg.strip_prefix("⌘12[") {
            routes.push(parse_route(true, Some("PUT".into()), rest)?);
        } else if let Some(rest) = seg.strip_prefix("⌘13[") {
            routes.push(parse_route(true, Some("DELETE".into()), rest)?);
        } else if let Some(rest) = seg.strip_prefix("⌘14[") {
            routes.push(parse_route(true, Some("PATCH".into()), rest)?);
        } else if let Some(rest) = seg.strip_prefix("⌘15[") {
            routes.push(parse_route(false, Some("WS".into()), rest)?);
        } else if let Some(rest) = seg.strip_prefix("⌘18[") {
            let close_br = rest.find(']').ok_or(IrError {
                code: "ERR_OP_18",
                detail: "missing ']' after function name".into(),
            })?;
            let fn_name = decode_hex_utf8(&rest[..close_br])?;
            let after = rest[close_br + 1..].trim();
            let block = after
                .strip_prefix('{')
                .and_then(|s| s.strip_suffix('}'))
                .ok_or(IrError {
                    code: "ERR_OP_18",
                    detail: "function body must be wrapped in {...}".into(),
                })?;
            fns.push(UserFn {
                name: fn_name,
                body: parse_stmt_list(block)?,
                source_module: None,
            });
        } else if let Some(rest) = seg.strip_prefix("⌘19[") {
            let close_br = rest.find(']').ok_or(IrError {
                code: "ERR_OP_19",
                detail: "missing ']' after cron interval".into(),
            })?;
            let secs = rest[..close_br].trim().parse::<u64>().map_err(|_| IrError {
                code: "ERR_OP_19",
                detail: "cron interval must be integer seconds".into(),
            })?;
            let after = rest[close_br + 1..].trim();
            let block = after
                .strip_prefix('{')
                .and_then(|s| s.strip_suffix('}'))
                .ok_or(IrError {
                    code: "ERR_OP_19",
                    detail: "cron body must be wrapped in {...}".into(),
                })?;
            crons.push(CronJob {
                interval_secs: secs.max(1),
                body: parse_stmt_list(block)?,
                source_module: None,
            });
        } else {
            return Err(IrError {
                code: "ERR_UNKNOWN_TOP_OP",
                detail: format!("unexpected top-level segment: {}", seg),
            });
        }
    }

    if app_name.is_empty() {
        return Err(IrError {
            code: "ERR_MISSING_APP",
            detail: "missing ⌘01:<hex_name>".into(),
        });
    }
    if routes.is_empty() {
        return Err(IrError {
            code: "ERR_NO_ROUTES",
            detail: "at least one route (⌘10..⌘15) is required".into(),
        });
    }

    Ok(AppProgram {
        name: app_name,
        xss_escape,
        csrf,
        vault_pk,
        routes,
        crons,
        fns,
    })
}

fn parse_route(is_post: bool, extra_method: Option<String>, rest: &str) -> Result<Route, IrError> {
    let close_br = rest.find(']').ok_or(IrError {
        code: "ERR_ROUTE_PATH",
        detail: "missing ']' after route path".into(),
    })?;
    let hex_path = &rest[..close_br];
    let path = decode_hex_utf8(hex_path)?;
    let after = rest[close_br + 1..].trim();
    let block = after
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .ok_or(IrError {
            code: "ERR_ROUTE_BODY",
            detail: "route body must be wrapped in {...}".into(),
        })?;
    let body = parse_stmt_list(block)?;
    Ok(Route {
        is_post,
        extra_method,
        path,
        body,
        source_module: None,
    })
}

fn parse_stmt_list(block: &str) -> Result<Vec<Stmt>, IrError> {
    let mut stmts = Vec::new();
    for raw in split_top_level_multi(block, &[';', '|']) {
        let s = raw.trim();
        if s.is_empty() {
            continue;
        }
        stmts.push(parse_stmt(s)?);
    }
    Ok(stmts)
}

fn parse_stmt(s: &str) -> Result<Stmt, IrError> {
    let _guard = DepthGuard::enter()?;
    if let Some(val) = s.strip_prefix("⌘20:") {
        let id = val.trim().parse::<u8>().map_err(|_| IrError {
            code: "ERR_OP_20",
            detail: "layout id must be u8".into(),
        })?;
        return Ok(Stmt::SetLayout(id));
    }
    if let Some(val) = s.strip_prefix("⌘21:") {
        return Ok(Stmt::SetTitle(parse_expr(val)?));
    }
    if let Some(inner) = strip_call(s, "⌘22")? {
        let args = split_top_level(inner, ',');
        if args.len() != 2 {
            return Err(IrError {
                code: "ERR_OP_22",
                detail: "⌘22(level, expr) requires 2 args".into(),
            });
        }
        let lvl = args[0].trim().parse::<u8>().map_err(|_| IrError {
            code: "ERR_OP_22",
            detail: "heading level must be 1..3".into(),
        })?;
        if !(1..=3).contains(&lvl) {
            return Err(IrError {
                code: "ERR_OP_22",
                detail: "heading level must be 1..3".into(),
            });
        }
        return Ok(Stmt::Heading(lvl, parse_expr(args[1])?));
    }
    if let Some(inner) = strip_call(s, "⌘23")? {
        return Ok(Stmt::Text(parse_expr(inner)?));
    }
    if let Some(inner) = strip_call(s, "⌘24")? {
        let args = split_top_level(inner, ',');
        if args.len() != 2 {
            return Err(IrError {
                code: "ERR_OP_24",
                detail: "⌘24(hex_href, label_expr) requires 2 args".into(),
            });
        }
        return Ok(Stmt::Link {
            href: decode_hex_utf8(args[0])?,
            label: parse_expr(args[1])?,
        });
    }
    if let Some(rest) = s.strip_prefix("⌘25(") {
        let close_p = find_matching(rest, '(', ')').ok_or(IrError {
            code: "ERR_OP_25",
            detail: "unclosed '(' in ⌘25".into(),
        })?;
        let title = parse_expr(&rest[..close_p])?;
        let tail = rest[close_p + 1..].trim();
        let block = tail
            .strip_prefix('{')
            .and_then(|x| x.strip_suffix('}'))
            .ok_or(IrError {
                code: "ERR_OP_25",
                detail: "⌘25 body must be in {...}".into(),
            })?;
        return Ok(Stmt::Card {
            title,
            body: parse_stmt_list(block)?,
        });
    }
    if let Some(inner) = strip_call(s, "⌘27")? {
        return Ok(Stmt::Redirect(decode_hex_utf8(inner)?));
    }
    if let Some(inner) = strip_call(s, "⌘2E")? {
        return Ok(Stmt::Message(parse_expr(inner)?));
    }
    if let Some(rest) = s.strip_prefix("⌘2F(") {
        let close_p = find_matching(rest, '(', ')').ok_or(IrError {
            code: "ERR_OP_2F",
            detail: "unclosed '(' in ⌘2F".into(),
        })?;
        let cond = parse_expr(&rest[..close_p])?;
        let tail = rest[close_p + 1..].trim();
        let then_start = tail.strip_prefix('{').ok_or(IrError {
            code: "ERR_OP_2F",
            detail: "expected '{' for then branch in ⌘2F".into(),
        })?;
        let then_end = find_matching(then_start, '{', '}').ok_or(IrError {
            code: "ERR_OP_2F",
            detail: "unclosed '{' in ⌘2F then branch".into(),
        })?;
        let then_branch = parse_stmt_list(&then_start[..then_end])?;
        let after_then = then_start[then_end + 1..].trim();
        let else_branch = if after_then.is_empty() {
            Vec::new()
        } else {
            let eb = after_then
                .strip_prefix('{')
                .and_then(|x| x.strip_suffix('}'))
                .ok_or(IrError {
                    code: "ERR_OP_2F",
                    detail: "else branch in ⌘2F must be in {...}".into(),
                })?;
            parse_stmt_list(eb)?
        };
        return Ok(Stmt::IfElse {
            cond,
            then_branch,
            else_branch,
        });
    }
    if let Some(rest) = s.strip_prefix("⌘2G(") {
        let close_p = find_matching(rest, '(', ')').ok_or(IrError {
            code: "ERR_OP_2G",
            detail: "unclosed '(' in ⌘2G".into(),
        })?;
        let args = split_top_level(&rest[..close_p], ',');
        if args.len() != 2 {
            return Err(IrError {
                code: "ERR_OP_2G",
                detail: "⌘2G($list_reg, $item_reg){...} requires 2 args".into(),
            });
        }
        let list_reg = args[0]
            .trim()
            .strip_prefix('$')
            .and_then(|x| x.parse::<usize>().ok())
            .filter(|&r| r <= 99)
            .ok_or(IrError {
                code: "ERR_OP_2G",
                detail: "first arg of ⌘2G must be $0..$99".into(),
            })?;
        let item_reg = args[1]
            .trim()
            .strip_prefix('$')
            .and_then(|x| x.parse::<usize>().ok())
            .filter(|&r| r <= 99)
            .ok_or(IrError {
                code: "ERR_OP_2G",
                detail: "second arg of ⌘2G must be $0..$99".into(),
            })?;
        let tail = rest[close_p + 1..].trim();
        let block = tail
            .strip_prefix('{')
            .and_then(|x| x.strip_suffix('}'))
            .ok_or(IrError {
                code: "ERR_OP_2G",
                detail: "⌘2G body must be in {...}".into(),
            })?;
        return Ok(Stmt::ForEach {
            list_reg,
            item_reg,
            body: parse_stmt_list(block)?,
        });
    }
    if let Some(inner) = strip_call(s, "⌘42")? {
        let args = split_top_level(inner, ',');
        if args.len() == 1 {
            return Ok(Stmt::SetSession(parse_expr(args[0])?, None));
        } else if args.len() == 2 {
            return Ok(Stmt::SetSession(parse_expr(args[0])?, Some(parse_expr(args[1])?)));
        }
        return Err(IrError {
            code: "ERR_OP_42",
            detail: "⌘42(uid[, role]) requires 1 or 2 args".into(),
        });
    }
    if strip_call(s, "⌘43")?.is_some() {
        return Ok(Stmt::ClearSession);
    }
    if let Some(inner) = strip_call(s, "⌘4A")? {
        return Ok(Stmt::RevokeUserSessions(parse_expr(inner)?));
    }
    if let Some(inner) = strip_call(s, "⌘29")? {
        let args = split_top_level(inner, ',');
        if args.len() != 2 {
            return Err(IrError {
                code: "ERR_OP_29",
                detail: "⌘29(path_expr, filename_expr) requires 2 args".into(),
            });
        }
        return Ok(Stmt::FileDownload {
            path: parse_expr(args[0])?,
            filename: parse_expr(args[1])?,
        });
    }
    if let Some(inner) = strip_call(s, "⌘34")? {
        let args = split_top_level(inner, ',');
        if args.len() != 2 {
            return Err(IrError {
                code: "ERR_OP_34",
                detail: "⌘34(name_expr, val_expr) requires 2 args".into(),
            });
        }
        return Ok(Stmt::SetHeader(parse_expr(args[0])?, parse_expr(args[1])?));
    }
    if let Some(inner) = strip_call(s, "⌘56")? {
        let args = split_top_level(inner, ',');
        if args.len() != 2 {
            return Err(IrError {
                code: "ERR_OP_56",
                detail: "⌘56(action_expr, detail_expr) requires 2 args".into(),
            });
        }
        return Ok(Stmt::AuditLog(parse_expr(args[0])?, parse_expr(args[1])?));
    }
    if let Some(inner) = strip_call(s, "⌘2L")? {
        let args = split_top_level(inner, ',');
        if args.len() != 2 {
            return Err(IrError {
                code: "ERR_OP_2L",
                detail: "⌘2L(lang_expr, dir_expr) requires 2 args".into(),
            });
        }
        return Ok(Stmt::SetLang {
            lang: parse_expr(args[0])?,
            dir: parse_expr(args[1])?,
        });
    }
    if let Some(rest) = s.strip_prefix("⌘2W(") {
        let close_p = find_matching(rest, '(', ')').ok_or(IrError {
            code: "ERR_OP_2W",
            detail: "unclosed '(' in ⌘2W".into(),
        })?;
        let cond = parse_expr(&rest[..close_p])?;
        let tail = rest[close_p + 1..].trim();
        let block = tail
            .strip_prefix('{')
            .and_then(|x| x.strip_suffix('}'))
            .ok_or(IrError {
                code: "ERR_OP_2W",
                detail: "⌘2W body must be in {...}".into(),
            })?;
        return Ok(Stmt::WhileLoop {
            cond,
            body: parse_stmt_list(block)?,
        });
    }
    if let Some(inner) = strip_call(s, "⌘80")? {
        let args = split_top_level(inner, ',');
        if args.is_empty() {
            return Err(IrError {
                code: "ERR_OP_80",
                detail: "⌘80(lit_fn_name, ...) requires at least 1 arg".into(),
            });
        }
        let name = decode_hex_utf8(args[0])?;
        let mut fn_args = Vec::new();
        for a in &args[1..] {
            fn_args.push(parse_expr(a)?);
        }
        return Ok(Stmt::CallFn {
            reg: None,
            name,
            args: fn_args,
        });
    }
    if let Some(inner) = strip_call(s, "⌘81")? {
        return Ok(Stmt::ReturnVal(parse_expr(inner)?));
    }
    if let Some(inner) = strip_call(s, "⌘82")? {
        let args = split_top_level(inner, ',');
        if args.len() != 2 {
            return Err(IrError {
                code: "ERR_OP_82",
                detail: "⌘82($arr_reg, expr) requires 2 args".into(),
            });
        }
        let reg = args[0]
            .trim()
            .strip_prefix('$')
            .and_then(|x| x.parse::<usize>().ok())
            .filter(|&r| r <= 99)
            .ok_or(IrError {
                code: "ERR_OP_82",
                detail: "first arg of ⌘82 must be $0..$99".into(),
            })?;
        return Ok(Stmt::ArrayPush(reg, parse_expr(args[1])?));
    }
    if let Some(inner) = strip_call(s, "⌘92")? {
        return Ok(Stmt::WsSend {
            broadcast: false,
            msg: parse_expr(inner)?,
        });
    }
    if let Some(inner) = strip_call(s, "⌘93")? {
        return Ok(Stmt::WsSend {
            broadcast: true,
            msg: parse_expr(inner)?,
        });
    }
    if let Some(inner) = strip_call(s, "⌘91")? {
        let args = split_top_level(inner, ',');
        if args.len() != 2 {
            return Err(IrError {
                code: "ERR_OP_91",
                detail: "⌘91(event_expr, data_expr) requires 2 args".into(),
            });
        }
        return Ok(Stmt::SseEvent(parse_expr(args[0])?, parse_expr(args[1])?));
    }
    if let Some(rest) = s.strip_prefix("⌘2A(") {
        let close_p = find_matching(rest, '(', ')').ok_or(IrError {
            code: "ERR_OP_2A",
            detail: "unclosed '(' in ⌘2A".into(),
        })?;
        let head = &rest[..close_p];
        let tail = rest[close_p + 1..].trim();
        let h_args = split_top_level(head, ',');
        if h_args.len() != 2 {
            return Err(IrError {
                code: "ERR_OP_2A",
                detail: "⌘2A(hex_action, method_0_1) requires 2 args".into(),
            });
        }
        let action = decode_hex_utf8(h_args[0])?;
        let method = h_args[1].trim().parse::<u8>().map_err(|_| IrError {
            code: "ERR_OP_2A",
            detail: "method must be 0 or 1".into(),
        })?;
        if method > 1 {
            return Err(IrError {
                code: "ERR_OP_2A",
                detail: "method must be 0 or 1".into(),
            });
        }
        let fields_str = tail
            .strip_prefix('[')
            .and_then(|x| x.strip_suffix(']'))
            .ok_or(IrError {
                code: "ERR_OP_2A",
                detail: "⌘2A fields must be in [...]".into(),
            })?;
        let mut fields = Vec::new();
        for f in split_top_level_multi(fields_str, &[',', ';']) {
            let f = f.trim();
            if !f.is_empty() {
                fields.push(parse_stmt(f)?);
            }
        }
        return Ok(Stmt::Form {
            action,
            method,
            fields,
        });
    }
    if let Some(inner) = strip_call(s, "⌘2B")? {
        let args = split_top_level(inner, ',');
        if args.len() != 3 {
            return Err(IrError {
                code: "ERR_OP_2B",
                detail: "⌘2B(hex_name, hex_label, req_0_1) requires 3 args".into(),
            });
        }
        let required = match args[2].trim() {
            "0" => false,
            "1" => true,
            other => {
                return Err(IrError {
                    code: "ERR_OP_2B",
                    detail: format!("⌘2B req flag must be 0 or 1, got '{}'", other),
                });
            }
        };
        return Ok(Stmt::Input {
            name: decode_hex_utf8(args[0])?,
            label: decode_hex_utf8(args[1])?,
            required,
            multiline: false,
            password: false,
        });
    }
    if let Some(inner) = strip_call(s, "⌘2C")? {
        let args = split_top_level(inner, ',');
        if args.len() != 3 {
            return Err(IrError {
                code: "ERR_OP_2C",
                detail: "⌘2C(hex_name, hex_label, req_0_1) requires 3 args".into(),
            });
        }
        let required = match args[2].trim() {
            "0" => false,
            "1" => true,
            other => {
                return Err(IrError {
                    code: "ERR_OP_2C",
                    detail: format!("⌘2C req flag must be 0 or 1, got '{}'", other),
                });
            }
        };
        return Ok(Stmt::Input {
            name: decode_hex_utf8(args[0])?,
            label: decode_hex_utf8(args[1])?,
            required,
            multiline: true,
            password: false,
        });
    }
    if let Some(inner) = strip_call(s, "⌘26")? {
        let args = split_top_level(inner, ',');
        if args.len() != 3 {
            return Err(IrError {
                code: "ERR_OP_26",
                detail: "⌘26(hex_name, hex_label, req_0_1) requires 3 args".into(),
            });
        }
        let required = match args[2].trim() {
            "0" => false,
            "1" => true,
            other => {
                return Err(IrError {
                    code: "ERR_OP_26",
                    detail: format!("⌘26 req flag must be 0 or 1, got '{}'", other),
                });
            }
        };
        return Ok(Stmt::Input {
            name: decode_hex_utf8(args[0])?,
            label: decode_hex_utf8(args[1])?,
            required,
            multiline: false,
            password: true,
        });
    }
    if let Some(inner) = strip_call(s, "⌘2D")? {
        let args = split_top_level(inner, ',');
        if args.len() != 2 {
            return Err(IrError {
                code: "ERR_OP_2D",
                detail: "⌘2D(hex_label, style) requires 2 args".into(),
            });
        }
        let style = args[1].trim().parse::<u8>().map_err(|_| IrError {
            code: "ERR_OP_2D",
            detail: "⌘2D style must be u8".into(),
        })?;
        return Ok(Stmt::Button {
            label: decode_hex_utf8(args[0])?,
            style,
        });
    }
    if let Some(inner) = strip_call(s, "⌘28")? {
        return Ok(Stmt::CustomCss(parse_expr(inner)?));
    }
    if let Some(inner) = strip_call(s, "⌘2H")? {
        return Ok(Stmt::CustomHtml(parse_expr(inner)?));
    }
    if let Some(inner) = strip_call(s, "⌘2M")? {
        return Ok(Stmt::CustomHead(parse_expr(inner)?));
    }
    if let Some(inner) = strip_call(s, "⌘2J")? {
        return Ok(Stmt::CustomJs(parse_expr(inner)?));
    }
    if let Some(inner) = strip_call(s, "⌘32")? {
        let args = split_top_level(inner, ',');
        if args.len() != 2 {
            return Err(IrError {
                code: "ERR_OP_32",
                detail: "⌘32(status_u16, body_expr) requires 2 args".into(),
            });
        }
        let code = args[0].trim().parse::<u16>().map_err(|_| IrError {
            code: "ERR_OP_32",
            detail: "status must be u16".into(),
        })?;
        return Ok(Stmt::HttpStatus(code, parse_expr(args[1])?));
    }
    if let Some(inner) = strip_call(s, "⌘51")? {
        let args = split_top_level(inner, ',');
        if args.len() != 2 {
            return Err(IrError {
                code: "ERR_OP_51",
                detail: "⌘51(hex_table, {k:expr,...}) requires 2 args".into(),
            });
        }
        let table = decode_hex_utf8(args[0])?;
        let map_expr = parse_expr(args[1])?;
        if let Expr::Map(fields) = map_expr {
            return Ok(Stmt::DbInsert { table, fields });
        }
        return Err(IrError {
            code: "ERR_OP_51",
            detail: "second arg of ⌘51 must be a map {...}".into(),
        });
    }
    if let Some(inner) = strip_call(s, "⌘52")? {
        let args = split_top_level(inner, ',');
        if args.len() != 3 {
            return Err(IrError {
                code: "ERR_OP_52",
                detail: "⌘52(hex_table, filter_map, update_map) requires 3 args".into(),
            });
        }
        return Ok(Stmt::DbUpdate {
            table: decode_hex_utf8(args[0])?,
            filter: parse_expr(args[1])?,
            updates: parse_expr(args[2])?,
        });
    }
    if let Some(inner) = strip_call(s, "⌘53")? {
        let args = split_top_level(inner, ',');
        if args.len() != 2 {
            return Err(IrError {
                code: "ERR_OP_53",
                detail: "⌘53(hex_table, filter_map) requires 2 args".into(),
            });
        }
        return Ok(Stmt::DbDelete {
            table: decode_hex_utf8(args[0])?,
            filter: parse_expr(args[1])?,
        });
    }
    if let Some(rest) = s.strip_prefix("⌘58") {
        let rest = rest.trim();
        let inner = rest
            .strip_prefix('{')
            .and_then(|x| x.strip_suffix('}'))
            .ok_or(IrError {
                code: "ERR_OP_58",
                detail: "⌘58{<stmts>} requires a brace-delimited transaction body".into(),
            })?;
        return Ok(Stmt::DbTx(parse_stmt_list(inner)?));
    }
    if let Some(inner) = strip_call(s, "⌘90")? {
        return Ok(Stmt::ReturnJson(parse_expr(inner)?));
    }
    if let Some(inner) = strip_call(s, "⌘94")? {
        let args = split_top_level(inner, ',');
        if args.len() != 2 {
            return Err(IrError {
                code: "ERR_OP_94",
                detail: "⌘94(mime_expr, body_expr) requires 2 args".into(),
            });
        }
        return Ok(Stmt::ReturnRaw {
            mime: parse_expr(args[0])?,
            body: parse_expr(args[1])?,
        });
    }
    if let Some(rest) = s.strip_prefix('$') {
        let eq = rest.find('=').ok_or(IrError {
            code: "ERR_ASSIGN",
            detail: "expected '=' after register $N".into(),
        })?;
        let reg: usize = rest[..eq]
            .trim()
            .parse::<usize>()
            .ok()
            .filter(|&r| r <= 99)
            .ok_or(IrError {
                code: "ERR_REG",
                detail: "register must be $0..$99".into(),
            })?;
        let rhs = rest[eq + 1..].trim();
        if let Some(inner) = strip_call(rhs, "⌘50")? {
            let args = split_top_level(inner, ',');
            if args.len() != 2 {
                return Err(IrError {
                    code: "ERR_OP_50",
                    detail: "⌘50(hex_table, filter_expr) requires 2 args".into(),
                });
            }
            return Ok(Stmt::DbSelect {
                reg,
                table: decode_hex_utf8(args[0])?,
                filter: parse_expr(args[1])?,
            });
        }
        if let Some(inner) = strip_call(rhs, "⌘57")? {
            let args = split_top_level(inner, ',');
            if args.len() != 2 {
                return Err(IrError {
                    code: "ERR_OP_57",
                    detail: "⌘57(hex_table, filter_expr) requires 2 args".into(),
                });
            }
            return Ok(Stmt::DbCount {
                reg,
                table: decode_hex_utf8(args[0])?,
                filter: parse_expr(args[1])?,
            });
        }
        if let Some(inner) = strip_call(rhs, "⌘70")? {
            let args = split_top_level(inner, ',');
            if args.len() != 2 {
                return Err(IrError {
                    code: "ERR_OP_70",
                    detail: "⌘70(hex_bridge, payload_expr) requires 2 args".into(),
                });
            }
            return Ok(Stmt::ExtBridge {
                reg,
                bridge: decode_hex_utf8(args[0])?,
                payload: parse_expr(args[1])?,
            });
        }
        if let Some(inner) = strip_call(rhs, "⌘71")? {
            let args = split_top_level(inner, ',');
            if args.len() != 4 {
                return Err(IrError {
                    code: "ERR_OP_71",
                    detail: "⌘71(method_lit, url_expr, headers_map, body_expr) requires 4 args".into(),
                });
            }
            return Ok(Stmt::HttpFetch {
                reg,
                method: decode_hex_utf8(args[0])?,
                url: parse_expr(args[1])?,
                headers: parse_expr(args[2])?,
                body: parse_expr(args[3])?,
            });
        }
        if let Some(inner) = strip_call(rhs, "⌘72")? {
            let args = split_top_level(inner, ',');
            if args.len() != 4 {
                return Err(IrError {
                    code: "ERR_OP_72",
                    detail: "⌘72(smtp_cfg_map, to_expr, subject_expr, body_expr) requires 4 args".into(),
                });
            }
            return Ok(Stmt::SmtpSend {
                reg,
                cfg: parse_expr(args[0])?,
                to: parse_expr(args[1])?,
                subject: parse_expr(args[2])?,
                body: parse_expr(args[3])?,
            });
        }
        if let Some(inner) = strip_call(rhs, "⌘80")? {
            let args = split_top_level(inner, ',');
            if args.is_empty() {
                return Err(IrError {
                    code: "ERR_OP_80",
                    detail: "⌘80(lit_fn_name, ...) requires at least 1 arg".into(),
                });
            }
            let name = decode_hex_utf8(args[0])?;
            let mut fn_args = Vec::new();
            for a in &args[1..] {
                fn_args.push(parse_expr(a)?);
            }
            return Ok(Stmt::CallFn {
                reg: Some(reg),
                name,
                args: fn_args,
            });
        }
        return Ok(Stmt::Assign(reg, parse_expr(rhs)?));
    }

    Err(IrError {
        code: "ERR_UNKNOWN_STMT",
        detail: format!("unrecognized statement: {}", s),
    })
}

fn parse_expr(raw: &str) -> Result<Expr, IrError> {
    let _guard = DepthGuard::enter()?;
    let s = raw.trim();
    if s == "#1" {
        return Ok(Expr::SessionUser);
    }
    if s == "#2" {
        return Ok(Expr::SessionRole);
    }
    if let Some(reg_s) = s.strip_prefix('$') {
        if let Some((num_s, rest_path)) = reg_s.split_once('.') {
            let r = num_s
                .parse::<usize>()
                .ok()
                .filter(|&r| r <= 99)
                .ok_or_else(|| IrError {
                    code: "ERR_REG",
                    detail: format!("bad register (expected $0..$99): {}", s),
                })?;
            let mut path = Vec::new();
            for seg in rest_path.split('.') {
                if seg == "length" || (!seg.is_empty() && seg.chars().all(|c| c.is_ascii_digit())) {
                    path.push(seg.to_string());
                } else {
                    path.push(decode_hex_utf8(seg)?);
                }
            }
            return Ok(Expr::RegField(r, path));
        }
        let r = reg_s
            .parse::<usize>()
            .ok()
            .filter(|&r| r <= 99)
            .ok_or_else(|| IrError {
                code: "ERR_REG",
                detail: format!("bad register (expected $0..$99): {}", s),
            })?;
        return Ok(Expr::Reg(r));
    }
    if let Some(field_hex) = s.strip_prefix("#0.") {
        return Ok(Expr::ReqField(decode_hex_utf8(field_hex)?));
    }
    if let Some(hdr_hex) = s.strip_prefix("#3.") {
        return Ok(Expr::ReqHeader(decode_hex_utf8(hdr_hex)?.to_ascii_lowercase()));
    }
    if s.starts_with('{') && s.ends_with('}') {
        let inner = &s[1..s.len() - 1];
        let mut pairs = Vec::new();
        for item in split_top_level(inner, ',') {
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            let search_from = if item.starts_with("hex:") || item.starts_with("b64:") || item.starts_with("bin:") {
                4
            } else {
                0
            };
            let colon = item[search_from..].find(':').map(|i| i + search_from).ok_or(IrError {
                code: "ERR_MAP",
                detail: format!("expected ':' in map entry '{}'", item),
            })?;
            let k = decode_hex_utf8(&item[..colon])?;
            let v = parse_expr(&item[colon + 1..])?;
            pairs.push((k, v));
        }
        return Ok(Expr::Map(pairs));
    }
    if let Some(inner) = strip_call(s, "⌘30")? {
        let args = split_top_level(inner, ',');
        if args.len() != 2 {
            return Err(IrError {
                code: "ERR_OP_30",
                detail: "⌘30(expr, max_len) requires 2 args".into(),
            });
        }
        return Ok(Expr::Call {
            op: LogicalOp::ValidateText as u8,
            args: vec![parse_expr(args[0])?, parse_expr(args[1])?],
        });
    }
    if let Some(inner) = strip_call(s, "⌘4F")? {
        return Ok(Expr::Call {
            op: LogicalOp::VaultSeal as u8,
            args: vec![parse_expr(inner)?],
        });
    }
    if let Some(inner) = strip_call(s, "⌘4B")? {
        return Ok(Expr::Call {
            op: 0x4B,
            args: vec![parse_expr(inner)?],
        });
    }
    if let Some(inner) = strip_call(s, "⌘40")? {
        return Ok(Expr::Call {
            op: 0x40,
            args: vec![parse_expr(inner)?],
        });
    }
    if let Some(inner) = strip_call(s, "⌘41")? {
        let args = split_top_level(inner, ',');
        if args.len() != 2 {
            return Err(IrError {
                code: "ERR_OP_41",
                detail: "⌘41(pw_expr, hash_expr) requires 2 args".into(),
            });
        }
        return Ok(Expr::Call {
            op: 0x41,
            args: vec![parse_expr(args[0])?, parse_expr(args[1])?],
        });
    }
    if let Some(inner) = strip_call(s, "⌘44")? {
        return Ok(Expr::Call {
            op: 0x44,
            args: vec![parse_expr(inner)?],
        });
    }
    if let Some(inner) = strip_call(s, "⌘45")? {
        return Ok(Expr::Call {
            op: 0x45,
            args: vec![parse_expr(inner)?],
        });
    }
    if let Some(inner) = strip_call(s, "⌘47")? {
        return Ok(Expr::Call {
            op: 0x47,
            args: vec![parse_expr(inner)?],
        });
    }
    if let Some(inner) = strip_call(s, "⌘48")? {
        let args = split_top_level(inner, ',');
        if args.len() != 2 {
            return Err(IrError {
                code: "ERR_OP_48",
                detail: "⌘48(target_expr, code_expr) requires 2 args".into(),
            });
        }
        return Ok(Expr::Call {
            op: 0x48,
            args: vec![parse_expr(args[0])?, parse_expr(args[1])?],
        });
    }
    if let Some(inner) = strip_call(s, "⌘60")? {
        if !inner.trim().is_empty() {
            return Err(IrError {
                code: "ERR_OP_60",
                detail: "⌘60() takes 0 args".into(),
            });
        }
        return Ok(Expr::Call {
            op: 0x60,
            args: vec![],
        });
    }
    if let Some(inner) = strip_call(s, "⌘61")? {
        let args = split_top_level(inner, ',');
        if args.len() != 2 {
            return Err(IrError {
                code: "ERR_OP_61",
                detail: "⌘61(a, b) requires 2 args".into(),
            });
        }
        return Ok(Expr::Call {
            op: 0x61,
            args: vec![parse_expr(args[0])?, parse_expr(args[1])?],
        });
    }
    if let Some(inner) = strip_call(s, "⌘62")? {
        return Ok(Expr::Call {
            op: 0x62,
            args: vec![parse_expr(inner)?],
        });
    }
    if let Some(inner) = strip_call(s, "⌘63")? {
        let mut parsed = Vec::new();
        for a in split_top_level(inner, ',') {
            parsed.push(parse_expr(a)?);
        }
        return Ok(Expr::Call {
            op: 0x63,
            args: parsed,
        });
    }
    for (op_name, op_code) in [
        ("⌘64", 0x64u8),
        ("⌘65", 0x65),
        ("⌘66", 0x66),
        ("⌘67", 0x67),
        ("⌘68", 0x68),
        ("⌘69", 0x69),
        ("⌘6A", 0x6A),
        ("⌘6B", 0x6B),
        ("⌘6K", 0x7D),
        ("⌘6L", 0x7E),
        ("⌘6N", 0x7F),
    ] {
        if let Some(inner) = strip_call(s, op_name)? {
            let args = split_top_level(inner, ',');
            if args.len() != 2 {
                return Err(IrError {
                    code: "ERR_OP_MATH",
                    detail: format!("{}(a, b) requires 2 args", op_name),
                });
            }
            return Ok(Expr::Call {
                op: op_code,
                args: vec![parse_expr(args[0])?, parse_expr(args[1])?],
            });
        }
    }
    if let Some(inner) = strip_call(s, "⌘6C")? {
        return Ok(Expr::Call {
            op: 0x6C,
            args: vec![parse_expr(inner)?],
        });
    }
    if let Some(inner) = strip_call(s, "⌘6D")? {
        return Ok(Expr::Call {
            op: 0x6D,
            args: vec![parse_expr(inner)?],
        });
    }
    if let Some(inner) = strip_call(s, "⌘6E")? {
        let args = split_top_level(inner, ',');
        if args.len() != 2 {
            return Err(IrError {
                code: "ERR_OP_6E",
                detail: "⌘6E(str_expr, sep_expr) requires 2 args".into(),
            });
        }
        return Ok(Expr::Call {
            op: 0x6E,
            args: vec![parse_expr(args[0])?, parse_expr(args[1])?],
        });
    }
    if let Some(inner) = strip_call(s, "⌘6F")? {
        let args = split_top_level(inner, ',');
        if args.len() != 3 {
            return Err(IrError {
                code: "ERR_OP_6F",
                detail: "⌘6F(str_expr, from_expr, to_expr) requires 3 args".into(),
            });
        }
        return Ok(Expr::Call {
            op: 0x6F,
            args: vec![parse_expr(args[0])?, parse_expr(args[1])?, parse_expr(args[2])?],
        });
    }
    if s.starts_with('[') && s.ends_with(']') {
        let inner = &s[1..s.len() - 1];
        let mut items = Vec::new();
        for it in split_top_level(inner, ',') {
            let it = it.trim();
            if !it.is_empty() {
                items.push(parse_expr(it)?);
            }
        }
        return Ok(Expr::Call {
            op: 0x6B + 0x10, // 0x7B array literal
            args: items,
        });
    }
    if let Some(inner) = strip_call(s, "⌘49")? {
        let args = split_top_level(inner, ',');
        if args.len() != 3 {
            return Err(IrError {
                code: "ERR_OP_49",
                detail: "⌘49(secret_expr, payload_expr, sig_hex_expr) requires 3 args".into(),
            });
        }
        return Ok(Expr::Call {
            op: 0x49,
            args: vec![parse_expr(args[0])?, parse_expr(args[1])?, parse_expr(args[2])?],
        });
    }
    if let Some(inner) = strip_call(s, "⌘6H")? {
        let args = split_top_level(inner, ',');
        if args.len() != 2 {
            return Err(IrError {
                code: "ERR_OP_6H",
                detail: "⌘6H(a, b) modulo requires 2 args".into(),
            });
        }
        return Ok(Expr::Call {
            op: 0x7A,
            args: vec![parse_expr(args[0])?, parse_expr(args[1])?],
        });
    }
    if let Some(inner) = strip_call(s, "⌘6J")? {
        let args = split_top_level(inner, ',');
        if args.len() != 2 {
            return Err(IrError {
                code: "ERR_OP_6J",
                detail: "⌘6J(haystack, needle) contains requires 2 args".into(),
            });
        }
        return Ok(Expr::Call {
            op: 0x7C,
            args: vec![parse_expr(args[0])?, parse_expr(args[1])?],
        });
    }
    if let Some(inner) = strip_call(s, "⌘6M")? {
        return Ok(Expr::Call {
            op: 0x69 + 0x10, // 0x79 json_parse
            args: vec![parse_expr(inner)?],
        });
    }
    if let Some(inner) = strip_call(s, "⌘33")? {
        return Ok(Expr::Call {
            op: 0x33,
            args: vec![parse_expr(inner)?],
        });
    }
    if let Some(inner) = strip_call(s, "⌘35")? {
        let args = split_top_level(inner, ',');
        if args.len() != 6 {
            return Err(IrError {
                code: "ERR_OP_35",
                detail: "⌘35(pw, min_len, need_upper, need_lower, need_digit, need_special) requires 6 args".into(),
            });
        }
        return Ok(Expr::Call {
            op: 0x35,
            args: vec![
                parse_expr(args[0])?,
                parse_expr(args[1])?,
                parse_expr(args[2])?,
                parse_expr(args[3])?,
                parse_expr(args[4])?,
                parse_expr(args[5])?,
            ],
        });
    }
    if s.starts_with("hex:") || s.starts_with("b64:") || s.starts_with("bin:") {
        return Ok(Expr::HexStr(decode_hex_utf8(s)?));
    }
    if let Ok(n) = s.parse::<i64>() {
        return Ok(Expr::Int(n));
    }
    if s.contains('.') {
        if let Ok(f) = s.parse::<f64>() {
            return Ok(Expr::Float(f));
        }
    }
    // Otherwise hex-encoded UTF-8 string literal
    Ok(Expr::HexStr(decode_hex_utf8(s)?))
}

fn strip_call<'a>(s: &'a str, prefix: &str) -> Result<Option<&'a str>, IrError> {
    if let Some(after) = s.strip_prefix(prefix) {
        let after = after.trim();
        if let Some(inner) = after.strip_prefix('(').and_then(|after_open| {
            let close_pos = find_matching(after_open, '(', ')')?;
            (close_pos == after_open.len() - 1).then_some(&after_open[..close_pos])
        }) {
            return Ok(Some(inner));
        }
    }
    Ok(None)
}

fn find_matching(s: &str, open: char, close: char) -> Option<usize> {
    let mut depth = 1usize;
    for (idx, ch) in s.char_indices() {
        if ch == open {
            depth += 1;
        } else if ch == close {
            depth -= 1;
            if depth == 0 {
                return Some(idx);
            }
        }
    }
    None
}

fn split_top_level(s: &str, delim: char) -> Vec<&str> {
    split_top_level_multi(s, &[delim])
}

fn split_top_level_multi<'a>(s: &'a str, delims: &[char]) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut depth_paren = 0usize;
    let mut depth_brack = 0usize;
    let mut depth_brace = 0usize;
    let mut last = 0usize;

    for (idx, ch) in s.char_indices() {
        match ch {
            '(' => depth_paren += 1,
            ')' => depth_paren = depth_paren.saturating_sub(1),
            '[' => depth_brack += 1,
            ']' => depth_brack = depth_brack.saturating_sub(1),
            '{' => depth_brace += 1,
            '}' => depth_brace = depth_brace.saturating_sub(1),
            c if depth_paren == 0 && depth_brack == 0 && depth_brace == 0 && delims.contains(&c) => {
                out.push(&s[last..idx]);
                last = idx + ch.len_utf8();
            }
            _ => {}
        }
    }
    out.push(&s[last..]);
    out
}

fn remap_expr_ops(expr: &mut Expr, table: &[u8]) {
    match expr {
        Expr::Call { op, args } => {
            *op = table[*op as usize];
            for a in args {
                remap_expr_ops(a, table);
            }
        }
        Expr::Map(entries) => {
            for (_, v) in entries {
                remap_expr_ops(v, table);
            }
        }
        _ => {}
    }
}

fn remap_stmt_ops(stmt: &mut Stmt, table: &[u8]) {
    match stmt {
        Stmt::SetTitle(e)
        | Stmt::Heading(_, e)
        | Stmt::Text(e)
        | Stmt::CustomCss(e)
        | Stmt::CustomHtml(e)
        | Stmt::CustomHead(e)
        | Stmt::CustomJs(e)
        | Stmt::HttpStatus(_, e)
        | Stmt::Message(e)
        | Stmt::Assign(_, e)
        | Stmt::ArrayPush(_, e)
        | Stmt::ReturnVal(e)
        | Stmt::ReturnJson(e)
        | Stmt::RevokeUserSessions(e) => remap_expr_ops(e, table),
        Stmt::Link { label, .. } => remap_expr_ops(label, table),
        Stmt::Card { title, body } => {
            remap_expr_ops(title, table);
            for s in body {
                remap_stmt_ops(s, table);
            }
        }
        Stmt::Form { fields, .. } => {
            for s in fields {
                remap_stmt_ops(s, table);
            }
        }
        Stmt::SetLang { lang, dir } => {
            remap_expr_ops(lang, table);
            remap_expr_ops(dir, table);
        }
        Stmt::FileDownload { path, filename } => {
            remap_expr_ops(path, table);
            remap_expr_ops(filename, table);
        }
        Stmt::SetHeader(a, b) | Stmt::AuditLog(a, b) | Stmt::SseEvent(a, b) => {
            remap_expr_ops(a, table);
            remap_expr_ops(b, table);
        }
        Stmt::ReturnRaw { mime, body } => {
            remap_expr_ops(mime, table);
            remap_expr_ops(body, table);
        }
        Stmt::IfElse {
            cond,
            then_branch,
            else_branch,
        } => {
            remap_expr_ops(cond, table);
            for s in then_branch {
                remap_stmt_ops(s, table);
            }
            for s in else_branch {
                remap_stmt_ops(s, table);
            }
        }
        Stmt::ForEach { body, .. } => {
            for s in body {
                remap_stmt_ops(s, table);
            }
        }
        Stmt::WhileLoop { cond, body } => {
            remap_expr_ops(cond, table);
            for s in body {
                remap_stmt_ops(s, table);
            }
        }
        Stmt::CallFn { args, .. } => {
            for a in args {
                remap_expr_ops(a, table);
            }
        }
        Stmt::SetSession(u, r) => {
            remap_expr_ops(u, table);
            if let Some(re) = r {
                remap_expr_ops(re, table);
            }
        }
        Stmt::DbInsert { fields, .. } => {
            for (_, v) in fields {
                remap_expr_ops(v, table);
            }
        }
        Stmt::DbSelect { filter, .. }
        | Stmt::DbCount { filter, .. }
        | Stmt::DbDelete { filter, .. } => {
            remap_expr_ops(filter, table);
        }
        Stmt::DbTx(body) => {
            for b in body {
                remap_stmt_ops(b, table);
            }
        }
        Stmt::DbUpdate {
            filter, updates, ..
        } => {
            remap_expr_ops(filter, table);
            remap_expr_ops(updates, table);
        }
        Stmt::ExtBridge { payload, .. } => remap_expr_ops(payload, table),
        Stmt::HttpFetch {
            url, headers, body, ..
        } => {
            remap_expr_ops(url, table);
            remap_expr_ops(headers, table);
            remap_expr_ops(body, table);
        }
        Stmt::SmtpSend {
            cfg,
            to,
            subject,
            body,
            ..
        } => {
            remap_expr_ops(cfg, table);
            remap_expr_ops(to, table);
            remap_expr_ops(subject, table);
            remap_expr_ops(body, table);
        }
        Stmt::WsSend { msg, .. } => remap_expr_ops(msg, table),
        Stmt::SetLayout(_)
        | Stmt::Input { .. }
        | Stmt::Button { .. }
        | Stmt::Redirect(_)
        | Stmt::ClearSession => {}
    }
}

fn remap_app_ops(app: &mut AppProgram, table: &[u8]) {
    for r in &mut app.routes {
        for s in &mut r.body {
            remap_stmt_ops(s, table);
        }
    }
    for c in &mut app.crons {
        for s in &mut c.body {
            remap_stmt_ops(s, table);
        }
    }
    for f in &mut app.fns {
        for s in &mut f.body {
            remap_stmt_ops(s, table);
        }
    }
}

/// Compile parsed `AppProgram` into a `ShuffledBuild` with a fresh per-build opcode permutation.
pub fn compile_shuffled(mut app: AppProgram) -> Result<Vec<u8>, IrError> {
    let (build_salt, opcode_map) = generate_build_permutation();
    remap_app_ops(&mut app, &opcode_map);
    let build = ShuffledBuild {
        build_salt,
        opcode_map,
        ops_shuffled: true,
        app,
    };
    serde_json::to_vec(&build).map_err(|e| IrError {
        code: "ERR_SERIALIZE",
        detail: e.to_string(),
    })
}

/// Verify `opcode_map` is a valid 256-byte bijection and restore logical opcodes for runtime execution.
pub fn unshuffle_build(mut build: ShuffledBuild) -> Result<AppProgram, IrError> {
    if !build.ops_shuffled {
        return Ok(build.app);
    }
    if build.opcode_map.len() != 256 {
        return Err(IrError {
            code: "ERR_OPCODE_MAP",
            detail: "opcode_map must have 256 entries".into(),
        });
    }
    let mut inv = [0u8; 256];
    let mut seen = [false; 256];
    for (logical, &shuffled) in build.opcode_map.iter().enumerate() {
        if seen[shuffled as usize] {
            return Err(IrError {
                code: "ERR_OPCODE_MAP",
                detail: "duplicate opcode in opcode_map".into(),
            });
        }
        seen[shuffled as usize] = true;
        inv[shuffled as usize] = logical as u8;
    }
    remap_app_ops(&mut build.app, &inv);
    Ok(build.app)
}

pub fn print_ai_spec() -> &'static str {
    r#"=== AILanm ◈IR1 AI-Only Language Specification ===
Format: ◈IR1|<top_segments>  (Machine-exact IR; run `ailanm spec --ail` for human-readable .ail syntax)

Top-Level Opcodes:
  ⌘01:<lit_app_name>                     App declaration
  ⌘02[<xss:0|1>,<csrf:0|1>,<lit_pk>]     Security config (X25519 Vault Public Key)
  ⌘10[<lit_path>]{<stmts>}               GET route (e.g. 2F = "/" or /user/:id)
  ⌘11[<lit_path>]{<stmts>}               POST route
  ⌘12[<lit_path>]{<stmts>}               PUT route
  ⌘13[<lit_path>]{<stmts>}               DELETE route
  ⌘14[<lit_path>]{<stmts>}               PATCH route
  ⌘15[<lit_path>]{<stmts>}               WebSocket route (runs on each incoming WS message; #0.msg has text)
  ⌘18[<lit_fn_name>]{<stmts>}            Reusable function ($0..$N receive args; ⌘81 returns value)
  ⌘19[<interval_secs>]{<stmts>}          Background Cron job running every N seconds

Route Statements (separated by ';' or '|'):
  ⌘20:<u8>                               Layout theme (00 = bare/raw zero-wrapper HTML, 01 = dark + switch, 02 = light + switch)
  ⌘2L(<lang_expr>,<dir_expr>)            Set <html lang="..." dir="ltr|rtl|auto"> for ANY world language (Arabic/Hebrew/Bangla/CJK/etc.)
  ⌘21:<expr>                             Page <title>
  ⌘22(<1|2|3>,<expr>)                    Heading (h1/h2/h3)
  ⌘23(<expr>)                            Paragraph text
  ⌘24(<lit_href>,<expr_label>)           Hyperlink <a>
  ⌘25(<expr_title>){<stmts>}             Card container
  ⌘28(<expr_css>)                        Custom CSS (injected with strict CSP nonce)
  ⌘2H(<expr_html>)                       Custom HTML/SVG template (supports {{_csrf}}, {{#1}}, {{#2}}, {{$N}}, {{$N.field}} auto-escaped)
  ⌘2M(<expr_head_html>)                  Custom <head> SEO/GEO tags (meta description, canonical, og:*, JSON-LD, favicon)
  ⌘2J(<expr_js>)                         Custom Client JS (injected with strict CSP nonce)
  ⌘29(<path_expr>,<filename_expr>)       Secure file download response (Content-Disposition: attachment)
  ⌘2A(<lit_action>,<0|1>)[<fields>]      Form (method: 0=GET, 1=POST; use ⌘2H for multipart/form-data file uploads)
  ⌘2B(<lit_name>,<lit_label>,<0|1>)      Text input (required: 0|1)
  ⌘2C(<lit_name>,<lit_label>,<0|1>)      Textarea (required: 0|1)
  ⌘26(<lit_name>,<lit_label>,<0|1>)      Password input (required: 0|1)
  ⌘2D(<lit_label>,<style_u8>)            Submit button
  ⌘2E(<expr>)                            Render status/confirmation message
  ⌘27(<lit_path>)                        HTTP 302 Redirect
  ⌘32(<status_u16>,<expr>)               Custom HTTP status code response (400/401/403/404)
  ⌘34(<name_expr>,<val_expr>)            Set custom HTTP response header
  ⌘2F(<cond>){<then>}{<else>}            If/Else conditional (else optional)
  ⌘2G($list,$item){<body>}               ForEach loop over DB rows / array
  ⌘2W(<cond>){<body>}                    While loop (safe max 10,000 iterations)
  ⌘80(<lit_fn>,<arg0>,...)               Call user function (or $N=⌘80(...))
  ⌘81(<expr>)                            Return value from user function
  ⌘82($arr_reg,<expr>)                   Push item into array in $arr_reg
  ⌘42(<expr_uid>[,<expr_role>])          Set signed HttpOnly;Secure;SameSite=Lax session cookie (default role: user)
  ⌘43()                                  Clear session cookie + Clear-Site-Data (Logout)
  ⌘4A(<expr_uid>)                        Revoke ALL active sessions for user ID (bulk logout)
  ⌘51(<lit_table>,{<lit_k>:<expr>,...})  Insert row into DB table
  ⌘52(<lit_table>,<filter>,<updates>)    Update DB rows
  ⌘53(<lit_table>,<filter>)              Delete DB rows
  ⌘58{<stmts>}                           Atomic DB transaction (auto-rollback on error/deny)
  ⌘56(<action_expr>,<detail_expr>)       Write immutable enterprise audit log entry
  ⌘90(<expr>)                            Return JSON response
  ⌘91(<event_expr>,<data_expr>)          Return Server-Sent Events (SSE text/event-stream)
  ⌘92(<msg_expr>) / ⌘93(<msg_expr>)      Send WS message to client / Broadcast to all WS clients on route
  ⌘94(<mime_expr>,<body_expr>)           Return raw text/XML/markdown response (for /robots.txt, /sitemap.xml, /llms.txt)
  $N=⌘50(<lit_table>,<expr_filter>)      Query DB (supports _search, _limit, _offset, _asc)
  $N=⌘57(<lit_table>,<expr_filter>)      Count matching DB rows (returns integer)
  $N=⌘70(<lit_bridge>,<expr_payload>)    Call external language bridge (one-shot or pooled NDJSON worker in bridges.json)
  $N=⌘71(<lit_meth>,<url>,<hdrs>,<body>) Outbound HTTPS/REST API call
  $N=⌘72(<cfg_map>,<to>,<subj>,<body>)   Send real TLS SMTP email (cfg: host,port,user,pass,from,html)
  $N=<expr>                              Assign register $0..$99

Expressions:
  hex:<hex> | b64:<b64> | bin:<01bits>   Encoded UTF-8 string literal (bare <hex> also valid; use hex: if all digits)
  <integer> | <float> | [<e1>,<e2>,...]  i64 integer, f64 decimal, or array literal
  $N / $N.<lit_field>                    Register value / nested field or array index
  #0.<lit_field>                         Request body/query/path-param/uploaded-file/WS-#0.msg field
  #1 / #2                                Authenticated session user ID / role ("" if logged out)
  #3.<lit_header>                        HTTP request header (lowercase, e.g. authorization, user-agent)
  ⌘30(<expr>,<max_len>)                  Validate & sanitize text
  ⌘33(<expr_email>)                      Validate email format (returns normalized lowercase or "")
  ⌘35(<pw>,<min>,<up>,<lo>,<dig>,<spc>)  Password policy check (1=pass, 0=fail; max 1024B)
  ⌘40(<expr_pw>)                         Argon2id password hash
  ⌘41(<expr_pw>,<expr_hash>)             Argon2id verify (1 = match, 0 = fail)
  ⌘44(<expr_email>)                      Create single-use 15-min password reset token
  ⌘45(<expr_token>)                      Consume reset token -> returns email or ""
  ⌘47(<expr_target>)                     Create 6-digit numeric OTP (5-min TTL, max 5 attempts)
  ⌘48(<expr_target>,<expr_code>)         Verify 6-digit OTP (1 = valid, 0 = invalid/locked)
  ⌘49(<secret>,<payload>,<sig_hex>)      Constant-time HMAC-SHA256 webhook signature verify (1 or 0)
  ⌘4B(<expr>)                            Keyed Blind Index (`bi_...`) for Zero-PII DB lookups
  ⌘4F(<expr>)                            Vault-seal with owner Public Key (◈VAULT1)
  ⌘60()                                  Current UTC timestamp
  ⌘61(==) / ⌘6K(!=) / ⌘68(>) / ⌘69(<) / ⌘6L(>=) / ⌘6N(<=)  Comparisons (1 or 0)
  ⌘62(<expr>) / ⌘6C(<expr>)              Truthy / Logical NOT
  ⌘6A(<a>,<b>) / ⌘6B(<a>,<b>)            Logical AND / OR
  ⌘63(<a>,<b>,...)                       String concatenation
  ⌘64(+)/⌘65(-)/⌘66(*)/⌘67(/)/⌘6H(%)     Int & Float math
  ⌘6D(<expr>)                            String/Array length
  ⌘6E(<str>,<sep>) / ⌘6F(<str>,<f>,<t>)  String split / replace
  ⌘6J(<haystack>,<needle>)               Substring/array contains check (1 or 0)
  ⌘6M(<json_str>)                        Parse JSON string into map/array

Server Customization Flags (all secure-by-default):
  --addr <ip:port>        (default 127.0.0.1:8080)  --db <path>       (default ailanm_data.db)
  --pg <dsn>              (optional PostgreSQL DSN instead of SQLite)
  --assets <dir>          (serve /assets/ with 206 Range) --uploads <dir> (multipart /uploads/)
  --bridges <json>        (external Python/Node/Go bridge config)
  --rate-get <N>          (default 180/min, 0=off)   --rate-post <N>   (default 30/min, 0=off)
  --max-body-mb <N>       (default 10 MB)            --session-ttl <S> (default 604800s = 7d)
  --csp-allow <urls>      (extra allowed CSP origins) --cors-origin <o> (CORS header if needed)
  --trust-proxy           (trust X-Real-IP/X-Forwarded-* from non-loopback proxies)
  --allow-private-fetch   (allow ⌘71 HTTP fetches & ⌘72 SMTP relays to private/loopback IPs)
  --ephemeral-sessions    (RAM-only session key; default is DB-wrapped persistent sessions)
  --pid-file <path>       (zero-downtime handover PID file; default: <input>.pid)
  --no-pid-file           (disable automatic PID handover)
  --no-reuse-port         (disable Unix SO_REUSEPORT; ON by default for rolling restarts)
  --daemon | -d           (detach into background with readiness check)
  --log-file <path>       (daemon log file path; default: <input>.log)
  --token-stdin | --token-file <path> | --token-env <var>  (non-interactive secret boot)
  (WebSocket ⌘15 limits: 64 KB max message, 60 msgs / 10s, 60s idle ping)

Minimal Example (App "Hi" with GET "/" returning "Hello"):
  ◈IR1|⌘01:4869|⌘02[1,1,hex:]|⌘10[2F]{⌘20:01;⌘22(1,48656C6C6F)}
"#
}

pub fn encode_ir_lit(s: &str) -> String {
    if s.is_empty() {
        return "hex:".to_string();
    }
    let bytes = s.as_bytes();
    if bytes.len() <= 32 {
        format!("hex:{}", hex::encode(bytes))
    } else {
        format!("b64:{}", B64.encode(bytes))
    }
}

fn call_op_name(op: u8) -> Result<&'static str, IrError> {
    Ok(match op {
        0x30 => "⌘30",
        0x33 => "⌘33",
        0x35 => "⌘35",
        0x40 => "⌘40",
        0x41 => "⌘41",
        0x44 => "⌘44",
        0x45 => "⌘45",
        0x47 => "⌘47",
        0x48 => "⌘48",
        0x49 => "⌘49",
        0x4B => "⌘4B",
        0x4F => "⌘4F",
        0x60 => "⌘60",
        0x61 => "⌘61",
        0x62 => "⌘62",
        0x63 => "⌘63",
        0x64 => "⌘64",
        0x65 => "⌘65",
        0x66 => "⌘66",
        0x67 => "⌘67",
        0x68 => "⌘68",
        0x69 => "⌘69",
        0x6A => "⌘6A",
        0x6B => "⌘6B",
        0x6C => "⌘6C",
        0x6D => "⌘6D",
        0x6E => "⌘6E",
        0x6F => "⌘6F",
        0x79 => "⌘6M",
        0x7A => "⌘6H",
        0x7C => "⌘6J",
        0x7D => "⌘6K",
        0x7E => "⌘6L",
        0x7F => "⌘6N",
        _ => {
            return Err(IrError {
                code: "ERR_DECOMPILE",
                detail: format!("unknown expr opcode 0x{:02X}", op),
            })
        }
    })
}

fn fmt_expr_ir1(e: &Expr) -> Result<String, IrError> {
    Ok(match e {
        Expr::HexStr(s) => encode_ir_lit(s),
        Expr::Int(n) => n.to_string(),
        Expr::Float(f) => {
            if f.is_finite() && f.fract() == 0.0 {
                format!("{:.1}", f)
            } else {
                f.to_string()
            }
        }
        Expr::Reg(r) => format!("${}", r),
        Expr::RegField(r, path) => {
            if path.is_empty() {
                format!("${}", r)
            } else {
                let mut segs = Vec::with_capacity(path.len());
                for p in path {
                    if p == "length" || (!p.is_empty() && p.chars().all(|c| c.is_ascii_digit())) {
                        segs.push(p.clone());
                    } else {
                        segs.push(encode_ir_lit(p));
                    }
                }
                format!("${}.{}", r, segs.join("."))
            }
        }
        Expr::ReqField(f) => format!("#0.{}", encode_ir_lit(f)),
        Expr::ReqHeader(h) => format!("#3.{}", encode_ir_lit(h)),
        Expr::SessionUser => "#1".to_string(),
        Expr::SessionRole => "#2".to_string(),
        Expr::Map(entries) => {
            let mut items = Vec::with_capacity(entries.len());
            for (k, v) in entries {
                items.push(format!("{}:{}", encode_ir_lit(k), fmt_expr_ir1(v)?));
            }
            format!("{{{}}}", items.join(","))
        }
        Expr::Call { op, args } => {
            let mut rendered = Vec::with_capacity(args.len());
            for a in args {
                rendered.push(fmt_expr_ir1(a)?);
            }
            if *op == 0x7B {
                format!("[{}]", rendered.join(","))
            } else {
                format!("{}({})", call_op_name(*op)?, rendered.join(","))
            }
        }
    })
}

fn fmt_stmts_ir1(stmts: &[Stmt]) -> Result<String, IrError> {
    let mut parts = Vec::with_capacity(stmts.len());
    for s in stmts {
        parts.push(fmt_stmt_ir1(s)?);
    }
    Ok(parts.join(";"))
}

fn fmt_stmt_ir1(s: &Stmt) -> Result<String, IrError> {
    Ok(match s {
        Stmt::SetLayout(v) => format!("⌘20:{:02}", v),
        Stmt::SetTitle(e) => format!("⌘21:{}", fmt_expr_ir1(e)?),
        Stmt::Heading(lvl, e) => format!("⌘22({},{})", lvl, fmt_expr_ir1(e)?),
        Stmt::Text(e) => format!("⌘23({})", fmt_expr_ir1(e)?),
        Stmt::Link { href, label } => format!("⌘24({},{})", encode_ir_lit(href), fmt_expr_ir1(label)?),
        Stmt::Card { title, body } => format!("⌘25({}){{{}}}", fmt_expr_ir1(title)?, fmt_stmts_ir1(body)?),
        Stmt::Form { action, method, fields } => {
            let mut f_parts = Vec::with_capacity(fields.len());
            for f in fields {
                f_parts.push(fmt_stmt_ir1(f)?);
            }
            format!("⌘2A({},{})[{}]", encode_ir_lit(action), method, f_parts.join(","))
        }
        Stmt::Input {
            name,
            label,
            required,
            multiline,
            password,
        } => {
            let op = if *password {
                "⌘26"
            } else if *multiline {
                "⌘2C"
            } else {
                "⌘2B"
            };
            format!(
                "{}({},{},{})",
                op,
                encode_ir_lit(name),
                encode_ir_lit(label),
                if *required { 1 } else { 0 }
            )
        }
        Stmt::Button { label, style } => format!("⌘2D({},{})", encode_ir_lit(label), style),
        Stmt::CustomCss(e) => format!("⌘28({})", fmt_expr_ir1(e)?),
        Stmt::CustomHtml(e) => format!("⌘2H({})", fmt_expr_ir1(e)?),
        Stmt::CustomHead(e) => format!("⌘2M({})", fmt_expr_ir1(e)?),
        Stmt::CustomJs(e) => format!("⌘2J({})", fmt_expr_ir1(e)?),
        Stmt::SetLang { lang, dir } => format!("⌘2L({},{})", fmt_expr_ir1(lang)?, fmt_expr_ir1(dir)?),
        Stmt::FileDownload { path, filename } => format!("⌘29({},{})", fmt_expr_ir1(path)?, fmt_expr_ir1(filename)?),
        Stmt::SetHeader(k, v) => format!("⌘34({},{})", fmt_expr_ir1(k)?, fmt_expr_ir1(v)?),
        Stmt::HttpStatus(code, e) => format!("⌘32({},{})", code, fmt_expr_ir1(e)?),
        Stmt::Message(e) => format!("⌘2E({})", fmt_expr_ir1(e)?),
        Stmt::Redirect(p) => format!("⌘27({})", encode_ir_lit(p)),
        Stmt::Assign(r, e) => format!("${}={}", r, fmt_expr_ir1(e)?),
        Stmt::ArrayPush(r, e) => format!("⌘82(${},{})", r, fmt_expr_ir1(e)?),
        Stmt::IfElse {
            cond,
            then_branch,
            else_branch,
        } => {
            let mut out = format!("⌘2F({}){{{}}}", fmt_expr_ir1(cond)?, fmt_stmts_ir1(then_branch)?);
            if !else_branch.is_empty() {
                out.push_str(&format!("{{{}}}", fmt_stmts_ir1(else_branch)?));
            }
            out
        }
        Stmt::ForEach {
            list_reg,
            item_reg,
            body,
        } => format!("⌘2G(${},${}){{{}}}", list_reg, item_reg, fmt_stmts_ir1(body)?),
        Stmt::WhileLoop { cond, body } => format!("⌘2W({}){{{}}}", fmt_expr_ir1(cond)?, fmt_stmts_ir1(body)?),
        Stmt::CallFn { reg, name, args } => {
            let mut a_parts = vec![encode_ir_lit(name)];
            for a in args {
                a_parts.push(fmt_expr_ir1(a)?);
            }
            let call = format!("⌘80({})", a_parts.join(","));
            if let Some(r) = reg {
                format!("${}={}", r, call)
            } else {
                call
            }
        }
        Stmt::ReturnVal(e) => format!("⌘81({})", fmt_expr_ir1(e)?),
        Stmt::SetSession(uid, role) => {
            if let Some(r) = role {
                format!("⌘42({},{})", fmt_expr_ir1(uid)?, fmt_expr_ir1(r)?)
            } else {
                format!("⌘42({})", fmt_expr_ir1(uid)?)
            }
        }
        Stmt::ClearSession => "⌘43()".to_string(),
        Stmt::RevokeUserSessions(e) => format!("⌘4A({})", fmt_expr_ir1(e)?),
        Stmt::AuditLog(a, d) => format!("⌘56({},{})", fmt_expr_ir1(a)?, fmt_expr_ir1(d)?),
        Stmt::DbInsert { table, fields } => {
            let mut f_parts = Vec::with_capacity(fields.len());
            for (k, v) in fields {
                f_parts.push(format!("{}:{}", encode_ir_lit(k), fmt_expr_ir1(v)?));
            }
            format!("⌘51({},{{{}}})", encode_ir_lit(table), f_parts.join(","))
        }
        Stmt::DbSelect { reg, table, filter } => format!("${}=⌘50({},{})", reg, encode_ir_lit(table), fmt_expr_ir1(filter)?),
        Stmt::DbCount { reg, table, filter } => format!("${}=⌘57({},{})", reg, encode_ir_lit(table), fmt_expr_ir1(filter)?),
        Stmt::DbUpdate {
            table,
            filter,
            updates,
        } => format!(
            "⌘52({},{},{})",
            encode_ir_lit(table),
            fmt_expr_ir1(filter)?,
            fmt_expr_ir1(updates)?
        ),
        Stmt::DbDelete { table, filter } => format!("⌘53({},{})", encode_ir_lit(table), fmt_expr_ir1(filter)?),
        Stmt::DbTx(body) => format!("⌘58{{{}}}", fmt_stmts_ir1(body)?),
        Stmt::ExtBridge {
            reg,
            bridge,
            payload,
        } => format!("${}=⌘70({},{})", reg, encode_ir_lit(bridge), fmt_expr_ir1(payload)?),
        Stmt::HttpFetch {
            reg,
            method,
            url,
            headers,
            body,
        } => format!(
            "${}=⌘71({},{},{},{})",
            reg,
            encode_ir_lit(method),
            fmt_expr_ir1(url)?,
            fmt_expr_ir1(headers)?,
            fmt_expr_ir1(body)?
        ),
        Stmt::SmtpSend {
            reg,
            cfg,
            to,
            subject,
            body,
        } => format!(
            "${}=⌘72({},{},{},{})",
            reg,
            fmt_expr_ir1(cfg)?,
            fmt_expr_ir1(to)?,
            fmt_expr_ir1(subject)?,
            fmt_expr_ir1(body)?
        ),
        Stmt::SseEvent(ev, data) => format!("⌘91({},{})", fmt_expr_ir1(ev)?, fmt_expr_ir1(data)?),
        Stmt::WsSend { broadcast, msg } => {
            format!("{}({})", if *broadcast { "⌘93" } else { "⌘92" }, fmt_expr_ir1(msg)?)
        }
        Stmt::ReturnJson(e) => format!("⌘90({})", fmt_expr_ir1(e)?),
        Stmt::ReturnRaw { mime, body } => format!("⌘94({},{})", fmt_expr_ir1(mime)?, fmt_expr_ir1(body)?),
    })
}

/// Reconstruct clean, deterministic `◈IR1` source from an unshuffled `AppProgram`.
/// Always emits `hex:` / `b64:` prefixes so all-digit hex strings are never misparsed as ints.
pub fn program_to_ir1(app: &AppProgram) -> Result<String, IrError> {
    let mut segs = vec![
        "◈IR1".to_string(),
        format!("⌘01:{}", encode_ir_lit(&app.name)),
        format!(
            "⌘02[{},{},{}]",
            if app.xss_escape { 1 } else { 0 },
            if app.csrf { 1 } else { 0 },
            encode_ir_lit(&app.vault_pk)
        ),
    ];
    for f in &app.fns {
        segs.push(format!("⌘18[{}]{{{}}}", encode_ir_lit(&f.name), fmt_stmts_ir1(&f.body)?));
    }
    for c in &app.crons {
        segs.push(format!("⌘19[{}]{{{}}}", c.interval_secs, fmt_stmts_ir1(&c.body)?));
    }
    for r in &app.routes {
        let op = match r.extra_method.as_deref() {
            Some("PUT") => "⌘12",
            Some("DELETE") => "⌘13",
            Some("PATCH") => "⌘14",
            Some("WS") => "⌘15",
            _ if r.is_post => "⌘11",
            _ => "⌘10",
        };
        segs.push(format!("{}[{}]{{{}}}", op, encode_ir_lit(&r.path), fmt_stmts_ir1(&r.body)?));
    }
    Ok(segs.join("|"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_s(s: &str) -> String {
        hex::encode(s.as_bytes())
    }

    #[test]
    fn test_parse_and_per_build_shuffle() {
        let ir = format!(
            "◈IR1|⌘01:{}|⌘02[1,1,{}]|⌘10[{}]{{⌘20:01;⌘21:{};⌘22(1,{});⌘2A({},1)[⌘2B({},{},1),⌘2C({},{},1),⌘2D({},1)]}}|⌘11[{}]{{$0=⌘30(#0.{},80);$1=⌘30(#0.{},2000);$2=⌘4F($1);⌘51({},{{{}:$0,{}:$2,{}:⌘60()}});⌘2E({})}}",
            hex_s("OrderPortal"),
            hex_s("ailanm_pk_00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"),
            hex_s("/"),
            hex_s("Secure Portal"),
            hex_s("Submit Request"),
            hex_s("/submit"),
            hex_s("client_name"),
            hex_s("Your Name"),
            hex_s("secret_note"),
            hex_s("Confidential Note"),
            hex_s("Send Securely"),
            hex_s("/submit"),
            hex_s("client_name"),
            hex_s("secret_note"),
            hex_s("requests"),
            hex_s("client"),
            hex_s("payload"),
            hex_s("created_at"),
            hex_s("Saved securely!")
        );

        let app = parse_ir1(&ir).expect("IR1 parse should succeed");
        assert_eq!(app.name, "OrderPortal");
        assert_eq!(app.routes.len(), 2);

        let b1 = compile_shuffled(app.clone()).unwrap();
        let b2 = compile_shuffled(app).unwrap();
        let sb1: ShuffledBuild = serde_json::from_slice(&b1).unwrap();
        let sb2: ShuffledBuild = serde_json::from_slice(&b2).unwrap();

        // Every build has a distinct random salt, distinct opcode permutation, and distinct shuffled AST
        assert_ne!(sb1.build_salt, sb2.build_salt);
        assert_ne!(sb1.opcode_map, sb2.opcode_map);
        assert_ne!(sb1.app, sb2.app);
        let u1 = unshuffle_build(sb1).unwrap();
        let u2 = unshuffle_build(sb2).unwrap();
        assert_eq!(u1, u2);
    }

    #[test]
    fn test_reg_field_length_and_index_syntax() {
        let ir = format!(
            "◈IR1|⌘01:{}|⌘10[{}]{{$0=[10,20];$1=⌘61($0.length,2);$2=$0.1;⌘90($2)}}",
            hex_s("RegTest"),
            hex_s("/")
        );
        let app = parse_ir1(&ir).expect("RegField .length and numeric index should parse");
        assert_eq!(app.routes.len(), 1);
    }

    #[test]
    fn test_seo_geo_head_and_raw_opcodes() {
        let ir = format!(
            "◈IR1|⌘01:{}|⌘10[{}]{{⌘2M({});⌘22(1,{})}}|⌘10[{}]{{⌘94({},{})}}",
            hex_s("SeoApp"),
            hex_s("/"),
            hex_s("<meta name=\"description\" content=\"AI Web\">"),
            hex_s("Hi"),
            hex_s("/llms.txt"),
            hex_s("text/plain; charset=utf-8"),
            hex_s("# SeoApp")
        );
        let app = parse_ir1(&ir).expect("⌘2M and ⌘94 should parse");
        assert_eq!(app.routes.len(), 2);
    }

    #[test]
    fn test_program_to_ir1_roundtrip_with_all_digit_hex() {
        let ir = format!(
            "◈IR1|⌘01:hex:{}|⌘10[hex:{}]{{⌘2F(⌘61(#0.hex:{},hex:{})){{⌘2L(hex:{},hex:{})}};⌘90({{hex:{}:#3.hex:{}}})}}",
            hex_s("Demo"),
            hex_s("/"),
            hex_s("lang"),
            hex_s("ar"),
            hex_s("ar"),
            hex_s("rtl"),
            hex_s("pw"),
            hex_s("user-agent")
        );
        let app1 = parse_ir1(&ir).unwrap();
        let rebuilt = program_to_ir1(&app1).unwrap();
        let app2 = parse_ir1(&rebuilt).unwrap();
        assert_eq!(app1, app2);
    }

    #[test]
    fn fuzz_malformed_ir1_inputs_never_panic() {
        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next_u64 = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let alphabet: Vec<char> = "◈IR1|⌘0123456789ABCDEF:;,.()[]{}$#hex:b64:bin: \n\u{2800}\u{ffff}".chars().collect();
        // Fixed edge cases: deep nesting, truncated blocks, null bytes, invalid UTF-8 boundaries
        let fixed = [
            "",
            "◈IR1|",
            &format!("◈IR1|⌘01:41|⌘10[2F]{{{}⌘22(1,41){}}}", "⌘2F(1){".repeat(120), "}".repeat(120)),
            "◈IR1|⌘01:41|⌘10[2F]{⌘22(1,hex:ZZ)}",
            "◈IR1|⌘01:41|⌘10[2F]{⌘22(1,b64:!!!)}",
            "◈IR1|⌘01:41|⌘10[2F]{⌘22(1,bin:01012)}",
            "◈IR1|⌘01:41|⌘10[2F]{$99999999999999999999999=1}",
        ];
        for case in fixed {
            let _ = parse_ir1(case);
        }
        for _ in 0..500 {
            let len = (next_u64() % 256) as usize;
            let mut s = String::from("◈IR1|");
            for _ in 0..len {
                let idx = (next_u64() as usize) % alphabet.len();
                s.push(alphabet[idx]);
            }
            let _ = parse_ir1(&s);
        }
    }
}
