//! LNG, the XMBL contract language: lexer, parser, the on-chain determinism gate and the WASM (XCL) backend.
//!
//! Rust port of `packages/lng/src/lng.js` (lex, parse), `typecheck.js` (checkDeterminism, assertDeterministic)
//! and `compile-wasm.js` (compile, contractFields). The compiler output is byte-identical to the JS one, and
//! so is every error text, checked against `tests/vectors/lng.json` which `scripts/gen-rust-vectors.mjs`
//! writes from the JS package. A contract compiled by a JS node and by a Rust node therefore has the same
//! bytes, and so the same content-addressed contract id.
//!
//! The interpreter (`run`) and the best-effort type checker (`check`) are off-chain tools and are not ported.
mod wasm;

pub use wasm::{compile, contract_fields, CompileOpts};

// ---------------------------------------------------------------------------------------------------------
// JS number helpers
// ---------------------------------------------------------------------------------------------------------

/// `String(x)` for a JS number.
pub fn js_num_str(x: f64) -> String {
    if x.is_nan() {
        return "NaN".into();
    }
    if x.is_infinite() {
        return if x > 0.0 { "Infinity" } else { "-Infinity" }.into();
    }
    if x == 0.0 {
        return "0".into();
    }
    let neg = x < 0.0;
    let s = format!("{:e}", x.abs());
    let (mant, exp) = s.split_once('e').unwrap_or((&s, "0"));
    let exp: i32 = exp.parse().unwrap_or(0);
    let digits: String = mant.chars().filter(|c| *c != '.').collect();
    let k = digits.len() as i32;
    let n = exp + 1;
    let body = if k <= n && n <= 21 {
        format!("{}{}", digits, "0".repeat((n - k) as usize))
    } else if 0 < n && n <= 21 {
        format!("{}.{}", &digits[..n as usize], &digits[n as usize..])
    } else if -6 < n && n <= 0 {
        format!("0.{}{}", "0".repeat((-n) as usize), digits)
    } else {
        let e = n - 1;
        let sign = if e >= 0 { '+' } else { '-' };
        if k == 1 {
            format!("{}e{}{}", digits, sign, e.abs())
        } else {
            format!("{}.{}e{}{}", &digits[..1], &digits[1..], sign, e.abs())
        }
    };
    if neg {
        format!("-{body}")
    } else {
        body
    }
}

/// `parseFloat` of a lexed number token (`[0-9.]+`, starting with a digit): the longest `d+(.d*)?` prefix.
fn parse_float_token(t: &str) -> f64 {
    let b = t.as_bytes();
    let mut i = 0;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    if i < b.len() && b[i] == b'.' {
        i += 1;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
    }
    let p = &t[..i];
    let p = p.strip_suffix('.').unwrap_or(p);
    p.parse::<f64>().unwrap_or(f64::NAN)
}

// ---------------------------------------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------------------------------------

const BASE_TYPES: [&str; 11] = [
    "string", "number", "object", "array", "function", "boolean", "bool", "decimal", "address",
    "bytes", "map",
];
const INT_WIDTHS: [(&str, bool, u32); 12] = [
    ("u8", false, 8),
    ("u16", false, 16),
    ("u32", false, 32),
    ("u64", false, 64),
    ("u128", false, 128),
    ("u256", false, 256),
    ("i8", true, 8),
    ("i16", true, 16),
    ("i32", true, 32),
    ("i64", true, 64),
    ("i128", true, 128),
    ("i256", true, 256),
];
/// The keys every plain JS object inherits: `n in INT_WIDTHS` is true for these too, so the reference treats
/// `~toString` as a type name. Kept so the same source parses the same way here.
const OBJECT_PROTO: [&str; 12] = [
    "constructor",
    "__defineGetter__",
    "__defineSetter__",
    "hasOwnProperty",
    "__lookupGetter__",
    "__lookupSetter__",
    "isPrototypeOf",
    "propertyIsEnumerable",
    "toString",
    "valueOf",
    "__proto__",
    "toLocaleString",
];

/// `(signed, bits)` for a checked-integer type name.
pub(crate) fn int_width(n: &str) -> Option<(bool, u32)> {
    INT_WIDTHS.iter().find(|w| w.0 == n).map(|w| (w.1, w.2))
}
pub(crate) fn is_proto_key(n: &str) -> bool {
    OBJECT_PROTO.contains(&n)
}
/// `isTypeName(n)`.
pub fn is_type_name(n: &str) -> bool {
    BASE_TYPES.contains(&n) || int_width(n).is_some() || is_proto_key(n)
}

// ---------------------------------------------------------------------------------------------------------
// Lexer
// ---------------------------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub enum TokVal {
    Null,
    S(String),
    N(f64),
}
impl TokVal {
    fn text(&self) -> String {
        match self {
            TokVal::Null => "null".into(),
            TokVal::S(s) => s.clone(),
            TokVal::N(n) => js_num_str(*n),
        }
    }
    fn s(&self) -> &str {
        match self {
            TokVal::S(s) => s,
            _ => "",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Tok {
    pub ty: &'static str,
    pub value: TokVal,
    pub line: usize,
    pub space: bool,
}

/// `lex(src)`.
pub fn lex(src: &str) -> Result<Vec<Tok>, String> {
    let s: Vec<char> = src.chars().collect();
    let mut toks: Vec<Tok> = Vec::new();
    let mut i = 0;
    let mut line = 1usize;
    let mut saw_space = false;
    let err = |line: usize, m: String| format!("Lex error (line {line}): {m}");
    fn push_nl(toks: &mut Vec<Tok>, line: usize) {
        if !toks.is_empty() && toks[toks.len() - 1].ty != "newline" {
            toks.push(Tok {
                ty: "newline",
                value: TokVal::S("\\n".into()),
                line,
                space: false,
            });
        }
    }
    macro_rules! emit {
        ($ty:expr, $v:expr) => {{
            toks.push(Tok {
                ty: $ty,
                value: $v,
                line,
                space: false,
            });
            saw_space = false;
        }};
    }
    let name_char = |c: char| c.is_ascii_alphanumeric() || c == '_';
    while i < s.len() {
        let c = s[i];
        if c == '\n' {
            push_nl(&mut toks, line);
            i += 1;
            line += 1;
            saw_space = true;
            continue;
        }
        if c == ';' {
            push_nl(&mut toks, line);
            i += 1;
            saw_space = true;
            continue;
        }
        if c == ' ' || c == '\t' || c == '\r' {
            i += 1;
            saw_space = true;
            continue;
        }
        if c == '#' {
            while i < s.len() && s[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if c == '\'' {
            i += 1;
            let mut out = String::new();
            while i < s.len() && s[i] != '\'' {
                if s[i] == '\\' {
                    match s.get(i + 1) {
                        Some('n') => out.push('\n'),
                        Some('t') => out.push('\t'),
                        Some(ch) => out.push(*ch),
                        None => out.push_str("undefined"),
                    }
                    i += 2;
                } else {
                    out.push(s[i]);
                    i += 1;
                }
            }
            i += 1;
            emit!("str", TokVal::S(out));
            continue;
        }
        if c.is_ascii_digit() {
            let mut n = String::new();
            while i < s.len() && (s[i].is_ascii_digit() || s[i] == '.') {
                n.push(s[i]);
                i += 1;
            }
            emit!("num", TokVal::N(parse_float_token(&n)));
            continue;
        }
        if c == '`' {
            i += 1;
            let mut name = String::new();
            while i < s.len() && name_char(s[i]) {
                name.push(s[i]);
                i += 1;
            }
            emit!("id", TokVal::S(name));
            continue;
        }
        if c == 'b' {
            let bit = match s.get(i + 1) {
                Some('&') => Some("b&"),
                Some('|') => Some("b|"),
                Some('^') => Some("b^"),
                Some('~') => Some("b~"),
                Some('<') => Some("b<"),
                Some('>') => Some("b>"),
                _ => None,
            };
            if let Some(v) = bit {
                i += 2;
                emit!("op", TokVal::S(v.into()));
                continue;
            }
        }
        if c == '~' {
            i += 1;
            let mut name = String::new();
            while i < s.len() && name_char(s[i]) {
                name.push(s[i]);
                i += 1;
            }
            if name.is_empty() {
                return Err(err(line, "bare ~ is not a valid token".into()));
            }
            emit!("sys", TokVal::S(name));
            continue;
        }
        if c.is_ascii_alphabetic() || c == '_' {
            let mut w = String::new();
            while i < s.len() && name_char(s[i]) {
                w.push(s[i]);
                i += 1;
            }
            if w == "return" {
                emit!("return", TokVal::S(w));
            } else {
                emit!("word", TokVal::S(w));
            }
            continue;
        }
        let punct = match c {
            '(' => Some("lparen"),
            ')' => Some("rparen"),
            '{' => Some("lbrace"),
            '}' => Some("rbrace"),
            '[' => Some("lbrack"),
            ']' => Some("rbrack"),
            ',' => Some("comma"),
            '.' => Some("dot"),
            _ => None,
        };
        if let Some(ty) = punct {
            let sp = saw_space;
            toks.push(Tok {
                ty,
                value: TokVal::S(c.to_string()),
                line,
                space: ty == "lparen" && sp,
            });
            saw_space = false;
            i += 1;
            continue;
        }
        if c == '?' {
            emit!("op", TokVal::S("?".into()));
            i += 1;
            continue;
        }
        let at = |k: usize| s.get(i + k).copied();
        if c == '!' && at(1) == Some('=') && at(2) == Some('=') {
            emit!("op", TokVal::S("!==".into()));
            i += 3;
            continue;
        }
        let two = |a: char, b: char| c == a && at(1) == Some(b);
        let op2 = if two('=', '=') {
            Some("==")
        } else if two('!', '>') {
            Some("!>")
        } else if two('!', '<') {
            Some("!<")
        } else {
            None
        };
        if let Some(o) = op2 {
            emit!("op", TokVal::S(o.into()));
            i += 2;
            continue;
        }
        if matches!(
            c,
            '>' | '<' | '=' | '+' | '-' | '*' | '/' | '%' | '&' | '|' | '!'
        ) {
            emit!("op", TokVal::S(c.to_string()));
            i += 1;
            continue;
        }
        return Err(err(line, format!("unexpected character '{c}'")));
    }
    toks.push(Tok {
        ty: "eof",
        value: TokVal::Null,
        line,
        space: false,
    });
    Ok(toks)
}

// ---------------------------------------------------------------------------------------------------------
// AST
// ---------------------------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct Param {
    pub name: String,
    pub ty: Option<String>,
}
#[derive(Clone, Debug)]
pub struct Field {
    pub name: String,
    pub ty: Option<String>,
    pub vis: String,
    pub init: Option<Node>,
}
#[derive(Clone, Debug)]
pub struct Method {
    pub name: String,
    pub params: Vec<Param>,
    /// Always a `Node::Block`.
    pub body: Node,
}
#[derive(Clone, Debug)]
pub struct Contract {
    pub name: String,
    pub fields: Vec<Field>,
    pub methods: Vec<Method>,
    pub events: Vec<(String, Vec<Param>)>,
    pub perms: Vec<(String, String, Node)>,
    /// (`signal` | `order`, params, block)
    pub hooks: Vec<(String, Vec<Param>, Node)>,
}

type B = Box<Node>;
#[derive(Clone, Debug)]
pub enum Node {
    Num {
        value: f64,
        line: usize,
        fractional: bool,
    },
    Str(String),
    Ref {
        name: String,
        line: usize,
    },
    Return(Option<B>),
    AnonFn(B),
    Array(Vec<Node>),
    Group(B),
    Object(Vec<(String, Node)>),
    Bool(bool),
    Null,
    Print(Option<B>),
    Exit(Option<B>),
    Error(Option<B>),
    Deploy {
        name: String,
        args: Vec<Node>,
    },
    Emit {
        name: String,
        args: Vec<Node>,
    },
    Grant {
        caller: B,
        mod_kind: String,
        payload: B,
    },
    SignalCmd {
        inst: B,
        signal: B,
    },
    EventsCmd {
        inst: B,
    },
    TypeVal(String),
    Member {
        obj: B,
        name: String,
    },
    MemberExpr {
        obj: B,
        expr: B,
    },
    Index {
        obj: B,
        index: B,
    },
    Call {
        callee: B,
        args: Vec<Node>,
    },
    Is {
        value: B,
        type_arg: Option<String>,
    },
    ForIn {
        coll: B,
        as_var: Option<String>,
        body: B,
    },
    Unary {
        op: String,
        operand: B,
    },
    Binary {
        op: String,
        left: B,
        right: B,
    },
    Ternary {
        cond: B,
        then_b: B,
        else_b: Option<B>,
    },
    Block(Vec<Node>),
    Assign {
        name: String,
        decl_type: Option<String>,
        line: usize,
        value: B,
    },
    ExprStmt(B),
    FnDef {
        name: String,
        params: Vec<Param>,
        body: B,
    },
    CountedFor {
        var_name: String,
        start: B,
        end: B,
        body: B,
    },
    Contract(Box<Contract>),
}

impl Node {
    /// The JS node's `kind`.
    pub fn kind(&self) -> &'static str {
        match self {
            Node::Num { .. } => "num",
            Node::Str(_) => "str",
            Node::Ref { .. } => "ref",
            Node::Return(_) => "return",
            Node::AnonFn(_) => "anonfn",
            Node::Array(_) => "array",
            Node::Group(_) => "group",
            Node::Object(_) => "object",
            Node::Bool(_) => "bool",
            Node::Null => "null",
            Node::Print(_) => "print",
            Node::Exit(_) => "exit",
            Node::Error(_) => "error",
            Node::Deploy { .. } => "deploy",
            Node::Emit { .. } => "emit",
            Node::Grant { .. } => "grant",
            Node::SignalCmd { .. } => "signalcmd",
            Node::EventsCmd { .. } => "eventscmd",
            Node::TypeVal(_) => "typeval",
            Node::Member { .. } => "member",
            Node::MemberExpr { .. } => "memberexpr",
            Node::Index { .. } => "index",
            Node::Call { .. } => "call",
            Node::Is { .. } => "is",
            Node::ForIn { .. } => "forin",
            Node::Unary { .. } => "unary",
            Node::Binary { .. } => "binary",
            Node::Ternary { .. } => "ternary",
            Node::Block(_) => "block",
            Node::Assign { .. } => "assign",
            Node::ExprStmt(_) => "exprstmt",
            Node::FnDef { .. } => "fndef",
            Node::CountedFor { .. } => "countedfor",
            Node::Contract(_) => "contract",
        }
    }

    /// The child nodes the reference's generic walkers visit, in their order: the object keys
    /// `arg value expr operand cond thenB elseB obj coll callee left right index start end body`, then the
    /// arrays `elements args body`, then (`props` only) an object's values.
    pub(crate) fn walk_kids(&self, props: bool) -> Vec<&Node> {
        let mut v: Vec<&Node> = Vec::new();
        match self {
            Node::Assign { value, .. } | Node::Is { value, .. } => v.push(value),
            Node::Return(Some(x))
            | Node::Print(Some(x))
            | Node::Exit(Some(x))
            | Node::Error(Some(x)) => v.push(x),
            Node::Group(e) | Node::ExprStmt(e) => v.push(e),
            Node::MemberExpr { obj, expr } => {
                v.push(expr);
                v.push(obj);
            }
            Node::Unary { operand, .. } => v.push(operand),
            Node::Ternary {
                cond,
                then_b,
                else_b,
            } => {
                v.push(cond);
                v.push(then_b);
                if let Some(e) = else_b {
                    v.push(e);
                }
            }
            Node::Member { obj, .. } => v.push(obj),
            Node::Index { obj, index } => {
                v.push(obj);
                v.push(index);
            }
            Node::Call { callee, args } => {
                v.push(callee);
                v.extend(args.iter());
            }
            Node::ForIn { coll, body, .. } => {
                v.push(coll);
                v.push(body);
            }
            Node::Binary { left, right, .. } => {
                v.push(left);
                v.push(right);
            }
            Node::CountedFor {
                start, end, body, ..
            } => {
                v.push(start);
                v.push(end);
                v.push(body);
            }
            Node::FnDef { body, .. } | Node::AnonFn(body) => v.push(body),
            Node::Block(items) | Node::Array(items) => v.extend(items.iter()),
            Node::Deploy { args, .. } | Node::Emit { args, .. } => v.extend(args.iter()),
            Node::Object(ps) if props => v.extend(ps.iter().map(|(_, n)| n)),
            _ => {}
        }
        v
    }
}

/// The statements of a block node (empty for anything else).
pub(crate) fn block_body(n: &Node) -> &[Node] {
    match n {
        Node::Block(b) => b,
        _ => &[],
    }
}

// ---------------------------------------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------------------------------------

fn binprec(op: &str) -> Option<u32> {
    Some(match op {
        "|" => 2,
        "&" => 3,
        "==" | "!==" | ">" | "<" | "!>" | "!<" => 4,
        "b&" | "b|" | "b^" | "b<" | "b>" => 5,
        "+" | "-" => 6,
        "*" | "/" | "%" => 7,
        _ => return None,
    })
}

struct Parser {
    toks: Vec<Tok>,
    p: usize,
}

type R<T> = Result<T, String>;

impl Parser {
    fn peek_at(&self, o: usize) -> &Tok {
        let i = (self.p + o).min(self.toks.len() - 1);
        &self.toks[i]
    }
    fn peek(&self) -> &Tok {
        self.peek_at(0)
    }
    fn next(&mut self) -> Tok {
        let t = self.peek().clone();
        self.p += 1;
        t
    }
    fn at(&self, t: &str) -> bool {
        self.peek().ty == t
    }
    fn at_op(&self, v: &str) -> bool {
        self.peek().ty == "op" && self.peek().value.s() == v
    }
    fn at_sys(&self, v: &str) -> bool {
        self.peek().ty == "sys" && self.peek().value.s() == v
    }
    fn perr(&self, m: String) -> String {
        format!("Parse error (line {}): {}", self.peek().line, m)
    }
    fn eat(&mut self, ty: &str) -> R<Tok> {
        let t = self.peek();
        if t.ty != ty {
            return Err(self.perr(format!(
                "expected {}, got '{}' ({})",
                ty,
                t.value.text(),
                t.ty
            )));
        }
        Ok(self.next())
    }
    fn eat_s(&mut self, ty: &str) -> R<String> {
        Ok(self.eat(ty)?.value.s().to_string())
    }
    fn skip_nl(&mut self) {
        while self.at("newline") {
            self.p += 1;
        }
    }

    fn program(&mut self) -> R<Vec<Node>> {
        let mut out = Vec::new();
        self.skip_nl();
        while !self.at("eof") {
            out.push(self.statement()?);
            self.skip_nl();
        }
        Ok(out)
    }

    fn statement(&mut self) -> R<Node> {
        if self.at_sys("contract") {
            return self.contract();
        }
        if self.at_sys("for") && self.peek_at(1).ty == "id" {
            return self.counted_for();
        }
        if self.at("id") {
            let nt = self.peek_at(1).clone();
            if nt.ty == "lparen" && !nt.space && self.looks_like_fn_def() {
                return self.fn_def();
            }
            let ln = self.peek().line;
            if nt.ty == "op" && nt.value.s() == "=" {
                let name = self.next().value.s().to_string();
                self.next();
                let value = self.expression()?;
                return Ok(Node::Assign {
                    name,
                    decl_type: None,
                    line: ln,
                    value: Box::new(value),
                });
            }
            if nt.ty == "sys" && is_type_name(nt.value.s()) && starts_value_strict(self.peek_at(2))
            {
                let name = self.next().value.s().to_string();
                let decl = self.next().value.s().to_string();
                let value = self.expression()?;
                return Ok(Node::Assign {
                    name,
                    decl_type: Some(decl),
                    line: ln,
                    value: Box::new(value),
                });
            }
            let is_call_paren = nt.ty == "lparen" && !nt.space;
            if starts_value(&nt) && !is_postfix_sys(&nt) && !is_call_paren {
                let name = self.next().value.s().to_string();
                let value = self.expression()?;
                return Ok(Node::Assign {
                    name,
                    decl_type: None,
                    line: ln,
                    value: Box::new(value),
                });
            }
        }
        Ok(Node::ExprStmt(Box::new(self.expression()?)))
    }

    fn looks_like_fn_def(&self) -> bool {
        let t = &self.toks;
        let mut q = self.p + 1;
        if t.get(q).map(|x| x.ty) != Some("lparen") {
            return false;
        }
        q += 1;
        while let Some(x) = t.get(q) {
            if x.ty == "rparen" || x.ty == "eof" {
                break;
            }
            let ok_type = x.ty == "sys" && is_type_name(x.value.s());
            if x.ty != "id" && x.ty != "comma" && x.ty != "newline" && !ok_type {
                return false;
            }
            q += 1;
        }
        if t.get(q).map(|x| x.ty) != Some("rparen") {
            return false;
        }
        q += 1;
        while t.get(q).map(|x| x.ty) == Some("newline") {
            q += 1;
        }
        t.get(q).map(|x| x.ty) == Some("lbrace")
    }

    fn typed_params(&mut self) -> R<Vec<Param>> {
        let mut params = Vec::new();
        self.skip_nl();
        while !self.at("rparen") {
            let name = self.eat_s("id")?;
            let mut ty = None;
            if self.at("sys") && is_type_name(self.peek().value.s()) {
                ty = Some(self.next().value.s().to_string());
            }
            params.push(Param { name, ty });
            self.skip_nl();
            if self.at("comma") {
                self.next();
                self.skip_nl();
            }
        }
        self.eat("rparen")?;
        Ok(params)
    }

    fn fn_def(&mut self) -> R<Node> {
        let name = self.eat_s("id")?;
        self.eat("lparen")?;
        let params = self.typed_params()?;
        self.skip_nl();
        let body = self.block()?;
        Ok(Node::FnDef {
            name,
            params,
            body: Box::new(body),
        })
    }

    fn counted_for(&mut self) -> R<Node> {
        self.eat("sys")?;
        let var_name = self.eat_s("id")?;
        let start = self.binary(4)?;
        let end = self.binary(4)?;
        self.skip_nl();
        let body = self.block()?;
        Ok(Node::CountedFor {
            var_name,
            start: Box::new(start),
            end: Box::new(end),
            body: Box::new(body),
        })
    }

    fn block(&mut self) -> R<Node> {
        self.eat("lbrace")?;
        let mut out = Vec::new();
        self.skip_nl();
        while !self.at("rbrace") && !self.at("eof") {
            out.push(self.statement()?);
            self.skip_nl();
        }
        self.eat("rbrace")?;
        Ok(Node::Block(out))
    }

    fn param_list(&mut self) -> R<Vec<Param>> {
        self.eat("lparen")?;
        self.typed_params()
    }

    fn contract(&mut self) -> R<Node> {
        self.eat("sys")?;
        let name = self.eat_s("id")?;
        self.skip_nl();
        self.eat("lbrace")?;
        self.skip_nl();
        let mut c = Contract {
            name,
            fields: vec![],
            methods: vec![],
            events: vec![],
            perms: vec![],
            hooks: vec![],
        };
        while !self.at("rbrace") && !self.at("eof") {
            let kw = self.eat_s("sys")?;
            match kw.as_str() {
                "state" => self.state(&mut c.fields)?,
                "on" => {
                    let mname = self.eat_s("id")?;
                    let params = self.param_list()?;
                    self.skip_nl();
                    let body = self.block()?;
                    c.methods.push(Method {
                        name: mname,
                        params,
                        body,
                    });
                }
                "event" => {
                    let ename = self.eat_s("id")?;
                    let params = self.param_list()?;
                    c.events.push((ename, params));
                }
                "perm" => {
                    let m = self.eat_s("id")?;
                    let kind = if self.at("sys") {
                        self.next().value.s().to_string()
                    } else {
                        self.eat_s("word")?
                    };
                    let payload = self.expression()?;
                    c.perms.push((m, kind, payload));
                }
                "onsignal" | "onorder" => {
                    let params = self.param_list()?;
                    self.skip_nl();
                    let body = self.block()?;
                    let on = if kw == "onsignal" { "signal" } else { "order" };
                    c.hooks.push((on.into(), params, body));
                }
                _ => return Err(self.perr(format!("unknown contract member ~{kw}"))),
            }
            self.skip_nl();
        }
        self.eat("rbrace")?;
        Ok(Node::Contract(Box::new(c)))
    }

    fn state(&mut self, fields: &mut Vec<Field>) -> R<()> {
        self.skip_nl();
        self.eat("lbrace")?;
        self.skip_nl();
        while !self.at("rbrace") && !self.at("eof") {
            let vis = self.eat_s("sys")?;
            self.skip_nl();
            self.eat("lbrace")?;
            self.skip_nl();
            while !self.at("rbrace") && !self.at("eof") {
                let name = self.eat_s("id")?;
                let mut ty = None;
                if self.at("sys") && is_type_name(self.peek().value.s()) {
                    ty = Some(self.next().value.s().to_string());
                }
                let mut init = None;
                if starts_value_strict(self.peek()) {
                    init = Some(self.expression()?);
                }
                fields.push(Field {
                    name,
                    ty,
                    vis: vis.clone(),
                    init,
                });
                self.skip_nl();
            }
            self.eat("rbrace")?;
            self.skip_nl();
        }
        self.eat("rbrace")?;
        Ok(())
    }

    fn expression(&mut self) -> R<Node> {
        let cond = self.binary(0)?;
        if self.at_op("?") {
            self.next();
            let then_b = if self.at("lbrace") {
                self.block()?
            } else {
                self.binary(3)?
            };
            let mut else_b = None;
            if self.at_op("|") {
                self.next();
                else_b = Some(Box::new(self.expression()?));
            }
            return Ok(Node::Ternary {
                cond: Box::new(cond),
                then_b: Box::new(then_b),
                else_b,
            });
        }
        Ok(cond)
    }

    fn binary(&mut self, min_prec: u32) -> R<Node> {
        let mut left = self.unary()?;
        loop {
            let t = self.peek();
            if t.ty != "op" {
                break;
            }
            let Some(prec) = binprec(t.value.s()) else {
                break;
            };
            if prec < min_prec {
                break;
            }
            let op = self.next().value.s().to_string();
            let right = self.binary(prec + 1)?;
            left = Node::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn unary(&mut self) -> R<Node> {
        for op in ["!", "-", "b~"] {
            if self.at_op(op) {
                self.next();
                let operand = self.unary()?;
                return Ok(Node::Unary {
                    op: op.into(),
                    operand: Box::new(operand),
                });
            }
        }
        self.postfix()
    }

    fn postfix(&mut self) -> R<Node> {
        let mut node = self.primary()?;
        loop {
            if self.at("dot") {
                self.next();
                if self.at("lbrace") {
                    let e = self.block()?;
                    node = Node::MemberExpr {
                        obj: Box::new(node),
                        expr: Box::new(e),
                    };
                } else if self.at("num") {
                    let name = self.next().value.text();
                    node = Node::Member {
                        obj: Box::new(node),
                        name,
                    };
                } else if self.at("word") || self.at("id") {
                    let name = self.next().value.s().to_string();
                    node = Node::Member {
                        obj: Box::new(node),
                        name,
                    };
                } else {
                    let name = self.eat_s("word")?;
                    node = Node::Member {
                        obj: Box::new(node),
                        name,
                    };
                }
            } else if self.at("lbrack") {
                self.next();
                let idx = self.expression()?;
                self.eat("rbrack")?;
                node = Node::Index {
                    obj: Box::new(node),
                    index: Box::new(idx),
                };
            } else if self.at("lparen") && !self.peek().space {
                let args = self.args()?;
                node = Node::Call {
                    callee: Box::new(node),
                    args,
                };
            } else if self.at_sys("is") {
                self.next();
                let mut type_arg = None;
                if self.at("sys") && is_type_name(self.peek().value.s()) {
                    type_arg = Some(self.next().value.s().to_string());
                }
                node = Node::Is {
                    value: Box::new(node),
                    type_arg,
                };
            } else if self.at_sys("for") {
                self.next();
                let mut as_var = None;
                if self.at_sys("as") {
                    self.next();
                    as_var = Some(self.eat_s("id")?);
                }
                self.skip_nl();
                let body = self.block()?;
                node = Node::ForIn {
                    coll: Box::new(node),
                    as_var,
                    body: Box::new(body),
                };
            } else {
                break;
            }
        }
        Ok(node)
    }

    fn args(&mut self) -> R<Vec<Node>> {
        self.eat("lparen")?;
        let mut out = Vec::new();
        self.skip_nl();
        while !self.at("rparen") {
            out.push(self.expression()?);
            self.skip_nl();
            if self.at("comma") {
                self.next();
                self.skip_nl();
            }
        }
        self.eat("rparen")?;
        Ok(out)
    }

    fn ends_expr(&self) -> bool {
        matches!(self.peek().ty, "newline" | "rbrace" | "eof")
    }

    fn opt_expr(&mut self) -> R<Option<B>> {
        Ok(if self.ends_expr() {
            None
        } else {
            Some(Box::new(self.expression()?))
        })
    }

    fn primary(&mut self) -> R<Node> {
        let t = self.peek().clone();
        match t.ty {
            "num" => {
                self.next();
                let value = match t.value {
                    TokVal::N(n) => n,
                    _ => f64::NAN,
                };
                let fractional = !(value.is_finite() && value.fract() == 0.0);
                Ok(Node::Num {
                    value,
                    line: t.line,
                    fractional,
                })
            }
            "str" => {
                self.next();
                Ok(Node::Str(t.value.s().to_string()))
            }
            "id" => {
                self.next();
                Ok(Node::Ref {
                    name: t.value.s().to_string(),
                    line: t.line,
                })
            }
            "return" => {
                self.next();
                Ok(Node::Return(self.opt_expr()?))
            }
            "lbrace" => Ok(Node::AnonFn(Box::new(self.block()?))),
            "lparen" => self.paren(),
            "sys" => self.sys(),
            _ => Err(self.perr(format!("unexpected '{}' ({})", t.value.text(), t.ty))),
        }
    }

    fn paren(&mut self) -> R<Node> {
        self.eat("lparen")?;
        self.skip_nl();
        if self.at("rparen") {
            self.next();
            return Ok(Node::Array(vec![]));
        }
        if self.at("id") && starts_value_strict(self.peek_at(1)) {
            let mut props = Vec::new();
            while !self.at("rparen") {
                let key = self.eat_s("id")?;
                let val = self.expression()?;
                props.push((key, val));
                self.skip_nl();
                if self.at("comma") {
                    self.next();
                    self.skip_nl();
                }
            }
            self.eat("rparen")?;
            return Ok(Node::Object(props));
        }
        let mut els = Vec::new();
        while !self.at("rparen") {
            els.push(self.expression()?);
            self.skip_nl();
            if self.at("comma") {
                self.next();
                self.skip_nl();
            }
        }
        self.eat("rparen")?;
        if els.len() == 1 {
            return Ok(Node::Group(Box::new(els.pop().unwrap_or(Node::Null))));
        }
        Ok(Node::Array(els))
    }

    fn sys(&mut self) -> R<Node> {
        let t = self.next();
        let name = t.value.s().to_string();
        Ok(match name.as_str() {
            "t" => Node::Bool(true),
            "f" => Node::Bool(false),
            "n" => Node::Null,
            "p" => Node::Print(self.opt_expr()?),
            "exit" => Node::Exit(self.opt_expr()?),
            "e" => Node::Error(self.opt_expr()?),
            "deploy" | "emit" => {
                let n = self.eat_s("id")?;
                let args = if self.at("lparen") {
                    self.args()?
                } else {
                    vec![]
                };
                if name == "deploy" {
                    Node::Deploy { name: n, args }
                } else {
                    Node::Emit { name: n, args }
                }
            }
            "grant" => {
                let caller = self.binary(4)?;
                let kind = if self.at("sys") {
                    self.next().value.s().to_string()
                } else {
                    self.eat_s("word")?
                };
                let payload = self.expression()?;
                Node::Grant {
                    caller: Box::new(caller),
                    mod_kind: kind,
                    payload: Box::new(payload),
                }
            }
            "signal" => {
                let inst = self.binary(4)?;
                let sig = self.expression()?;
                Node::SignalCmd {
                    inst: Box::new(inst),
                    signal: Box::new(sig),
                }
            }
            "events" => {
                let inst = self.binary(4)?;
                Node::EventsCmd {
                    inst: Box::new(inst),
                }
            }
            _ if is_type_name(&name) => Node::TypeVal(name),
            _ => return Err(self.perr(format!("unknown system command '~{name}'"))),
        })
    }
}

fn starts_value_strict(t: &Tok) -> bool {
    match t.ty {
        "num" | "str" | "id" | "lparen" | "lbrace" | "return" => true,
        "sys" => {
            let v = t.value.s();
            v == "t" || v == "f" || v == "n" || is_type_name(v)
        }
        _ => false,
    }
}
fn starts_value(t: &Tok) -> bool {
    matches!(
        t.ty,
        "num" | "str" | "id" | "lparen" | "lbrace" | "sys" | "return"
    )
}
fn is_postfix_sys(t: &Tok) -> bool {
    t.ty == "sys" && (t.value.s() == "is" || t.value.s() == "for")
}

/// `parse(lex(src)).body`.
pub fn parse(src: &str) -> Result<Vec<Node>, String> {
    let toks = lex(src)?;
    Parser { toks, p: 0 }.program()
}

// ---------------------------------------------------------------------------------------------------------
// Determinism gate
// ---------------------------------------------------------------------------------------------------------

const IMPURE_ROOTS: [&str; 13] = [
    "time", "clock", "now", "rand", "random", "net", "http", "tcp", "udp", "fs", "file", "ai", "nn",
];

/// A determinism diagnostic: `(line, message)`, line 0 when the reference has none.
pub type Diag = (usize, String);

fn root_of(mut n: &Node) -> Option<&str> {
    loop {
        match n {
            Node::Member { obj, .. } | Node::MemberExpr { obj, .. } | Node::Index { obj, .. } => {
                n = obj
            }
            Node::Call { callee, .. } => n = callee,
            Node::Ref { name, .. } => return Some(name),
            _ => return None,
        }
    }
}

fn scan_expr(n: &Node, mut dec: bool, d: &mut Vec<Diag>) {
    if let Node::Num {
        value,
        line,
        fractional: true,
    } = n
    {
        if !dec {
            d.push((
                *line,
                format!(
                    "float literal {} is non-deterministic on-chain — use an integer or ~decimal",
                    js_num_str(*value)
                ),
            ));
        }
    }
    if let Node::Print(_) = n {
        d.push((
            0,
            "~p (stdout) is not available on-chain — emit an event instead".into(),
        ));
    }
    if let Node::Is {
        type_arg: Some(t), ..
    } = n
    {
        if t == "decimal" {
            dec = true;
        }
    }
    if let Node::Call { callee, .. } = n {
        if let Some(r) = root_of(callee) {
            if IMPURE_ROOTS.contains(&r) {
                d.push((0, format!("`{r} is a non-deterministic (off-chain-only) stdlib and cannot run on-chain")));
            }
        }
    }
    if let Node::Member { obj, .. } | Node::MemberExpr { obj, .. } = n {
        if let Node::Ref { name, .. } = obj.as_ref() {
            if IMPURE_ROOTS.contains(&name.as_str()) {
                d.push((0, format!("`{name} is a non-deterministic (off-chain-only) stdlib and cannot run on-chain")));
            }
        }
    }
    for k in n.walk_kids(true) {
        scan_expr(k, dec, d);
    }
}

fn scan_stmts(nodes: &[Node], d: &mut Vec<Diag>) {
    for s in nodes {
        scan_stmt(s, d);
    }
}
fn scan_stmt(s: &Node, d: &mut Vec<Diag>) {
    match s {
        Node::Assign {
            name,
            decl_type,
            line,
            value,
        } => {
            if decl_type.as_deref() == Some("number") {
                d.push((
                    *line,
                    format!("`{name} ~number (float) is non-deterministic on-chain — use a checked integer or ~decimal"),
                ));
            }
            scan_expr(value, decl_type.as_deref() == Some("decimal"), d);
        }
        Node::Block(b) => scan_stmts(b, d),
        Node::CountedFor {
            start, end, body, ..
        } => {
            scan_expr(start, false, d);
            scan_expr(end, false, d);
            scan_stmts(block_body(body), d);
        }
        Node::ForIn { coll, body, .. } => {
            scan_expr(coll, false, d);
            scan_stmt(body, d);
        }
        _ => scan_expr(s, false, d),
    }
}

/// `checkDeterminism(src)`: the non-deterministic constructs inside `~contract` bodies.
pub fn check_determinism(src: &str) -> Result<Vec<Diag>, String> {
    let ast = parse(src)?;
    let mut d = Vec::new();
    for n in &ast {
        let Node::Contract(c) = n else { continue };
        for f in &c.fields {
            if f.ty.as_deref() == Some("number") {
                d.push((
                    0,
                    format!(
                        "state field `{} ~number (float) is non-deterministic on-chain",
                        f.name
                    ),
                ));
            }
            if let Some(init) = &f.init {
                scan_expr(init, f.ty.as_deref() == Some("decimal"), &mut d);
            }
        }
        for m in &c.methods {
            for p in &m.params {
                if p.ty.as_deref() == Some("number") {
                    d.push((
                        0,
                        format!(
                            "param `{} ~number (float) is non-deterministic on-chain",
                            p.name
                        ),
                    ));
                }
            }
            scan_stmts(block_body(&m.body), &mut d);
        }
        for h in &c.hooks {
            scan_stmts(block_body(&h.2), &mut d);
        }
    }
    Ok(d)
}

/// `assertDeterministic(src, backend)`.
pub fn assert_deterministic(src: &str, backend: Option<&str>) -> Result<(), String> {
    let d = check_determinism(src)?;
    if d.is_empty() {
        return Ok(());
    }
    let lines: Vec<String> = d
        .iter()
        .map(|(l, m)| {
            if *l != 0 {
                format!("  line {l}: {m}")
            } else {
                format!("  {m}")
            }
        })
        .collect();
    Err(format!(
        "{} refused — non-deterministic on-chain code:\n{}",
        backend.unwrap_or("compile"),
        lines.join("\n")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn js_numbers() {
        for (x, s) in [
            (1.5, "1.5"),
            (0.1, "0.1"),
            (1e21, "1e+21"),
            (1e-7, "1e-7"),
            (123.0, "123"),
            (1.2345e-7, "1.2345e-7"),
            (0.000001, "0.000001"),
            (123456789012345680000.0, "123456789012345680000"),
            (2.5e300, "2.5e+300"),
        ] {
            assert_eq!(js_num_str(x), s);
        }
        assert_eq!(parse_float_token("1.2.3"), 1.2);
        assert_eq!(parse_float_token("12."), 12.0);
    }
}
