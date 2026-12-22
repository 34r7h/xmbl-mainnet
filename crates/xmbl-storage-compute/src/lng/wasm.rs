//! The LNG → WASM (XCL) backend: a byte-identical port of `packages/lng/src/compile-wasm.js`.
//!
//! Values are unsigned 256-bit integers held as 32 little-endian bytes (4 × i64 limbs) in linear memory;
//! the full ALU is emitted WASM; overflow, underflow and ÷0 trap. The default module imports nothing and
//! declares a bounded memory, so it clears the deny-by-default compute runtime. `host_state`, `compose`,
//! `crypto` and `utxo` opt into the Verkle state ABI, the composition primitives, the signature verifiers
//! and the UTXO value ABI, in that fixed import order.
use super::{
    assert_deterministic, block_body, int_width, is_proto_key, js_num_str, parse, Method, Node,
};
use std::collections::{HashMap, HashSet};

/// The opt-in host ABIs, `compile(src, { hostState, compose, crypto, utxo })`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CompileOpts {
    pub host_state: bool,
    pub compose: bool,
    pub crypto: bool,
    pub utxo: bool,
}

const I32: u8 = 0x7f;
const I64: u8 = 0x7e;
const UNREACHABLE: u8 = 0x00;
const BLOCK: u8 = 0x02;
const LOOP: u8 = 0x03;
const IF: u8 = 0x04;
const ELSE: u8 = 0x05;
const END: u8 = 0x0b;
const BR: u8 = 0x0c;
const BR_IF: u8 = 0x0d;
const RET: u8 = 0x0f;
const CALL: u8 = 0x10;
const DROP: u8 = 0x1a;
const LGET: u8 = 0x20;
const LSET: u8 = 0x21;
const GGET: u8 = 0x23;
const GSET: u8 = 0x24;
const I32LOAD: u8 = 0x28;
const I64LOAD: u8 = 0x29;
const I64STORE: u8 = 0x37;
const I32CONST: u8 = 0x41;
const I64CONST: u8 = 0x42;
const I32EQZ: u8 = 0x45;
const I32NE: u8 = 0x47;
const I32LTS: u8 = 0x48;
const I32GTS: u8 = 0x4a;
const I32LES: u8 = 0x4c;
const I32GES: u8 = 0x4e;
const I64EQZ: u8 = 0x50;
const I64EQ: u8 = 0x51;
const I64NE: u8 = 0x52;
const I64LTU: u8 = 0x54;
const I32ADD: u8 = 0x6a;
const I32SUB: u8 = 0x6b;
const I32MUL: u8 = 0x6c;
const I32AND: u8 = 0x71;
const I32OR: u8 = 0x72;
const I64ADD: u8 = 0x7c;
const I64SUB: u8 = 0x7d;
const I64MUL: u8 = 0x7e;
const I64AND: u8 = 0x83;
const I64OR: u8 = 0x84;
const I64XOR: u8 = 0x85;
const I64SHL: u8 = 0x86;
const I64SHRU: u8 = 0x88;
const I64EXTENDI32U: u8 = 0xad;
const I32WRAPI64: u8 = 0xa7;

const SLOT: u32 = 32;
const SCRATCH_BASE: u32 = 16;
const LIT_BASE: u32 = SCRATCH_BASE + 128;

fn uleb(mut n: u64) -> Vec<u8> {
    let mut b = Vec::new();
    loop {
        let mut x = (n & 0x7f) as u8;
        n >>= 7;
        if n != 0 {
            x |= 0x80;
        }
        b.push(x);
        if n == 0 {
            return b;
        }
    }
}
fn sleb(mut n: i64) -> Vec<u8> {
    let mut b = Vec::new();
    loop {
        let mut byte = (n & 0x7f) as u8;
        n >>= 7;
        let done = (n == 0 && byte & 0x40 == 0) || (n == -1 && byte & 0x40 != 0);
        if !done {
            byte |= 0x80;
        }
        b.push(byte);
        if done {
            return b;
        }
    }
}
fn vec_of(items: &[Vec<u8>]) -> Vec<u8> {
    let mut v = uleb(items.len() as u64);
    for i in items {
        v.extend_from_slice(i);
    }
    v
}
fn section(id: u8, payload: Vec<u8>) -> Vec<u8> {
    let mut v = vec![id];
    v.extend(uleb(payload.len() as u64));
    v.extend(payload);
    v
}
fn nm(s: &str) -> Vec<u8> {
    let mut v = uleb(s.len() as u64);
    v.extend_from_slice(s.as_bytes());
    v
}

/// Chained emission onto a code buffer.
trait W {
    fn o(&mut self, b: &[u8]) -> &mut Self;
    fn u(&mut self, n: u32) -> &mut Self;
    fn s(&mut self, n: i64) -> &mut Self;
    fn m64(&mut self, off: u32) -> &mut Self;
    fn m32(&mut self, off: u32) -> &mut Self;
}
impl W for Vec<u8> {
    fn o(&mut self, b: &[u8]) -> &mut Self {
        self.extend_from_slice(b);
        self
    }
    fn u(&mut self, n: u32) -> &mut Self {
        self.extend(uleb(n as u64));
        self
    }
    fn s(&mut self, n: i64) -> &mut Self {
        self.extend(sleb(n));
        self
    }
    fn m64(&mut self, off: u32) -> &mut Self {
        self.push(0x03);
        self.u(off)
    }
    fn m32(&mut self, off: u32) -> &mut Self {
        self.push(0x02);
        self.u(off)
    }
}

/// A literal's pool key: the exact integer's little-endian magnitude bytes, trailing zeros trimmed (0 is
/// empty). The reference keys its pool by BigInt, so a value ≥ 2^256 is its own entry; only its low 32 bytes
/// are ever written.
type LitKey = Vec<u8>;

fn f64_key(v: f64) -> Result<LitKey, String> {
    if !(v.is_finite() && v.fract() == 0.0) {
        return Err(format!(
            "The number {} cannot be converted to a BigInt because it is not an integer",
            js_num_str(v)
        ));
    }
    let v = v.abs(); // lexed numbers are never negative; -0 is 0
    if v == 0.0 {
        return Ok(vec![]);
    }
    let bits = v.to_bits();
    let exp = ((bits >> 52) & 0x7ff) as i32;
    let mant = (bits & ((1u64 << 52) - 1)) | (1u64 << 52);
    let e = exp - 1075;
    let mut out: Vec<u8>;
    if e < 0 {
        out = (mant >> (-e) as u32).to_le_bytes().to_vec();
    } else {
        let (bytes, bitsh) = ((e / 8) as usize, (e % 8) as u32);
        let wide = (mant as u128) << bitsh;
        out = vec![0u8; bytes];
        out.extend_from_slice(&wide.to_le_bytes());
    }
    while out.last() == Some(&0) {
        out.pop();
    }
    Ok(out)
}
fn small_key(n: u8) -> LitKey {
    if n == 0 {
        vec![]
    } else {
        vec![n]
    }
}

struct Lits {
    base: u32,
    map: HashMap<LitKey, u32>,
    order: Vec<LitKey>,
}
impl Lits {
    fn lit(&mut self, k: LitKey) -> u32 {
        if let Some(a) = self.map.get(&k) {
            return *a;
        }
        let a = self.base + self.order.len() as u32 * SLOT;
        self.map.insert(k.clone(), a);
        self.order.push(k);
        a
    }
}

struct Blobs {
    map: HashMap<String, (u32, u32)>,
    bytes: Vec<u8>,
    frozen: bool,
}
impl Blobs {
    fn blob(&mut self, key: &str) -> Result<(u32, u32), String> {
        if let Some(b) = self.map.get(key) {
            return Ok(*b);
        }
        if self.frozen {
            return Err(format!(
                "WASM backend: internal — ~bytes literal '{key}' was not gathered before layout"
            ));
        }
        let b = literal_bytes(key)?;
        let e = (LIT_BASE + self.bytes.len() as u32, b.len() as u32);
        self.map.insert(key.to_string(), e);
        self.bytes.extend(b);
        Ok(e)
    }
}

fn literal_bytes(s: &str) -> Result<Vec<u8>, String> {
    if let Some(h) = s.strip_prefix("0x") {
        if h.bytes().all(|c| c.is_ascii_hexdigit()) {
            if h.len() % 2 != 0 {
                return Err(format!(
                    "WASM backend: ~bytes literal '{s}' has an odd number of hex digits"
                ));
            }
            return Ok((0..h.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap_or(0))
                .collect());
        }
    }
    Ok(s.as_bytes().to_vec())
}

/// Preorder walk over the reference's gather keys.
fn gather(n: &Node, f: &mut dyn FnMut(&Node) -> Result<(), String>) -> Result<(), String> {
    f(n)?;
    for k in n.walk_kids(false) {
        gather(k, f)?;
    }
    Ok(())
}

// Helper function slots, in definition order.
const H_ALLOC: u32 = 0;
const H_ADD: u32 = 1;
const H_SUB: u32 = 2;
const H_CMP: u32 = 3;
const H_AND: u32 = 4;
const H_OR: u32 = 5;
const H_XOR: u32 = 6;
const H_NOT: u32 = 7;
const H_SHL: u32 = 8;
const H_SHR: u32 = 9;
const H_MUL: u32 = 10;
const H_DIV: u32 = 11;
const H_MOD: u32 = 12;
const H_ISZ: u32 = 13;
const H_RESET: u32 = 14;
const H_FIELD: u32 = 15;
const H_EVENTS: u32 = 16;
const H_FROMBOOL: u32 = 17;
const N_HELPERS: u32 = 18;

struct Types(Vec<Vec<u8>>);
impl Types {
    fn t(&mut self, p: &[u8], r: &[u8]) -> u32 {
        let mut t = vec![0x60];
        t.extend(uleb(p.len() as u64));
        t.extend_from_slice(p);
        t.extend(uleb(r.len() as u64));
        t.extend_from_slice(r);
        if let Some(i) = self.0.iter().position(|x| *x == t) {
            return i as u32;
        }
        self.0.push(t);
        (self.0.len() - 1) as u32
    }
}

struct Cx {
    imports: u32,
    slot: HashMap<String, u32>,
    field_base: u32,
    events_addr: u32,
    z: u32,
    one: u32,
    nfields: u32,
    host: Option<(Vec<u32>, Vec<u32>)>,
    compose: Option<(u32, u32)>,
    crypto: Option<(u32, u32)>,
    utxo: Option<[u32; 5]>,
    lits: Lits,
    blobs: Blobs,
}

struct Ml {
    params: HashMap<String, u32>,
    idx: HashMap<String, u32>,
    vt: u32,
    rt: u32,
    st: u32,
    sb: u32,
    sc: u32,
    bx: u32,
    bl: u32,
    bp: u32,
    bq: u32,
}
impl Ml {
    fn get(&self, name: &str) -> Result<u32, String> {
        self.params
            .get(name)
            .or_else(|| self.idx.get(name))
            .copied()
            .ok_or_else(undef)
    }
}
fn undef() -> String {
    "Cannot convert undefined to a BigInt".into()
}

fn as_block(x: &Node) -> &Node {
    match x {
        Node::AnonFn(b) => b,
        _ => x,
    }
}
fn is_return(s: &Node) -> bool {
    match s {
        Node::Return(_) => true,
        Node::ExprStmt(e) => matches!(e.as_ref(), Node::Return(_)),
        _ => false,
    }
}
fn xmbl_call_path(callee: &Node) -> Option<Vec<&str>> {
    let mut parts = Vec::new();
    let mut node = callee;
    while let Node::Member { obj, name } = node {
        parts.insert(0, name.as_str());
        node = obj;
    }
    match node {
        Node::Ref { name, .. } if name == "xmbl" => Some(parts),
        _ => None,
    }
}
fn block_value(b0: &Node) -> Result<&Node, String> {
    let b = as_block(b0);
    match block_body(b).last() {
        Some(Node::ExprStmt(e)) => Ok(e),
        Some(last @ Node::Error(_)) => Ok(last),
        _ => Err("WASM backend: value-ternary branch must end in an expression".into()),
    }
}

struct Locals<'s> {
    slot: &'s HashMap<String, u32>,
    params: &'s HashMap<String, u32>,
    idx: HashMap<String, u32>,
    types: Vec<u8>,
    next: u32,
}
impl Locals<'_> {
    fn declare(&mut self, name: &str) {
        if self.params.contains_key(name) || self.idx.contains_key(name) {
            return;
        }
        self.idx.insert(name.to_string(), self.next);
        self.next += 1;
        self.types.push(I32);
    }
    fn collect(&mut self, nodes: &[Node]) {
        for s in nodes {
            match s {
                Node::Assign { name, .. }
                    if !self.slot.contains_key(name) && !self.params.contains_key(name) =>
                {
                    self.declare(name)
                }
                Node::CountedFor { var_name, body, .. } => {
                    self.declare(var_name);
                    self.collect(block_body(body));
                }
                Node::Block(b) => self.collect(b),
                Node::ExprStmt(e) if matches!(e.as_ref(), Node::Ternary { .. }) => self.tern(e),
                _ => {}
            }
        }
    }
    fn tern(&mut self, t: &Node) {
        let Node::Ternary { then_b, else_b, .. } = t else {
            return;
        };
        for x in [Some(then_b), else_b.as_ref()].into_iter().flatten() {
            let x = as_block(x);
            match x {
                Node::Block(b) => self.collect(b),
                Node::Ternary { .. } => self.tern(x),
                _ => {}
            }
        }
    }
    fn fresh(&mut self, t: u8) -> u32 {
        let i = self.next;
        self.next += 1;
        self.types.push(t);
        i
    }
}

impl Cx {
    fn h(&self, k: u32) -> u32 {
        self.imports + k
    }
    fn field_addr(&self, name: &str) -> u32 {
        self.field_base + self.slot[name] * SLOT
    }

    fn compile_method(&mut self, m: &Method) -> Result<(Vec<u8>, Vec<u8>), String> {
        let mut params = HashMap::new();
        for (i, p) in m.params.iter().enumerate() {
            params.insert(p.name.clone(), i as u32);
        }
        let mut lc = Locals {
            slot: &self.slot,
            params: &params,
            idx: HashMap::new(),
            types: vec![],
            next: m.params.len() as u32,
        };
        lc.collect(block_body(&m.body));
        let vt = lc.fresh(I32);
        let (mut rt, mut st, mut sb, mut sc) = (0, 0, 0, 0);
        if self.compose.is_some() {
            rt = lc.fresh(I32);
            st = lc.fresh(I32);
            sb = lc.fresh(I32);
            sc = lc.fresh(I32);
        }
        let (mut bx, mut bl, mut bp, mut bq) = (0, 0, 0, 0);
        if self.utxo.is_some() {
            bx = lc.fresh(I32);
            bl = lc.fresh(I32);
            bp = lc.fresh(I32);
            bq = lc.fresh(I64);
        }
        let (idx, types) = (lc.idx, lc.types);
        let ml = Ml {
            params,
            idx,
            vt,
            rt,
            st,
            sb,
            sc,
            bx,
            bl,
            bp,
            bq,
        };
        let mut code = Vec::new();
        if let Some((kp, kl)) = &self.host {
            for i in 0..self.nfields as usize {
                code.o(&[I32CONST])
                    .s(kp[i] as i64)
                    .o(&[I32CONST])
                    .s(kl[i] as i64)
                    .o(&[I32CONST])
                    .s((self.field_base + i as u32 * SLOT) as i64)
                    .o(&[CALL])
                    .u(0)
                    .o(&[DROP]);
            }
        }
        let mut ret = false;
        for s in block_body(&m.body) {
            self.emit_stmt(s, &mut code, &ml)?;
            if is_return(s) {
                ret = true;
            }
        }
        if !ret {
            code.o(&[I32CONST]).s(self.z as i64);
        }
        code.push(END);
        Ok((types, code))
    }

    fn emit_stmt(&mut self, s: &Node, code: &mut Vec<u8>, m: &Ml) -> Result<(), String> {
        match s {
            Node::Assign { name, value, .. } => {
                if self.slot.contains_key(name) {
                    self.emit_p(Some(value), code, m)?;
                    code.o(&[LSET]).u(m.vt);
                    let addr = self.field_addr(name);
                    for k in 0..4 {
                        code.o(&[I32CONST])
                            .s(addr as i64)
                            .o(&[LGET])
                            .u(m.vt)
                            .o(&[I64LOAD])
                            .m64(k * 8);
                        code.o(&[I64STORE]).m64(k * 8);
                    }
                    if let Some((kp, kl)) = &self.host {
                        let f = self.slot[name] as usize;
                        code.o(&[I32CONST])
                            .s(kp[f] as i64)
                            .o(&[I32CONST])
                            .s(kl[f] as i64);
                        code.o(&[I32CONST])
                            .s(addr as i64)
                            .o(&[I32CONST])
                            .s(SLOT as i64)
                            .o(&[CALL])
                            .u(1)
                            .o(&[DROP]);
                    }
                } else {
                    self.emit_p(Some(value), code, m)?;
                    let i = m.get(name)?;
                    code.o(&[LSET]).u(i);
                }
            }
            Node::Return(v) => {
                self.emit_p(v.as_deref(), code, m)?;
                code.push(RET);
            }
            Node::ExprStmt(e) => self.emit_expr_stmt(e, code, m)?,
            Node::CountedFor {
                var_name,
                start,
                end,
                body,
            } => {
                let i = m.get(var_name)?;
                self.emit_p(Some(start), code, m)?;
                code.o(&[LSET])
                    .u(i)
                    .o(&[BLOCK, 0x40, LOOP, 0x40, LGET])
                    .u(i);
                self.emit_p(Some(end), code, m)?;
                code.o(&[CALL])
                    .u(self.h(H_CMP))
                    .o(&[I32CONST])
                    .s(0)
                    .o(&[I32GTS, BR_IF])
                    .u(1);
                for b in block_body(body) {
                    self.emit_stmt(b, code, m)?;
                }
                code.o(&[LGET])
                    .u(i)
                    .o(&[I32CONST])
                    .s(self.one as i64)
                    .o(&[CALL])
                    .u(self.h(H_ADD))
                    .o(&[LSET])
                    .u(i);
                code.o(&[BR]).u(0).o(&[END, END]);
            }
            Node::Block(b) => {
                for x in b {
                    self.emit_stmt(x, code, m)?;
                }
            }
            Node::Error(_) => code.push(UNREACHABLE),
            _ => return Err(format!("cannot compile statement: {}", s.kind())),
        }
        Ok(())
    }

    fn emit_expr_stmt(&mut self, e: &Node, code: &mut Vec<u8>, m: &Ml) -> Result<(), String> {
        match e {
            Node::Return(v) => {
                self.emit_p(v.as_deref(), code, m)?;
                code.push(RET);
            }
            Node::Ternary { .. } => self.emit_if(e, code, m)?,
            Node::Emit { .. } => {
                let ev = self.events_addr as i64;
                code.o(&[I32CONST])
                    .s(ev)
                    .o(&[I32CONST])
                    .s(ev)
                    .o(&[I64LOAD])
                    .m64(0);
                code.o(&[I64CONST, 1, I64ADD, I64STORE]).m64(0);
            }
            Node::Print(_) => {}
            _ => {
                self.emit_p(Some(e), code, m)?;
                code.push(DROP);
            }
        }
        Ok(())
    }

    fn emit_if(&mut self, t: &Node, code: &mut Vec<u8>, m: &Ml) -> Result<(), String> {
        let Node::Ternary {
            cond,
            then_b,
            else_b,
        } = t
        else {
            return Ok(());
        };
        self.emit_truth(Some(cond), code, m)?;
        code.o(&[IF, 0x40]);
        self.branch(then_b, code, m)?;
        if let Some(e0) = else_b {
            code.push(ELSE);
            let e = as_block(e0);
            if matches!(e, Node::Ternary { .. }) {
                self.emit_if(e, code, m)?;
            } else {
                self.branch(e, code, m)?;
            }
        }
        code.push(END);
        Ok(())
    }

    fn branch(&mut self, b0: &Node, code: &mut Vec<u8>, m: &Ml) -> Result<(), String> {
        match as_block(b0) {
            Node::Block(stmts) => {
                for s in stmts {
                    self.emit_stmt(s, code, m)?;
                }
                Ok(())
            }
            b => self.emit_expr_stmt(b, code, m),
        }
    }

    fn emit_truth(&mut self, n: Option<&Node>, code: &mut Vec<u8>, m: &Ml) -> Result<(), String> {
        self.emit_p(n, code, m)?;
        code.o(&[I32CONST])
            .s(self.z as i64)
            .o(&[CALL])
            .u(self.h(H_CMP));
        Ok(())
    }

    fn emit_p(&mut self, n: Option<&Node>, code: &mut Vec<u8>, m: &Ml) -> Result<(), String> {
        let Some(n) = n else {
            code.o(&[I32CONST]).s(self.z as i64);
            return Ok(());
        };
        match n {
            Node::Num { value, .. } => {
                let a = self.lits.lit(f64_key(*value)?);
                code.o(&[I32CONST]).s(a as i64);
            }
            Node::Bool(b) => {
                let a = self.lits.lit(small_key(*b as u8));
                code.o(&[I32CONST]).s(a as i64);
            }
            Node::Null => {
                code.o(&[I32CONST]).s(self.z as i64);
            }
            Node::Group(e) => self.emit_p(Some(e), code, m)?,
            Node::Ref { name, .. } => {
                if let Some(i) = m.params.get(name) {
                    code.o(&[LGET]).u(*i);
                } else if self.slot.contains_key(name) {
                    code.o(&[I32CONST]).s(self.field_addr(name) as i64);
                } else {
                    let i = m.get(name)?;
                    code.o(&[LGET]).u(i);
                }
            }
            Node::Unary { op, operand } => match op.as_str() {
                "-" => {
                    code.o(&[I32CONST]).s(self.z as i64);
                    self.emit_p(Some(operand), code, m)?;
                    code.o(&[CALL]).u(self.h(H_SUB));
                }
                "b~" => {
                    self.emit_p(Some(operand), code, m)?;
                    code.o(&[CALL]).u(self.h(H_NOT));
                }
                "!" => {
                    self.emit_truth(Some(operand), code, m)?;
                    code.o(&[I32EQZ, CALL]).u(self.h(H_FROMBOOL));
                }
                _ => return Err(format!("WASM backend: unary {op}")),
            },
            Node::Binary { op, left, right } => {
                let bincall = match op.as_str() {
                    "+" => Some(H_ADD),
                    "-" => Some(H_SUB),
                    "*" => Some(H_MUL),
                    "/" => Some(H_DIV),
                    "%" => Some(H_MOD),
                    "b&" => Some(H_AND),
                    "b|" => Some(H_OR),
                    "b^" => Some(H_XOR),
                    _ => None,
                };
                let cp: Option<&[u8]> = match op.as_str() {
                    "==" => Some(&[I32EQZ]),
                    "!==" => Some(&[I32CONST, 0, I32NE]),
                    ">" => Some(&[I32CONST, 0, I32GTS]),
                    "<" => Some(&[I32CONST, 0, I32LTS]),
                    "!>" => Some(&[I32CONST, 0, I32LES]),
                    "!<" => Some(&[I32CONST, 0, I32GES]),
                    _ => None,
                };
                if let Some(h) = bincall {
                    self.emit_p(Some(left), code, m)?;
                    self.emit_p(Some(right), code, m)?;
                    code.o(&[CALL]).u(self.h(h));
                } else if op == "b<" || op == "b>" {
                    self.emit_p(Some(left), code, m)?;
                    self.emit_p(Some(right), code, m)?;
                    code.o(&[I64LOAD]).m64(0);
                    code.o(&[CALL])
                        .u(self.h(if op == "b<" { H_SHL } else { H_SHR }));
                } else if let Some(cp) = cp {
                    self.emit_p(Some(left), code, m)?;
                    self.emit_p(Some(right), code, m)?;
                    code.o(&[CALL])
                        .u(self.h(H_CMP))
                        .o(cp)
                        .o(&[CALL])
                        .u(self.h(H_FROMBOOL));
                } else if op == "&" || op == "|" {
                    self.emit_truth(Some(left), code, m)?;
                    self.emit_truth(Some(right), code, m)?;
                    code.o(&[if op == "&" { I32AND } else { I32OR }, CALL])
                        .u(self.h(H_FROMBOOL));
                } else {
                    return Err(format!("WASM backend: operator {op}"));
                }
            }
            Node::Ternary {
                cond,
                then_b,
                else_b,
            } => {
                let is_blk = |x: &Node| matches!(x, Node::Block(_) | Node::AnonFn(_));
                self.emit_truth(Some(cond), code, m)?;
                code.o(&[IF, I32]);
                let t = if is_blk(then_b) {
                    block_value(then_b)?
                } else {
                    then_b
                };
                self.emit_p(Some(t), code, m)?;
                code.push(ELSE);
                match else_b {
                    Some(e) => {
                        let e = if is_blk(e) { block_value(e)? } else { e };
                        self.emit_p(Some(e), code, m)?;
                    }
                    None => {
                        let a = self.lits.lit(vec![]);
                        code.o(&[I32CONST]).s(a as i64);
                    }
                }
                code.push(END);
            }
            Node::Error(_) => code.push(UNREACHABLE),
            Node::Call { callee, args } => self.emit_call(callee, args, code, m)?,
            _ => {
                return Err(format!(
                    "WASM backend: cannot compile expression {}",
                    n.kind()
                ))
            }
        }
        Ok(())
    }

    fn emit_call(
        &mut self,
        callee: &Node,
        args: &[Node],
        code: &mut Vec<u8>,
        m: &Ml,
    ) -> Result<(), String> {
        let path = xmbl_call_path(callee);
        let p2 = path.as_ref().filter(|p| p.len() == 2).map(|p| (p[0], p[1]));
        if p2 == Some(("coord", "send")) {
            let Some((_, send)) = self.compose else {
                return Err(
                    "WASM backend: xmbl.coord.send requires compile(src, { compose: true })".into(),
                );
            };
            if args.len() < 2 {
                return Err("WASM backend: xmbl.coord.send(peer, arg, ...) takes a peer index and at least one message argument".into());
            }
            let vals = &args[1..];
            let count = vals.len() as u32;
            self.emit_p(Some(&args[0]), code, m)?;
            code.o(&[LSET]).u(m.st);
            code.o(&[CALL]).u(self.h(H_ALLOC)).o(&[LSET]).u(m.sb);
            for _ in 1..count {
                code.o(&[CALL]).u(self.h(H_ALLOC)).o(&[DROP]);
            }
            for (i, a) in vals.iter().enumerate() {
                self.emit_p(Some(a), code, m)?;
                code.o(&[LSET]).u(m.sc);
                for k in 0..4 {
                    code.o(&[LGET])
                        .u(m.sb)
                        .o(&[LGET])
                        .u(m.sc)
                        .o(&[I64LOAD])
                        .m64(k * 8);
                    code.o(&[I64STORE]).m64(i as u32 * SLOT + k * 8);
                }
            }
            code.o(&[LGET])
                .u(m.st)
                .o(&[LGET])
                .u(m.sb)
                .o(&[I32CONST])
                .s(count as i64)
                .o(&[CALL])
                .u(send);
            return Ok(());
        }
        if p2 == Some(("coord", "read")) {
            let Some((read, _)) = self.compose else {
                return Err(
                    "WASM backend: xmbl.coord.read requires compile(src, { compose: true })".into(),
                );
            };
            if args.len() != 2 {
                return Err(
                    "WASM backend: xmbl.coord.read(peer, field) takes exactly 2 arguments".into(),
                );
            }
            self.emit_p(Some(&args[0]), code, m)?;
            self.emit_p(Some(&args[1]), code, m)?;
            code.o(&[CALL])
                .u(self.h(H_ALLOC))
                .o(&[LSET])
                .u(m.rt)
                .o(&[LGET])
                .u(m.rt);
            code.o(&[CALL]).u(read).o(&[DROP, LGET]).u(m.rt);
            return Ok(());
        }
        if let Some((p0 @ ("mayo" | "cubic"), "verify")) = p2 {
            let Some((cubic, mayo)) = self.crypto else {
                return Err(format!(
                    "WASM backend: xmbl.{p0}.verify requires compile(src, {{ crypto: true }})"
                ));
            };
            if args.len() != 1 {
                return Err(format!("WASM backend: xmbl.{p0}.verify(msg) takes exactly one ~bytes argument on-chain — the signature and public key are chain-staged, not guest-supplied"));
            }
            self.emit_bytes(Some(&args[0]), code, m)?;
            code.o(&[CALL])
                .u(if p0 == "mayo" { mayo } else { cubic })
                .o(&[CALL])
                .u(self.h(H_FROMBOOL));
            return Ok(());
        }
        if let Some(("utxo", f)) = p2 {
            let Some([count_i, _, amount_i, spend_i, create_i]) = self.utxo else {
                return Err(format!(
                    "WASM backend: xmbl.utxo.{f} requires compile(src, {{ utxo: true }})"
                ));
            };
            match f {
                "count" => {
                    if !args.is_empty() {
                        return Err("WASM backend: xmbl.utxo.count() takes no arguments".into());
                    }
                    code.o(&[CALL]).u(count_i).o(&[I64EXTENDI32U]);
                    self.emit_i64_word(code, m, false);
                }
                "amount" | "spend" => {
                    if args.len() != 1 {
                        return Err(format!("WASM backend: xmbl.utxo.{f}(id) takes exactly one ~bytes argument"));
                    }
                    self.emit_bytes(Some(&args[0]), code, m)?;
                    code.o(&[CALL]).u(if f == "spend" { spend_i } else { amount_i });
                    self.emit_i64_word(code, m, true);
                }
                "create" => {
                    if args.len() != 2 {
                        return Err("WASM backend: xmbl.utxo.create(to, amount) takes a ~bytes recipient and an amount".into());
                    }
                    self.emit_bytes(Some(&args[0]), code, m)?;
                    self.emit_p(Some(&args[1]), code, m)?;
                    code.o(&[I64LOAD]).m64(0).o(&[CALL]).u(create_i);
                    self.emit_i64_word(code, m, true);
                }
                "input_id" => return Err("WASM backend: xmbl.utxo.input_id(i) is a ~bytes value — pass it straight to the host call that consumes it (xmbl.utxo.spend / amount / create, xmbl.mayo.verify, xmbl.cubic.verify), it has no 256-bit word form".into()),
                _ => return Err(format!("WASM backend: unsupported call xmbl.utxo.{f}")),
            }
            return Ok(());
        }
        Err(match path {
            Some(p) => format!("WASM backend: unsupported call xmbl.{}", p.join(".")),
            None => format!("WASM backend: unsupported call {}", callee.kind()),
        })
    }

    fn emit_bytes(&mut self, n: Option<&Node>, code: &mut Vec<u8>, m: &Ml) -> Result<(), String> {
        if let Some(Node::Str(s)) = n {
            let (ptr, len) = self.blobs.blob(s)?;
            code.o(&[I32CONST])
                .s(ptr as i64)
                .o(&[I32CONST])
                .s(len as i64);
            return Ok(());
        }
        if let Some(Node::Call { callee, args }) = n {
            let path = xmbl_call_path(callee);
            if path.as_deref() == Some(&["utxo", "input_id"][..]) {
                let Some([_, input_id, _, _, _]) = self.utxo else {
                    return Err(
                        "WASM backend: xmbl.utxo.input_id requires compile(src, { utxo: true })"
                            .into(),
                    );
                };
                if args.len() != 1 {
                    return Err(
                        "WASM backend: xmbl.utxo.input_id(i) takes exactly one argument".into(),
                    );
                }
                code.o(&[CALL]).u(self.h(H_ALLOC)).o(&[LSET]).u(m.bx);
                for _ in 1..8 {
                    code.o(&[CALL]).u(self.h(H_ALLOC)).o(&[DROP]);
                }
                self.emit_p(Some(&args[0]), code, m)?;
                code.o(&[I32LOAD])
                    .m32(0)
                    .o(&[LGET])
                    .u(m.bx)
                    .o(&[CALL])
                    .u(input_id)
                    .o(&[LSET])
                    .u(m.bl);
                code.o(&[LGET]).u(m.bl).o(&[I32CONST]).s(0).o(&[
                    I32LTS,
                    IF,
                    0x40,
                    UNREACHABLE,
                    END,
                ]);
                code.o(&[LGET]).u(m.bx).o(&[LGET]).u(m.bl);
                return Ok(());
            }
        }
        Err(format!(
            "WASM backend: a ~bytes argument must be a literal or xmbl.utxo.input_id(i), got {}",
            n.map(|x| x.kind()).unwrap_or("nothing")
        ))
    }

    fn emit_i64_word(&mut self, code: &mut Vec<u8>, m: &Ml, trap: bool) {
        code.o(&[LSET]).u(m.bq);
        if trap {
            code.o(&[LGET])
                .u(m.bq)
                .o(&[I64CONST])
                .s(-1)
                .o(&[I64EQ, IF, 0x40, UNREACHABLE, END]);
        }
        code.o(&[CALL]).u(self.h(H_ALLOC)).o(&[LSET]).u(m.bp);
        code.o(&[LGET])
            .u(m.bp)
            .o(&[LGET])
            .u(m.bq)
            .o(&[I64STORE])
            .m64(0);
        for k in 1..4 {
            code.o(&[LGET])
                .u(m.bp)
                .o(&[I64CONST])
                .s(0)
                .o(&[I64STORE])
                .m64(k * 8);
        }
        code.o(&[LGET]).u(m.bp);
    }
}

// ===== helper bodies (a = local 0, b = local 1); `h` maps a helper slot to its function index =====
fn add_sub(is_add: bool, h: &dyn Fn(u32) -> u32) -> Vec<u8> {
    let mut co = Vec::new();
    co.o(&[CALL])
        .u(h(H_ALLOC))
        .o(&[LSET, 2, I64CONST, 0, LSET, 3]);
    for i in 0..4u32 {
        co.o(&[LGET, 0, I64LOAD])
            .m64(i * 8)
            .o(&[LSET, 4, LGET, 1, I64LOAD])
            .m64(i * 8)
            .o(&[LSET, 5]);
        if is_add {
            co.o(&[
                LGET, 4, LGET, 5, I64ADD, LSET, 6, LGET, 6, LGET, 3, I64ADD, LSET, 7,
            ]);
            co.o(&[LGET, 2, LGET, 7, I64STORE]).m64(i * 8);
            co.o(&[
                LGET,
                6,
                LGET,
                4,
                I64LTU,
                LGET,
                7,
                LGET,
                6,
                I64LTU,
                I32OR,
                I64EXTENDI32U,
                LSET,
                3,
            ]);
        } else {
            co.o(&[
                LGET, 4, LGET, 5, I64SUB, LSET, 6, LGET, 6, LGET, 3, I64SUB, LSET, 7,
            ]);
            co.o(&[LGET, 2, LGET, 7, I64STORE]).m64(i * 8);
            co.o(&[
                LGET,
                4,
                LGET,
                5,
                I64LTU,
                LGET,
                6,
                LGET,
                3,
                I64LTU,
                I32OR,
                I64EXTENDI32U,
                LSET,
                3,
            ]);
        }
    }
    co.o(&[
        LGET,
        3,
        I64EQZ,
        I32EQZ,
        IF,
        0x40,
        UNREACHABLE,
        END,
        LGET,
        2,
        END,
    ]);
    co
}
fn cmp_body() -> Vec<u8> {
    let mut co = Vec::new();
    for i in (0..4u32).rev() {
        co.o(&[LGET, 0, I64LOAD])
            .m64(i * 8)
            .o(&[LGET, 1, I64LOAD])
            .m64(i * 8)
            .o(&[I64NE, IF, 0x40]);
        co.o(&[LGET, 0, I64LOAD])
            .m64(i * 8)
            .o(&[LGET, 1, I64LOAD])
            .m64(i * 8)
            .o(&[I64LTU, IF, I32, I32CONST]);
        co.s(-1).o(&[ELSE, I32CONST]).s(1).o(&[END, RET, END]);
    }
    co.o(&[I32CONST, 0, END]);
    co
}
fn bit_body(op: u8, h: &dyn Fn(u32) -> u32) -> Vec<u8> {
    let mut co = Vec::new();
    co.o(&[CALL]).u(h(H_ALLOC)).o(&[LSET, 2]);
    for i in 0..4u32 {
        co.o(&[LGET, 2, LGET, 0, I64LOAD])
            .m64(i * 8)
            .o(&[LGET, 1, I64LOAD])
            .m64(i * 8)
            .o(&[op, I64STORE])
            .m64(i * 8);
    }
    co.o(&[LGET, 2, END]);
    co
}
fn not_body(h: &dyn Fn(u32) -> u32) -> Vec<u8> {
    let mut co = Vec::new();
    co.o(&[CALL]).u(h(H_ALLOC)).o(&[LSET, 1]);
    for i in 0..4u32 {
        co.o(&[LGET, 1, LGET, 0, I64LOAD])
            .m64(i * 8)
            .o(&[I64CONST])
            .s(-1)
            .o(&[I64XOR, I64STORE])
            .m64(i * 8);
    }
    co.o(&[LGET, 1, END]);
    co
}
fn shift_body(left: bool, h: &dyn Fn(u32) -> u32) -> Vec<u8> {
    let mut co = Vec::new();
    co.o(&[CALL]).u(h(H_ALLOC)).o(&[LSET, 2]);
    for i in 0..4u32 {
        co.o(&[LGET, 2, LGET, 0, I64LOAD])
            .m64(i * 8)
            .o(&[I64STORE])
            .m64(i * 8);
    }
    co.o(&[BLOCK, 0x40, LOOP, 0x40, LGET, 1, I64EQZ, BR_IF])
        .u(1);
    if left {
        for i in (1..=3u32).rev() {
            co.o(&[LGET, 2, LGET, 2, I64LOAD])
                .m64(i * 8)
                .o(&[I64CONST, 1, I64SHL, LGET, 2, I64LOAD])
                .m64((i - 1) * 8);
            co.o(&[I64CONST, 63, I64SHRU, I64OR, I64STORE]).m64(i * 8);
        }
        co.o(&[LGET, 2, LGET, 2, I64LOAD])
            .m64(0)
            .o(&[I64CONST, 1, I64SHL, I64STORE])
            .m64(0);
    } else {
        for i in 0..=2u32 {
            co.o(&[LGET, 2, LGET, 2, I64LOAD])
                .m64(i * 8)
                .o(&[I64CONST, 1, I64SHRU, LGET, 2, I64LOAD])
                .m64((i + 1) * 8);
            co.o(&[I64CONST, 63, I64SHL, I64OR, I64STORE]).m64(i * 8);
        }
        co.o(&[LGET, 2, LGET, 2, I64LOAD])
            .m64(24)
            .o(&[I64CONST, 1, I64SHRU, I64STORE])
            .m64(24);
    }
    co.o(&[LGET, 1, I64CONST, 1, I64SUB, LSET, 1, BR])
        .u(0)
        .o(&[END, END, LGET, 2, END]);
    co
}
fn mul_body(h: &dyn Fn(u32) -> u32) -> Vec<u8> {
    const MASK32: i64 = 0xffff_ffff;
    let acc = |k: u32| (SCRATCH_BASE + k * 8) as i64;
    let mut co = Vec::new();
    co.o(&[CALL]).u(h(H_ALLOC)).o(&[LSET, 2]);
    for k in 0..16 {
        co.o(&[I32CONST])
            .s(acc(k))
            .o(&[I64CONST, 0, I64STORE])
            .m64(0);
    }
    for i in 0..8u32 {
        co.o(&[I64CONST, 0, LSET, 3]);
        for j in 0..8u32 {
            co.o(&[LGET, 0, I32LOAD])
                .m32(i * 4)
                .o(&[I64EXTENDI32U, LGET, 1, I32LOAD])
                .m32(j * 4);
            co.o(&[I64EXTENDI32U, I64MUL]);
            co.o(&[I32CONST])
                .s(acc(i + j))
                .o(&[I64LOAD])
                .m64(0)
                .o(&[I64ADD, LGET, 3, I64ADD, LSET, 4]);
            co.o(&[I32CONST])
                .s(acc(i + j))
                .o(&[LGET, 4, I64CONST])
                .s(MASK32)
                .o(&[I64AND, I64STORE])
                .m64(0);
            co.o(&[LGET, 4, I64CONST, 32, I64SHRU, LSET, 3]);
        }
        co.o(&[I32CONST])
            .s(acc(i + 8))
            .o(&[I32CONST])
            .s(acc(i + 8))
            .o(&[I64LOAD])
            .m64(0);
        co.o(&[LGET, 3, I64ADD, I64STORE]).m64(0);
    }
    co.o(&[I64CONST, 0, LSET, 3]);
    for k in 0..16 {
        co.o(&[I32CONST])
            .s(acc(k))
            .o(&[I64LOAD])
            .m64(0)
            .o(&[LGET, 3, I64ADD, LSET, 4]);
        co.o(&[I32CONST])
            .s(acc(k))
            .o(&[LGET, 4, I64CONST])
            .s(MASK32)
            .o(&[I64AND, I64STORE])
            .m64(0);
        co.o(&[LGET, 4, I64CONST, 32, I64SHRU, LSET, 3]);
    }
    for k in 8..16 {
        co.o(&[I32CONST]).s(acc(k)).o(&[I64LOAD]).m64(0).o(&[
            I64EQZ,
            I32EQZ,
            IF,
            0x40,
            UNREACHABLE,
            END,
        ]);
    }
    for k in 0..4u32 {
        co.o(&[LGET, 2, I32CONST])
            .s(acc(2 * k))
            .o(&[I64LOAD])
            .m64(0)
            .o(&[I32CONST])
            .s(acc(2 * k + 1));
        co.o(&[I64LOAD])
            .m64(0)
            .o(&[I64CONST, 32, I64SHL, I64OR, I64STORE])
            .m64(k * 8);
    }
    co.o(&[LGET, 2, END]);
    co
}
fn div_body(h: &dyn Fn(u32) -> u32, one: u32, z: u32) -> Vec<u8> {
    let (one, z) = (one as i64, z as i64);
    let mut co = Vec::new();
    co.o(&[LGET, 1, CALL])
        .u(h(H_ISZ))
        .o(&[IF, 0x40, UNREACHABLE, END]);
    co.o(&[I32CONST]).s(z).o(&[LSET, 2]);
    co.o(&[I32CONST]).s(z).o(&[LSET, 3]);
    co.o(&[I32CONST]).s(255).o(&[LSET, 4]);
    co.o(&[BLOCK, 0x40, LOOP, 0x40]);
    co.o(&[LGET, 4, I32CONST]).s(0).o(&[I32LTS, BR_IF]).u(1);
    co.o(&[LGET, 3, I64CONST, 1, CALL])
        .u(h(H_SHL))
        .o(&[LSET, 3]);
    co.o(&[LGET, 0, LGET, 4, I64EXTENDI32U, CALL])
        .u(h(H_SHR))
        .o(&[I32CONST])
        .s(one)
        .o(&[CALL])
        .u(h(H_AND));
    co.o(&[CALL]).u(h(H_ISZ)).o(&[I32EQZ, IF, 0x40]);
    co.o(&[LGET, 3, I32CONST])
        .s(one)
        .o(&[CALL])
        .u(h(H_OR))
        .o(&[LSET, 3, END]);
    co.o(&[LGET, 3, LGET, 1, CALL])
        .u(h(H_CMP))
        .o(&[I32CONST])
        .s(0)
        .o(&[I32GES, IF, 0x40]);
    co.o(&[LGET, 3, LGET, 1, CALL]).u(h(H_SUB)).o(&[LSET, 3]);
    co.o(&[LGET, 2, I32CONST])
        .s(one)
        .o(&[LGET, 4, I64EXTENDI32U, CALL])
        .u(h(H_SHL));
    co.o(&[CALL]).u(h(H_OR)).o(&[LSET, 2, END]);
    co.o(&[LGET, 4, I32CONST])
        .s(1)
        .o(&[I32SUB, LSET, 4, BR])
        .u(0)
        .o(&[END, END]);
    co.o(&[LGET, 2, END]);
    co
}
fn mod_body(h: &dyn Fn(u32) -> u32) -> Vec<u8> {
    let mut co = Vec::new();
    co.o(&[LGET, 0, LGET, 0, LGET, 1, CALL])
        .u(h(H_DIV))
        .o(&[LGET, 1, CALL])
        .u(h(H_MUL))
        .o(&[CALL])
        .u(h(H_SUB));
    co.push(END);
    co
}
fn isz_body() -> Vec<u8> {
    let mut co = Vec::new();
    co.o(&[LGET, 0, I64LOAD])
        .m64(0)
        .o(&[LGET, 0, I64LOAD])
        .m64(8)
        .o(&[I64OR, LGET, 0, I64LOAD])
        .m64(16);
    co.o(&[I64OR, LGET, 0, I64LOAD])
        .m64(24)
        .o(&[I64OR, I64EQZ, END]);
    co
}
fn group_locals(t: &[u8]) -> Vec<Vec<u8>> {
    let mut g = Vec::new();
    let Some(&first) = t.first() else { return g };
    let (mut cur, mut n) = (first, 0u64);
    for &x in t {
        if x == cur {
            n += 1;
        } else {
            let mut e = uleb(n);
            e.push(cur);
            g.push(e);
            cur = x;
            n = 1;
        }
    }
    let mut e = uleb(n);
    e.push(cur);
    g.push(e);
    g
}

/// `compile(src, opts)`: LNG source → a WASM module, byte-identical to the reference compiler's.
pub fn compile(src: &str, opts: &CompileOpts) -> Result<Vec<u8>, String> {
    assert_deterministic(src, Some("WASM compile"))?;
    let ast = parse(src)?;
    let c = ast
        .iter()
        .find_map(|n| match n {
            Node::Contract(c) => Some(c.as_ref()),
            _ => None,
        })
        .ok_or("no ~contract found to compile")?;

    let compose_base = if opts.host_state { 2 } else { 0 };
    let crypto_base = compose_base + if opts.compose { 2 } else { 0 };
    let utxo_base = crypto_base + if opts.crypto { 2 } else { 0 };
    let imports = utxo_base + if opts.utxo { 5 } else { 0 };

    let bad = |t: &Option<String>, w: String| -> Result<(), String> {
        let Some(t) = t.as_deref() else { return Ok(()) };
        if let Some((true, _)) = int_width(t) {
            return Err(format!(
                "WASM backend is unsigned-only: signed ~{t} {w} unsupported (use the EVM backend)"
            ));
        }
        if t == "decimal" {
            return Err(format!(
                "WASM backend does not support ~decimal {w} (use the EVM backend)"
            ));
        }
        if t == "bytes" {
            return Err(format!("WASM backend: ~bytes {w} has nowhere to carry its length — a committed field and a call argument are both 32-byte words. Pass a ~bytes LITERAL or xmbl.utxo.input_id(i) directly to the host call that consumes it (the interpreter and EVM backend carry ~bytes fields/params)."));
        }
        Ok(())
    };
    for f in &c.fields {
        bad(&f.ty, format!("field `{}", f.name))?;
    }
    for mth in &c.methods {
        for p in &mth.params {
            bad(&p.ty, format!("param `{}", p.name))?;
        }
    }

    let mut slot = HashMap::new();
    for (i, f) in c.fields.iter().enumerate() {
        slot.insert(f.name.clone(), i as u32);
    }

    let mut blobs = Blobs {
        map: HashMap::new(),
        bytes: vec![],
        frozen: false,
    };
    for mth in &c.methods {
        for s in block_body(&mth.body) {
            gather(s, &mut |n| {
                if let Node::Str(v) = n {
                    blobs.blob(v)?;
                }
                Ok(())
            })?;
        }
    }
    let blob_size = (blobs.bytes.len() as u32).div_ceil(SLOT) * SLOT;
    let pool_base = LIT_BASE + blob_size;
    blobs.frozen = true;

    let mut lits = Lits {
        base: pool_base,
        map: HashMap::new(),
        order: vec![],
    };
    let z = lits.lit(vec![]);
    let one = lits.lit(vec![1]);
    lits.lit(vec![0xff; 32]);
    for mth in &c.methods {
        for s in block_body(&mth.body) {
            gather(s, &mut |n| {
                match n {
                    Node::Num { value, .. } => {
                        if !(value.is_finite() && value.fract() == 0.0) {
                            return Err(
                                "WASM backend: non-integer literal (decimal is EVM-backend only)"
                                    .into(),
                            );
                        }
                        lits.lit(f64_key(*value)?);
                    }
                    Node::Bool(b) => {
                        lits.lit(small_key(*b as u8));
                    }
                    _ => {}
                }
                Ok(())
            })?;
        }
    }

    let keys_base = pool_base + lits.order.len() as u32 * SLOT;
    let (mut key_ptr, mut key_len, mut key_bytes) = (vec![], vec![], vec![]);
    if opts.host_state {
        let mut off = keys_base;
        for f in &c.fields {
            let kb = f.name.as_bytes();
            key_ptr.push(off);
            key_len.push(kb.len() as u32);
            key_bytes.extend_from_slice(kb);
            off += kb.len() as u32;
        }
    }
    let keys_size = if opts.host_state {
        (key_bytes.len() as u32).div_ceil(SLOT) * SLOT
    } else {
        0
    };
    let field_base = keys_base + keys_size;
    let events_addr = field_base + c.fields.len() as u32 * SLOT;
    let heap_base = events_addr + 8;

    let mut types = Types(vec![]);
    let t_v_i32 = types.t(&[], &[I32]);
    let t_v = types.t(&[], &[]);
    let t_1 = types.t(&[I32], &[I32]);
    let t_2 = types.t(&[I32, I32], &[I32]);
    let t_2n = types.t(&[I32, I64], &[I32]);

    let h = |k: u32| imports + k;
    let entry0 = imports + N_HELPERS;
    let mut defined: Vec<(u32, Vec<u8>, Vec<u8>)> = Vec::new();
    let i64x5 = [I32, I64, I64, I64, I64, I64];
    let mut alloc = Vec::new();
    alloc
        .o(&[GGET])
        .u(0)
        .o(&[GGET])
        .u(0)
        .o(&[I32CONST])
        .s(SLOT as i64)
        .o(&[I32ADD, GSET])
        .u(0)
        .o(&[END]);
    defined.push((t_v_i32, vec![], alloc));
    defined.push((t_2, i64x5.to_vec(), add_sub(true, &h)));
    defined.push((t_2, i64x5.to_vec(), add_sub(false, &h)));
    defined.push((t_2, vec![], cmp_body()));
    defined.push((t_2, vec![I32], bit_body(I64AND, &h)));
    defined.push((t_2, vec![I32], bit_body(I64OR, &h)));
    defined.push((t_2, vec![I32], bit_body(I64XOR, &h)));
    defined.push((t_1, vec![I32], not_body(&h)));
    defined.push((t_2n, vec![I32], shift_body(true, &h)));
    defined.push((t_2n, vec![I32], shift_body(false, &h)));
    defined.push((t_2, vec![I32, I64, I64], mul_body(&h)));
    defined.push((t_2, vec![I32, I32, I32], div_body(&h, one, z)));
    defined.push((t_2, vec![], mod_body(&h)));
    defined.push((t_1, vec![], isz_body()));
    let mut reset = Vec::new();
    reset
        .o(&[I32CONST])
        .s(heap_base as i64)
        .o(&[GSET])
        .u(0)
        .o(&[END]);
    defined.push((t_v, vec![], reset));
    let mut field = Vec::new();
    field
        .o(&[I32CONST])
        .s(field_base as i64)
        .o(&[LGET, 0, I32CONST])
        .s(SLOT as i64)
        .o(&[I32MUL, I32ADD, END]);
    defined.push((t_1, vec![], field));
    let mut events = Vec::new();
    events
        .o(&[I32CONST])
        .s(events_addr as i64)
        .o(&[I64LOAD])
        .m64(0)
        .o(&[I32WRAPI64, END]);
    defined.push((t_v_i32, vec![], events));
    let mut frombool = Vec::new();
    frombool
        .o(&[LGET, 0, IF, I32, I32CONST])
        .s(one as i64)
        .o(&[ELSE, I32CONST])
        .s(z as i64)
        .o(&[END, END]);
    defined.push((t_1, vec![], frombool));

    let mut name_count: HashMap<&str, usize> = HashMap::new();
    for mth in &c.methods {
        *name_count.entry(mth.name.as_str()).or_default() += 1;
    }
    // A name inherited from Object.prototype reads as truthy in the reference's plain-object maps: it is never
    // arity-suffixed and always counts as already used.
    let mut used: HashSet<String> = HashSet::new();
    let mut final_name = |mth: &Method| {
        let mut b = if !is_proto_key(&mth.name) && name_count[mth.name.as_str()] > 1 {
            format!("{}__{}", mth.name, mth.params.len())
        } else {
            mth.name.clone()
        };
        while used.contains(&b) || is_proto_key(&b) {
            b.push('_');
        }
        used.insert(b.clone());
        b
    };

    let mut cx = Cx {
        imports,
        slot,
        field_base,
        events_addr,
        z,
        one,
        nfields: c.fields.len() as u32,
        host: opts.host_state.then_some((key_ptr, key_len)),
        compose: opts.compose.then_some((compose_base, compose_base + 1)),
        crypto: opts.crypto.then_some((crypto_base, crypto_base + 1)),
        utxo: opts.utxo.then_some([
            utxo_base,
            utxo_base + 1,
            utxo_base + 2,
            utxo_base + 3,
            utxo_base + 4,
        ]),
        lits,
        blobs,
    };
    let mut exports: Vec<Vec<u8>> = Vec::new();
    for (mi, mth) in c.methods.iter().enumerate() {
        let ti = types.t(&vec![I32; mth.params.len()], &[I32]);
        let (locals, code) = cx.compile_method(mth)?;
        defined.push((ti, locals, code));
        let mut e = nm(&final_name(mth));
        e.push(0x00);
        e.extend(uleb((entry0 + mi as u32) as u64));
        exports.push(e);
    }

    let t_get = if opts.host_state {
        types.t(&[I32, I32, I32], &[I32])
    } else {
        0
    };
    let t_set = if opts.host_state {
        types.t(&[I32, I32, I32, I32], &[I32])
    } else {
        0
    };
    let t_read = if opts.compose {
        types.t(&[I32, I32, I32], &[I32])
    } else {
        0
    };
    let t_verify = if opts.crypto {
        types.t(&[I32, I32], &[I32])
    } else {
        0
    };
    let t_ucount = if opts.utxo { types.t(&[], &[I32]) } else { 0 };
    let t_uid = if opts.utxo {
        types.t(&[I32, I32], &[I32])
    } else {
        0
    };
    let t_uamt = if opts.utxo {
        types.t(&[I32, I32], &[I64])
    } else {
        0
    };
    let t_ucreate = if opts.utxo {
        types.t(&[I32, I32, I64], &[I64])
    } else {
        0
    };
    let type_sec = section(1, vec_of(&types.0));

    let imp = |name: &str, ti: u32| {
        let mut e = nm("env");
        e.extend(nm(name));
        e.push(0x00);
        e.extend(uleb(ti as u64));
        e
    };
    let mut import_entries = Vec::new();
    if opts.host_state {
        import_entries.push(imp("xmbl_verkle_get", t_get));
        import_entries.push(imp("xmbl_verkle_set", t_set));
    }
    if opts.compose {
        import_entries.push(imp("xmbl_read", t_read));
        import_entries.push(imp("xmbl_send", t_read));
    }
    if opts.crypto {
        import_entries.push(imp("xmbl_cubic_sig_verify", t_verify));
        import_entries.push(imp("xmbl_mayo_verify", t_verify));
    }
    if opts.utxo {
        import_entries.push(imp("xmbl_input_count", t_ucount));
        import_entries.push(imp("xmbl_input_id", t_uid));
        import_entries.push(imp("xmbl_utxo_amount", t_uamt));
        import_entries.push(imp("xmbl_utxo_spend", t_uamt));
        import_entries.push(imp("xmbl_utxo_create", t_ucreate));
    }
    let import_sec = if import_entries.is_empty() {
        vec![]
    } else {
        section(2, vec_of(&import_entries))
    };
    let func_sec = section(
        3,
        vec_of(&defined.iter().map(|f| uleb(f.0 as u64)).collect::<Vec<_>>()),
    );
    let mem_sec = section(5, vec_of(&[[vec![0x01], uleb(16), uleb(256)].concat()]));
    let mut g = vec![I32, 0x01, I32CONST];
    g.extend(sleb(heap_base as i64));
    g.push(END);
    let global_sec = section(6, vec_of(&[g]));
    let ex = |name: &str, kind: u8, idx: u32| {
        let mut e = nm(name);
        e.push(kind);
        e.extend(uleb(idx as u64));
        e
    };
    exports.push(ex("memory", 0x02, 0));
    exports.push(ex("__alloc", 0x00, h(H_ALLOC)));
    exports.push(ex("__reset", 0x00, h(H_RESET)));
    exports.push(ex("__field", 0x00, h(H_FIELD)));
    exports.push(ex("__events", 0x00, h(H_EVENTS)));
    let export_sec = section(7, vec_of(&exports));
    let bodies: Vec<Vec<u8>> = defined
        .iter()
        .map(|(_, locals, code)| {
            let mut body = vec_of(&group_locals(locals));
            body.extend_from_slice(code);
            let mut v = uleb(body.len() as u64);
            v.extend(body);
            v
        })
        .collect();
    let code_sec = section(10, vec_of(&bodies));

    let mut lit_bytes = Vec::with_capacity(cx.lits.order.len() * 32);
    for k in &cx.lits.order {
        let mut w = [0u8; 32];
        for (i, b) in k.iter().take(32).enumerate() {
            w[i] = *b;
        }
        lit_bytes.extend_from_slice(&w);
    }
    let seg = |base: u32, bytes: &[u8]| {
        let mut s = vec![0x00, I32CONST];
        s.extend(sleb(base as i64));
        s.push(END);
        s.extend(uleb(bytes.len() as u64));
        s.extend_from_slice(bytes);
        s
    };
    let mut data_segs = Vec::new();
    if !cx.blobs.bytes.is_empty() {
        data_segs.push(seg(LIT_BASE, &cx.blobs.bytes));
    }
    if !cx.lits.order.is_empty() {
        data_segs.push(seg(pool_base, &lit_bytes));
    }
    if opts.host_state && !key_bytes.is_empty() {
        data_segs.push(seg(keys_base, &key_bytes));
    }
    let data_sec = if data_segs.is_empty() {
        vec![]
    } else {
        section(11, vec_of(&data_segs))
    };

    let mut out = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    for s in [
        type_sec, import_sec, func_sec, mem_sec, global_sec, export_sec, code_sec, data_sec,
    ] {
        out.extend(s);
    }
    Ok(out)
}

/// `contractFields(src)`: the contract's field names in slot order.
pub fn contract_fields(src: &str) -> Result<Vec<String>, String> {
    let ast = parse(src)?;
    let c = ast
        .iter()
        .find_map(|n| match n {
            Node::Contract(c) => Some(c),
            _ => None,
        })
        .ok_or("contractFields: no ~contract found in source")?;
    Ok(c.fields.iter().map(|f| f.name.clone()).collect())
}
