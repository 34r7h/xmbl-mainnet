//! One contract frame in the sandbox: `ComputeRuntime.execute` (packages/storage-compute/src/compute.js) with the XCL
//! host ABIs (packages/contracts/src/xcl/abi.js), on wasmi instead of a V8 worker.
//!
//! Same order as the worker: compile, the module's own memory section checked against the cap, the host bindings,
//! every import satisfied by a host binding or denied (in declared order), instantiate, the entry export looked up,
//! the word marshal, the call. Host functions are bound with the signature the guest declared, as JS binds a plain
//! function to any import, and their values are coerced the way the JS-to-wasm boundary coerces them.
//!
//! Where V8 and wasmi word an error differently the class still matches: a malformed module fails to compile, an
//! endless loop runs out of fuel and reports `Execution time limit exceeded` (the worker's wall-clock text), and a
//! trap reports V8's message for the same trap.
use super::js::{self, JsOut, JsVal};
use num_bigint::{BigInt, Sign};
use num_traits::{ToPrimitive, Zero};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use wasmi::{
    Caller, Engine, Extern, ExternType, Func, FuncType, Linker, Memory, Module, Store, StoreLimits,
    StoreLimitsBuilder, TrapCode, Val, ValType,
};

const PAGE: u64 = 65536;
const WORD: usize = 32;

/// A frame's staged read-set: `host.data` in the JS.
#[derive(Default)]
pub(crate) struct Stage {
    pub slots: HashMap<i32, i32>,
    pub caller: i32,
    pub kv: HashMap<String, Value>,
    pub crypto: Value,
    pub utxos: HashMap<String, String>,
    pub input_ids: Vec<String>,
    pub peers_len: usize,
    pub foreign_i32: HashMap<String, i32>,
    pub foreign_word: HashMap<String, String>,
    /// `ctx.data.he`: the additive-HE public parameters `{ n, q }`.
    pub he: Value,
    /// `ctx.data.zk`: the staged `{ opts?, proof, publicPoints }` the zk host verifies against.
    pub zk: Value,
    /// `ctx.data.air`: the staged `{ statement, proof }` the AIR host verifies a claimed value against.
    pub air: Value,
    /// `ctx.data.fhe`: the staged `{ inputs, rlk }` the FHE host's handle table starts from.
    pub fhe: Value,
}

/// Which host ABIs this frame composes (`parts` and `inits` in `_runFrame`).
#[derive(Clone, Copy, Default)]
pub(crate) struct Abis {
    pub byte_state: bool,
    pub utxo: bool,
    pub compose: bool,
    pub word: bool,
    pub crypto: bool,
    pub zk: bool,
    pub he: bool,
    pub fhe: bool,
    pub air: bool,
}

/// One entry of `ctx.writes`.
#[derive(Clone, Debug)]
pub(crate) enum W {
    Slot(i32, i32),
    Bytes(String, String),
    Spend(String),
    Create(String, String),
    SendI32(i32, i32),
    SendWord(usize, Vec<String>),
}

impl W {
    /// The raw JS write tuple (`call()`'s `writes`).
    pub fn to_json(&self) -> Value {
        use serde_json::json;
        match self {
            W::Slot(s, v) => json!([s, v]),
            W::Bytes(k, v) => json!(["bytes", k, v]),
            W::Spend(id) => json!(["utxo_spend", id]),
            W::Create(to, amt) => json!(["utxo_create", to, amt]),
            W::SendI32(i, a) => json!(["send", i, a]),
            W::SendWord(i, a) => json!(["send", i, a]),
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum HostFn {
    SlotGet,
    SlotSet,
    Caller,
    BytesGet,
    BytesSet,
    InputCount,
    InputId,
    UtxoAmount,
    UtxoSpend,
    UtxoCreate,
    ReadI32,
    SendI32,
    ReadWord,
    SendWord,
    CubicSig,
    Mayo,
    HeAdd,
    ZkVerify,
    AirVerify,
    FheAdd,
    FheMul,
    FheDigest,
}

struct HostState {
    stage: Stage,
    writes: Vec<W>,
    spent: HashSet<String>,
    /// `ctx.instance` is set: before instantiation returns, `ctx.mem()` is null.
    ready: bool,
    err: Option<String>,
    limits: StoreLimits,
    /// The HE binding's `(n, q)`, fixed when the binding is made (the JS init reads `ctx.data.he` once).
    he: Option<(i32, BigInt)>,
    /// The zk binding, fixed when it is made (the JS init reads `ctx.data.zk` once).
    zk: Option<ZkBind>,
    /// The AIR binding `(statement name, proof)`, fixed when it is made (the JS init reads `ctx.data.air` once);
    /// `None` inside when either staged field is falsy, so every verify answers 0.
    air: Option<Option<(String, Value)>>,
    /// The FHE handle table and relinearization key (the JS init copies `ctx.data.fhe.inputs` once per call).
    fhe: Option<super::fhe::Bind>,
}

/// The AIR init's reading of `ctx.data.air`: `staged.statement || null` and `staged.proof || null`. The statement
/// is looked up as `STATEMENTS[statement]`, so it keys by its string form.
fn air_binding(staged: &Value) -> Option<(String, Value)> {
    use crate::zk::{js_str, prop, truthy};
    let st = Some(staged).filter(|v| truthy(Some(v)));
    let field = |k| prop(st, k).filter(|v| truthy(Some(v)));
    let statement = field("statement")?;
    let proof = field("proof")?.clone();
    Some((js_str(Some(statement)), proof))
}

/// The zk init's reading of `ctx.data.zk`: the verifier's parameters are the module defaults (`setup({})`), and a
/// staged `opts` that moves any of them leaves the binding without a proof, so every verify answers 0.
struct ZkBind {
    ctx: crate::zk::xzk::Ctx,
    /// `(proof, publicPoints)`, both truthy, when the staged parameters are pinned.
    staged: Option<(Value, Value)>,
}

fn zk_binding(staged: &Value) -> ZkBind {
    use crate::zk::{is_num, prop, truthy};
    let ctx = crate::zk::xzk::Ctx::default();
    // `staged = ctx.data.zk || {}`, `sopts = staged.opts || {}`: a falsy value reads as an empty object.
    let st = Some(staged).filter(|v| truthy(Some(v)));
    let sopts = prop(st, "opts").filter(|v| truthy(Some(v)));
    let pinned = [
        ("degreeBound", ctx.k),
        ("domainSize", ctx.n),
        ("nQueries", ctx.nq),
        ("nConstraints", ctx.nc),
    ]
    .iter()
    .all(|(k, d)| prop(sopts, k).map_or(true, |v| is_num(Some(v), *d as f64)));
    let field = |k| prop(st, k).filter(|v| truthy(Some(v))).cloned();
    let staged = match (pinned, field("proof"), field("publicPoints")) {
        (true, Some(p), Some(q)) => Some((p, q)),
        _ => None,
    };
    ZkBind { ctx, staged }
}

/// The sandbox limits: `ComputeRuntime({ maxMemory, maxTime })`.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_pages: u64,
    pub fuel: u64,
}

/// Fuel per millisecond of the worker's time limit.
pub const FUEL_PER_MS: u64 = 100_000;

impl Limits {
    pub fn new(max_memory_bytes: u64, cpu_ms: u64) -> Self {
        Limits {
            max_pages: max_memory_bytes.div_ceil(PAGE).max(1),
            fuel: cpu_ms.max(1) * FUEL_PER_MS,
        }
    }
}

pub(crate) fn engine() -> Engine {
    let mut c = wasmi::Config::default();
    c.consume_fuel(true);
    Engine::new(&c)
}

pub(crate) fn compile(engine: &Engine, bytes: &[u8]) -> Result<Module, String> {
    Module::new(engine, bytes).map_err(|e| format!("WebAssembly.compile(): {e}"))
}

/// `readMemoryLimits`: the module's own memory section, as `(count, min, max, shared)`.
fn memory_limits(b: &[u8]) -> Option<(u64, u64, Option<u64>, bool)> {
    let mut p = 8usize;
    let uleb = |p: &mut usize| -> u64 {
        let (mut x, mut s) = (0u64, 0u32);
        loop {
            let byte = *b.get(*p).unwrap_or(&0);
            *p += 1;
            if s < 64 {
                x |= u64::from(byte & 0x7f) << s;
            }
            s += 7;
            if byte & 0x80 == 0 {
                return x;
            }
        }
    };
    while p < b.len() {
        let id = b[p];
        p += 1;
        let size = uleb(&mut p) as usize;
        let end = p + size;
        if id == 5 {
            let count = uleb(&mut p);
            if count == 0 {
                return None;
            }
            let flags = *b.get(p).unwrap_or(&0);
            p += 1;
            let min = uleb(&mut p);
            let max = (flags & 1 != 0).then(|| uleb(&mut p));
            return Some((count, min, max, flags & 2 != 0));
        }
        p = end;
    }
    None
}

fn trap_text(e: &wasmi::Error) -> String {
    match e.as_trap_code() {
        Some(TrapCode::UnreachableCodeReached) => "unreachable".into(),
        Some(TrapCode::MemoryOutOfBounds) => "memory access out of bounds".into(),
        Some(TrapCode::TableOutOfBounds) => "table index is out of bounds".into(),
        Some(TrapCode::IndirectCallToNull) | Some(TrapCode::BadSignature) => {
            "null function or function signature mismatch".into()
        }
        Some(TrapCode::IntegerDivisionByZero) => "divide by zero".into(),
        Some(TrapCode::IntegerOverflow) => "divide result unrepresentable".into(),
        Some(TrapCode::BadConversionToInteger) => "float unrepresentable in integer range".into(),
        Some(TrapCode::StackOverflow) => "Maximum call stack size exceeded".into(),
        Some(TrapCode::OutOfFuel) => "Execution time limit exceeded".into(),
        _ => e.to_string(),
    }
}

/// A failed wasm call's message: a host function's own error first (JS rethrows it unchanged), else the trap.
fn failure(store: &mut Store<HostState>, e: wasmi::Error) -> String {
    store.data_mut().err.take().unwrap_or_else(|| trap_text(&e))
}

fn host_val(v: &Val) -> JsVal {
    match v {
        Val::I32(i) => JsVal::Num(f64::from(*i)),
        Val::I64(i) => JsVal::Big(BigInt::from(*i)),
        Val::F32(f) => JsVal::Num(f64::from(f32::from(*f))),
        Val::F64(f) => JsVal::Num(f64::from(*f)),
        _ => JsVal::Null,
    }
}

const INCOMPATIBLE: &str = "type incompatibility when transforming from/to JS";

/// A JS value to a wasm value of type `ty`, as the JS-to-wasm boundary converts it (a call's argument or a host
/// function's return).
fn to_wasm(v: &JsVal, ty: &ValType) -> Result<Val, String> {
    Ok(match ty {
        ValType::I32 => Val::I32(js::to_int32(js::to_number(v)?)),
        ValType::I64 => Val::I64(js::wrap_i64(&js::to_bigint(v)?)),
        ValType::F32 => Val::F32((js::to_number(v)? as f32).into()),
        ValType::F64 => Val::F64(js::to_number(v)?.into()),
        _ => return Err(INCOMPATIBLE.into()),
    })
}

fn zero(ty: &ValType) -> Val {
    match ty {
        ValType::I64 => Val::I64(0),
        ValType::F32 => Val::F32(0f32.into()),
        ValType::F64 => Val::F64(0f64.into()),
        _ => Val::I32(0),
    }
}

fn out_of(results: &[Val]) -> JsOut {
    let one = |v: &Val| match host_val(v) {
        JsVal::Num(x) => JsOut::Num(x),
        JsVal::Big(b) => JsOut::Big(b),
        _ => JsOut::Null,
    };
    match results {
        [] => JsOut::Undefined,
        [v] => one(v),
        vs => JsOut::List(vs.iter().map(one).collect()),
    }
}

/// Call an export with JS values, coercing each to the declared parameter type (missing ones are `undefined`).
fn call_js(store: &mut Store<HostState>, f: &Func, args: &[JsVal]) -> Result<JsOut, String> {
    let ty = f.ty(&*store);
    let mut ins = Vec::with_capacity(ty.params().len());
    for (i, p) in ty.params().iter().enumerate() {
        ins.push(to_wasm(args.get(i).unwrap_or(&JsVal::Undefined), p)?);
    }
    let mut outs: Vec<Val> = ty.results().iter().map(zero).collect();
    match f.call(&mut *store, &ins, &mut outs) {
        Ok(()) => Ok(out_of(&outs)),
        Err(e) => Err(failure(store, e)),
    }
}

fn memory_of(caller: &Caller<'_, HostState>) -> Option<Memory> {
    if !caller.data().ready {
        return None;
    }
    caller.get_export("memory").and_then(Extern::into_memory)
}

/// An argument as a JS number; a BigInt (an i64 parameter) cannot enter the number arithmetic the ABIs do.
fn num(args: &[JsVal], i: usize) -> Result<f64, String> {
    match args.get(i) {
        Some(JsVal::Num(x)) => Ok(*x),
        Some(JsVal::Big(_)) => {
            Err("Cannot mix BigInt and other types, use explicit conversions".into())
        }
        _ => Ok(f64::NAN),
    }
}

fn i32_of(args: &[JsVal], i: usize) -> Result<i32, String> {
    num(args, i).map(js::to_int32)
}

/// `[ptr, ptr + len)` inside memory of `len_mem` bytes, as the ABIs' `ptr < 0 || len < 0 || ptr + len > length`
/// checks decide it (NaN passes those checks and reads nothing).
fn span(ptr: f64, len: f64, len_mem: usize) -> Option<(usize, usize)> {
    if ptr < 0.0 || len < 0.0 || ptr + len > len_mem as f64 {
        return None;
    }
    if !ptr.is_finite() || !len.is_finite() {
        return Some((0, 0));
    }
    Some((ptr as usize, (ptr + len) as usize))
}

const HEX: &[u8; 16] = b"0123456789abcdef";

fn hex_of(m: &[u8]) -> String {
    let mut s = String::with_capacity(m.len() * 2);
    for b in m {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 15) as usize] as char);
    }
    s
}

/// `(parseInt(h[2i], 16) << 4) | parseInt(h[2i+1], 16)`: a missing or non-hex digit counts 0.
fn byte_at(hex: &[u16], i: usize) -> u8 {
    let nib = |j: usize| {
        hex.get(j)
            .and_then(|c| char::from_u32(u32::from(*c)))
            .and_then(|c| c.to_digit(16))
            .unwrap_or(0)
    };
    ((nib(i * 2) << 4) | nib(i * 2 + 1)) as u8
}

fn word_at(m: &[u8], p: usize) -> BigInt {
    BigInt::from_bytes_le(Sign::Plus, &m[p..p + WORD])
}

/// `String.fromCharCode` over guest bytes.
fn latin1(m: &[u8]) -> String {
    m.iter().map(|b| *b as char).collect()
}

fn host_call(caller: &mut Caller<'_, HostState>, f: HostFn, a: &[JsVal]) -> Result<JsVal, String> {
    use JsVal::{Big, Num};
    let mem = memory_of(caller);
    match f {
        HostFn::SlotGet => {
            let s = num(a, 0)?;
            let st = &caller.data().stage;
            let v = (s.fract() == 0.0 && s.abs() <= f64::from(i32::MAX))
                .then(|| st.slots.get(&(s as i32)).copied())
                .flatten()
                .unwrap_or(0);
            Ok(Num(f64::from(v)))
        }
        HostFn::SlotSet => {
            let (s, v) = (i32_of(a, 0)?, i32_of(a, 1)?);
            caller.data_mut().writes.push(W::Slot(s, v));
            Ok(Num(0.0))
        }
        HostFn::Caller => Ok(Num(f64::from(caller.data().stage.caller))),
        HostFn::BytesGet => {
            let (kp, kl, out) = (num(a, 0)?, num(a, 1)?, num(a, 2)?);
            let Some(m) = mem else { return Ok(Num(1.0)) };
            let (v, st) = m.data_and_store_mut(&mut *caller);
            let Some((k0, k1)) = span(kp, kl, v.len()) else {
                return Ok(Num(1.0));
            };
            if out < 0.0 || out + WORD as f64 > v.len() as f64 {
                return Ok(Num(2.0));
            }
            let k = hex_of(&v[k0..k1]);
            let stored: Vec<u16> = match st.stage.kv.get(&k) {
                Some(Value::String(s)) if !s.is_empty() => s.encode_utf16().collect(),
                _ => Vec::new(),
            };
            if out.is_finite() {
                let o = out as usize;
                for i in 0..WORD {
                    v[o + i] = byte_at(&stored, i);
                }
            }
            Ok(Num(0.0))
        }
        HostFn::BytesSet => {
            let (kp, kl, vp, vl) = (num(a, 0)?, num(a, 1)?, num(a, 2)?, num(a, 3)?);
            let Some(m) = mem else { return Ok(Num(1.0)) };
            let (v, st) = m.data_and_store_mut(&mut *caller);
            let Some((k0, k1)) = span(kp, kl, v.len()) else {
                return Ok(Num(1.0));
            };
            if vl > WORD as f64 {
                return Ok(Num(3.0));
            }
            let Some((v0, _)) = span(vp, vl, v.len()) else {
                return Ok(Num(2.0));
            };
            let k = hex_of(&v[k0..k1]);
            let mut val = [0u8; WORD];
            for (i, b) in val.iter_mut().enumerate() {
                if (i as f64) < vl {
                    *b = v[v0 + i];
                }
            }
            st.writes.push(W::Bytes(k, hex_of(&val)));
            Ok(Num(0.0))
        }
        HostFn::InputCount => Ok(Num(caller.data().stage.input_ids.len() as f64)),
        HostFn::InputId => {
            let (i, out) = (num(a, 0)?, num(a, 1)?);
            let n = caller.data().stage.input_ids.len();
            if i < 0.0 || i >= n as f64 {
                return Ok(Num(-1.0));
            }
            let Some(m) = mem else { return Ok(Num(-1.0)) };
            let (v, st) = m.data_and_store_mut(&mut *caller);
            let Some(id) = st.stage.input_ids.get(i as usize) else {
                return Err("Cannot read properties of undefined (reading 'length')".into());
            };
            let units: Vec<u16> = id.encode_utf16().collect();
            if out < 0.0 || out + units.len() as f64 > v.len() as f64 {
                return Ok(Num(-1.0));
            }
            if out.is_finite() {
                for (k, u) in units.iter().enumerate() {
                    v[out as usize + k] = (*u & 0xff) as u8;
                }
            }
            Ok(Num(units.len() as f64))
        }
        HostFn::UtxoAmount | HostFn::UtxoSpend => {
            let (p, l) = (num(a, 0)?, num(a, 1)?);
            let minus = Big(BigInt::from(-1));
            let Some(m) = mem else { return Ok(minus) };
            let (v, st) = m.data_and_store_mut(&mut *caller);
            let Some((s0, s1)) = span(p, l, v.len()) else {
                return Ok(minus);
            };
            let id = latin1(&v[s0..s1]);
            let Some(amt) = st.stage.utxos.get(&id).cloned() else {
                return Ok(minus);
            };
            if matches!(f, HostFn::UtxoSpend) {
                if st.spent.contains(&id) {
                    return Ok(minus);
                }
                st.spent.insert(id.clone());
                st.writes.push(W::Spend(id));
            }
            Ok(Big(js::bigint_ctor(&JsVal::Str(amt))?))
        }
        HostFn::UtxoCreate => {
            let (p, l) = (num(a, 0)?, num(a, 1)?);
            let minus = Big(BigInt::from(-1));
            let Some(m) = mem else { return Ok(minus) };
            let (v, st) = m.data_and_store_mut(&mut *caller);
            let Some((s0, s1)) = span(p, l, v.len()) else {
                return Ok(minus);
            };
            let to = latin1(&v[s0..s1]);
            let amt = js::bigint_ctor(a.get(2).unwrap_or(&JsVal::Undefined))?;
            if amt <= BigInt::zero() {
                return Ok(minus);
            }
            st.writes.push(W::Create(to, amt.to_string()));
            Ok(Big(BigInt::zero()))
        }
        HostFn::ReadI32 => {
            let (p, s) = (i32_of(a, 0)?, i32_of(a, 1)?);
            match caller.data().stage.foreign_i32.get(&format!("{p}|{s}")) {
                Some(v) => Ok(Num(f64::from(*v))),
                None => Err(format!(
                    "xcl compose: undeclared foreign read (peer {p} slot {s})"
                )),
            }
        }
        HostFn::SendI32 => {
            let (p, amt) = (i32_of(a, 0)?, i32_of(a, 1)?);
            let st = caller.data_mut();
            if p < 0 || p as usize >= st.stage.peers_len {
                return Ok(Num(-1.0));
            }
            st.writes.push(W::SendI32(p, amt));
            Ok(Num(0.0))
        }
        HostFn::SendWord => {
            let (pp, ap, count) = (num(a, 0)?, num(a, 1)?, i32_of(a, 2)?);
            let Some(m) = mem else { return Ok(Num(-1.0)) };
            let (v, st) = m.data_and_store_mut(&mut *caller);
            let len = v.len() as f64;
            if !(pp >= 0.0 && pp + WORD as f64 <= len) {
                return Ok(Num(-1.0));
            }
            if !(1..=16).contains(&count) {
                return Ok(Num(-1.0));
            }
            if !(ap >= 0.0 && ap + f64::from(count) * WORD as f64 <= len) {
                return Ok(Num(-1.0));
            }
            let peer = word_at(v, pp as usize);
            if peer >= BigInt::from(st.stage.peers_len) {
                return Ok(Num(-1.0));
            }
            let idx = peer.to_usize().unwrap_or(0);
            let amounts = (0..count as usize)
                .map(|i| word_at(v, ap as usize + i * WORD).to_string())
                .collect();
            st.writes.push(W::SendWord(idx, amounts));
            Ok(Num(0.0))
        }
        HostFn::ReadWord => {
            let (pp, fp, op) = (num(a, 0)?, num(a, 1)?, num(a, 2)?);
            let Some(m) = mem else {
                return Err("xcl compose: guest memory unavailable during xmbl_read".into());
            };
            let (v, st) = m.data_and_store_mut(&mut *caller);
            let len = v.len() as f64;
            let inb = |p: f64| p >= 0.0 && p + WORD as f64 <= len;
            if !inb(pp) {
                return Err("xcl compose: xmbl_read peer pointer out of bounds".into());
            }
            if !inb(fp) {
                return Err("xcl compose: xmbl_read field pointer out of bounds".into());
            }
            if !inb(op) {
                return Err("xcl compose: xmbl_read result pointer out of bounds".into());
            }
            let peer = word_at(v, pp as usize);
            if peer >= BigInt::from(st.stage.peers_len) {
                return Err("xcl compose: xmbl_read peer index out of range".into());
            }
            let field = word_at(v, fp as usize);
            let Some(hex) = st.stage.foreign_word.get(&format!("{peer}|{field}")) else {
                return Err(format!(
                    "xcl compose: undeclared foreign read (peer {peer} field {field})"
                ));
            };
            let units: Vec<u16> = hex.encode_utf16().collect();
            for i in 0..WORD {
                v[op as usize + i] = byte_at(&units, i);
            }
            Ok(Num(0.0))
        }
        HostFn::CubicSig | HostFn::Mayo => {
            let (p, l) = (num(a, 0)?, num(a, 1)?);
            let Some(m) = mem else { return Ok(Num(0.0)) };
            let (v, st) = m.data_and_store_mut(&mut *caller);
            let Some((s0, s1)) = span(p, l, v.len()) else {
                return Ok(Num(0.0));
            };
            let msg = v[s0..s1].to_vec();
            let ok = if matches!(f, HostFn::CubicSig) {
                let c = st
                    .stage
                    .crypto
                    .get("cubicSig")
                    .cloned()
                    .unwrap_or(Value::Null);
                xmbl_identity::cubic_sig::verify_staged(&msg, &c)?
            } else {
                let c = st.stage.crypto.get("mayo");
                match (
                    c.and_then(|c| c.get("signature")),
                    c.and_then(|c| c.get("publicKey")),
                ) {
                    (Some(Value::String(s)), Some(Value::String(k)))
                        if !s.is_empty() && !k.is_empty() =>
                    {
                        xmbl_identity::mayo::verify_b64(&msg, s, k)
                    }
                    _ => false,
                }
            };
            Ok(Num(if ok { 1.0 } else { 0.0 }))
        }
        HostFn::HeAdd => {
            let (ap, bp, op) = (num(a, 0)?, num(a, 1)?, num(a, 2)?);
            let Some((n, q)) = caller.data().he.clone() else {
                return Ok(Num(1.0));
            };
            if n <= 0 {
                return Ok(Num(1.0));
            }
            let Some(m) = mem else { return Ok(Num(1.0)) };
            let v = m.data_mut(&mut *caller);
            let span = (f64::from(n) + 1.0) * WORD as f64;
            let len = v.len() as f64;
            for p in [ap, bp, op] {
                if p < 0.0 || p + span > len {
                    return Ok(Num(2.0));
                }
            }
            // `v[ptr + i]` past an integral offset is `undefined`, which `BigInt(...)` refuses.
            if [ap, bp, op].iter().any(|p| p.fract() != 0.0) {
                return Err("Cannot convert undefined to a BigInt".into());
            }
            if q.is_zero() {
                return Err("Division by zero".into());
            }
            let (ap, bp, op) = (ap as usize, bp as usize, op as usize);
            let n = n as usize;
            let sum: Vec<BigInt> = (0..=n)
                .map(|i| (word_at(v, ap + i * WORD) + word_at(v, bp + i * WORD)) % &q)
                .collect();
            for (i, x) in sum.iter().enumerate() {
                put_word(v, op + i * WORD, &js_mod(x, &q));
            }
            Ok(Num(0.0))
        }
        HostFn::ZkVerify => {
            let Some(ZkBind {
                ctx,
                staged: Some((proof, pts)),
            }) = caller.data().zk.as_ref()
            else {
                return Ok(Num(0.0));
            };
            let (xp, yp) = (i32_of(a, 0)?, i32_of(a, 1)?);
            let Some(m) = mem else { return Ok(Num(0.0)) };
            let v = m.data(&*caller);
            let word =
                |p: i32| (p >= 0 && p as usize + WORD <= v.len()).then(|| word_at(v, p as usize));
            let (Some(x), Some(y)) = (word(xp), word(yp)) else {
                return Ok(Num(0.0));
            };
            let ok = crate::zk::xzk::verify(ctx, proof, pts, &x, &y);
            Ok(Num(if ok { 1.0 } else { 0.0 }))
        }
        HostFn::AirVerify => {
            let Some(Some((name, proof))) = caller.data().air.as_ref() else {
                return Ok(Num(0.0));
            };
            let p = i32_of(a, 0)?;
            let Some(m) = mem else { return Ok(Num(0.0)) };
            let v = m.data(&*caller);
            if p < 0 || p as usize + WORD > v.len() {
                return Ok(Num(0.0));
            }
            let x = word_at(v, p as usize);
            let ok = crate::zk::air::verify_statement(name, proof, &x);
            Ok(Num(if ok { 1.0 } else { 0.0 }))
        }
        HostFn::FheAdd | HostFn::FheMul => {
            use super::fhe;
            let (ha, hb) = (i32_of(a, 0)?, i32_of(a, 1)?);
            let Some(b) = caller.data_mut().fhe.as_mut() else {
                return Ok(Num(-1.0));
            };
            let (Some(x), Some(y)) = (fhe::get(b, ha), fhe::get(b, hb)) else {
                return Ok(Num(-1.0));
            };
            if !x.truthy() || !y.truthy() {
                return Ok(Num(-1.0));
            }
            let r = if matches!(f, HostFn::FheAdd) {
                fhe::add(x, y)?
            } else {
                fhe::mul(x, y, b.rlk.as_ref())
            };
            match r {
                Some(ct) => Ok(Num(f64::from(fhe::push(b, ct)?))),
                None => Ok(Num(-1.0)),
            }
        }
        HostFn::FheDigest => {
            use super::fhe;
            let (h, p) = (i32_of(a, 0)?, i32_of(a, 1)?);
            let d = {
                let Some(b) = caller.data().fhe.as_ref() else {
                    return Ok(Num(1.0));
                };
                match fhe::get(b, h) {
                    Some(x) if x.truthy() => x.clone(),
                    _ => return Ok(Num(1.0)),
                }
            };
            let Some(m) = mem else { return Ok(Num(1.0)) };
            let len = m.data(&*caller).len();
            if p < 0 || p as usize + WORD > len {
                return Ok(Num(2.0));
            }
            let d = fhe::digest(&d)?;
            let p = p as usize;
            m.data_mut(&mut *caller)[p..p + WORD].copy_from_slice(&d);
            Ok(Num(0.0))
        }
    }
}

fn host_table(abis: &Abis) -> HashMap<&'static str, HostFn> {
    let mut t = HashMap::new();
    if abis.byte_state {
        t.insert("env.xmbl_verkle_get", HostFn::BytesGet);
        t.insert("env.xmbl_verkle_set", HostFn::BytesSet);
    } else {
        t.insert("env.xmbl_verkle_get", HostFn::SlotGet);
        t.insert("env.xmbl_verkle_set", HostFn::SlotSet);
        t.insert("env.xmbl_caller", HostFn::Caller);
    }
    if abis.utxo {
        t.insert("env.xmbl_input_count", HostFn::InputCount);
        t.insert("env.xmbl_input_id", HostFn::InputId);
        t.insert("env.xmbl_utxo_amount", HostFn::UtxoAmount);
        t.insert("env.xmbl_utxo_spend", HostFn::UtxoSpend);
        t.insert("env.xmbl_utxo_create", HostFn::UtxoCreate);
    }
    if abis.compose {
        let word = abis.word;
        t.insert(
            "env.xmbl_read",
            if word {
                HostFn::ReadWord
            } else {
                HostFn::ReadI32
            },
        );
        t.insert(
            "env.xmbl_send",
            if word {
                HostFn::SendWord
            } else {
                HostFn::SendI32
            },
        );
    }
    if abis.crypto {
        t.insert("env.xmbl_cubic_sig_verify", HostFn::CubicSig);
        t.insert("env.xmbl_mayo_verify", HostFn::Mayo);
    }
    if abis.he {
        t.insert("env.xmbl_he_add", HostFn::HeAdd);
    }
    if abis.zk {
        t.insert("env.xmbl_zk_verify", HostFn::ZkVerify);
    }
    if abis.air {
        t.insert("env.xmbl_air_verify", HostFn::AirVerify);
    }
    if abis.fhe {
        t.insert("env.xmbl_fhe_add", HostFn::FheAdd);
        t.insert("env.xmbl_fhe_mul", HostFn::FheMul);
        t.insert("env.xmbl_fhe_digest", HostFn::FheDigest);
    }
    t
}

/// A JS value's truthiness.
fn js_truthy(v: &JsVal) -> bool {
    match v {
        JsVal::Undefined | JsVal::Null => false,
        JsVal::Bool(b) => *b,
        JsVal::Num(x) => *x != 0.0 && !x.is_nan(),
        JsVal::Str(s) => !s.is_empty(),
        JsVal::Big(b) => !b.is_zero(),
        JsVal::Json(_) => true,
    }
}

/// The HE init's reading of `ctx.data.he`: `n = he.n | 0`, `q = he.q ? BigInt(he.q) : 3329n`. A `q` that `BigInt`
/// refuses fails the call, as the JS init's throw does.
fn he_params(he: &Value) -> Result<(i32, BigInt), String> {
    let field = |k: &str| he.get(k).map_or(JsVal::Undefined, JsVal::from_json);
    // `he.n | 0` on a BigInt is a mixed-type `|`, not a number conversion.
    let n = match field("n") {
        JsVal::Big(_) => {
            return Err("Cannot mix BigInt and other types, use explicit conversions".into())
        }
        v => js::to_int32(js::to_number(&v)?),
    };
    let q = field("q");
    let q = if js_truthy(&q) {
        js::bigint_ctor(&q)?
    } else {
        BigInt::from(3329)
    };
    Ok((n, q))
}

/// `((x % q) + q) % q` with JS BigInt's truncating remainder.
fn js_mod(x: &BigInt, q: &BigInt) -> BigInt {
    ((x % q) + q) % q
}

/// `writeWord`: the low 32 bytes of `t`'s two's-complement form, little-endian.
fn put_word(v: &mut [u8], p: usize, t: &BigInt) {
    let full = (BigInt::from(1) << (WORD * 8)) - 1;
    let (_, le) = (t & &full).to_bytes_le();
    v[p..p + WORD].fill(0);
    let k = le.len().min(WORD);
    v[p..p + k].copy_from_slice(&le[..k]);
}

fn kind_name(t: &ExternType) -> &'static str {
    match t {
        ExternType::Func(_) => "function",
        ExternType::Memory(_) => "memory",
        ExternType::Table(_) => "table",
        ExternType::Global(_) => "global",
    }
}

/// Run `fn_name` on `module` (compiled from `bytes`) as one frame. Returns the call's result (word-decoded under the
/// word marshal) and the frame's writes.
#[allow(clippy::too_many_arguments)]
pub(crate) fn execute(
    engine: &Engine,
    module: &Module,
    bytes: &[u8],
    fn_name: &str,
    args: &[JsVal],
    stage: Stage,
    abis: Abis,
    limits: Limits,
) -> Result<(JsOut, Vec<W>), String> {
    if let Some((count, min, max, shared)) = memory_limits(bytes) {
        if count > 1 {
            return Err("module declares multiple memories; rejected".into());
        }
        if shared {
            return Err("module declares shared memory; rejected".into());
        }
        let Some(max) = max else {
            return Err("module memory is unbounded (no maximum); rejected".into());
        };
        if max > limits.max_pages {
            return Err(format!(
                "module memory maximum {max} pages exceeds limit {}",
                limits.max_pages
            ));
        }
        if min > limits.max_pages {
            return Err("module memory minimum exceeds limit".into());
        }
    }
    let declared: Vec<String> = module
        .imports()
        .map(|i| format!("{}.{}", i.module(), i.name()))
        .collect();
    let he = if abis.he && declared.iter().any(|d| d == "env.xmbl_he_add") {
        Some(he_params(&stage.he)?)
    } else {
        None
    };
    let zk = (abis.zk && declared.iter().any(|d| d == "env.xmbl_zk_verify"))
        .then(|| zk_binding(&stage.zk));
    let fhe = if abis.fhe
        && declared.iter().any(|d| {
            d == "env.xmbl_fhe_add" || d == "env.xmbl_fhe_mul" || d == "env.xmbl_fhe_digest"
        }) {
        Some(super::fhe::bind(&stage.fhe)?)
    } else {
        None
    };
    let air = (abis.air && declared.iter().any(|d| d == "env.xmbl_air_verify"))
        .then(|| air_binding(&stage.air));
    let table = host_table(&abis);
    let mut linker = <Linker<HostState>>::new(engine);
    for (i, imp) in module.imports().enumerate() {
        let key = format!("{}.{}", imp.module(), imp.name());
        let Some(f) = table.get(key.as_str()).copied() else {
            return Err(format!("denied import: {key}"));
        };
        let ExternType::Func(ty) = imp.ty() else {
            let kind = kind_name(imp.ty());
            let class = format!("{}{}", kind[..1].to_uppercase(), &kind[1..]);
            return Err(format!(
                "WebAssembly.instantiate(): Import #{i} \"{}\" \"{}\": {kind} import must be a WebAssembly.{class} object",
                imp.module(),
                imp.name()
            ));
        };
        let ty: FuncType = ty.clone();
        let results: Vec<ValType> = ty.results().to_vec();
        linker
            .func_new(
                imp.module(),
                imp.name(),
                ty,
                move |mut caller: Caller<'_, HostState>, params, outs| {
                    let a: Vec<JsVal> = params.iter().map(host_val).collect();
                    let r = host_call(&mut caller, f, &a).and_then(|r| {
                        for (o, t) in outs.iter_mut().zip(&results) {
                            *o = to_wasm(&r, t)?;
                        }
                        Ok(())
                    });
                    r.map_err(|msg| {
                        caller.data_mut().err = Some(msg.clone());
                        wasmi::Error::new(msg)
                    })
                },
            )
            .map_err(|e| e.to_string())?;
    }
    let state = HostState {
        stage,
        writes: Vec::new(),
        spent: HashSet::new(),
        ready: false,
        err: None,
        limits: StoreLimitsBuilder::new()
            .memory_size((limits.max_pages * PAGE) as usize)
            .build(),
        he,
        zk,
        air,
        fhe,
    };
    let mut store = Store::new(engine, state);
    store.limiter(|s| &mut s.limits);
    store.set_fuel(limits.fuel).map_err(|e| e.to_string())?;
    let instance = match linker.instantiate_and_start(&mut store, module) {
        Ok(i) => i,
        Err(e) => return Err(failure(&mut store, e)),
    };
    store.data_mut().ready = true;
    let memory = instance.get_memory(&store, "memory");
    if let Some(m) = memory {
        if m.data_size(&store) as u64 > limits.max_pages * PAGE {
            return Err("exported memory exceeds limit".into());
        }
    }
    let Some(entry) = instance.get_func(&store, fn_name) else {
        return Err(format!("Function {fn_name} not found"));
    };
    let call_args: Vec<JsVal> = if abis.word {
        let Some(alloc) = instance.get_func(&store, "__alloc") else {
            return Err("XCL word-abi contract is missing the __alloc export (was it compiled by @xmbl/lng?)".into());
        };
        if let Some(reset) = instance.get_func(&store, "__reset") {
            call_js(&mut store, &reset, &[])?;
        }
        let full = (BigInt::from(1) << (WORD * 8)) - 1;
        let mut ptrs = Vec::with_capacity(args.len());
        for a in args {
            let p = match call_js(&mut store, &alloc, &[])? {
                JsOut::Num(p) => p,
                _ => {
                    return Err(
                        "Cannot mix BigInt and other types, use explicit conversions".into(),
                    )
                }
            };
            let v = js::bigint_ctor(a)? & &full;
            let Some(m) = memory else {
                return Err("Cannot read properties of undefined (reading 'buffer')".into());
            };
            let data = m.data_mut(&mut store);
            let o = js::to_index(p).filter(|o| o + WORD <= data.len());
            let Some(o) = o else {
                return Err("Offset is outside the bounds of the DataView".into());
            };
            let (_, le) = v.to_bytes_le();
            data[o..o + WORD].fill(0);
            data[o..o + le.len().min(WORD)].copy_from_slice(&le[..le.len().min(WORD)]);
            ptrs.push(JsVal::Num(p));
        }
        ptrs
    } else {
        args.to_vec()
    };
    let raw = call_js(&mut store, &entry, &call_args)?;
    let result = match (abis.word, raw) {
        (true, JsOut::Num(p)) => {
            let Some(m) = memory else {
                return Err("Cannot read properties of undefined (reading 'buffer')".into());
            };
            let data = m.data(&store);
            match js::to_index(p).filter(|o| o + WORD <= data.len()) {
                Some(o) => JsOut::Big(word_at(data, o)),
                None => return Err("Offset is outside the bounds of the DataView".into()),
            }
        }
        (_, r) => r,
    };
    Ok((result, std::mem::take(&mut store.data_mut().writes)))
}

/// A compute job's metered run: `ComputeRuntime.execute(code, fn, args, { meter: true })` with no host bindings and
/// no allowed imports (what `ComputeNode.runJob` hands it).
#[derive(Debug)]
pub struct JobRun {
    pub result: JsOut,
    /// CPU time of the call on its thread, by `cpu_clock`.
    pub cpu_ms: f64,
    pub wall_ms: f64,
    /// The guest's exported memory after the call (0 when it exports none).
    pub peak_mem_bytes: u64,
}

/// Why a job did not return.
#[derive(Debug, PartialEq, Eq)]
pub enum JobError {
    /// It ran out of fuel: the worker's time limit.
    Killed,
    /// Any other failure, worded as the worker words it.
    Failed(String),
}

/// Run export `fn_name` of `bytes` with `args`: the module's own memory section checked against `max_memory_bytes`,
/// every import denied (in declared order), the call metered by `cpu_clock` (ms) and the wall clock, and
/// fuel worth `max_time_ms` (see [`FUEL_PER_MS`]); running out of it is [`JobError::Killed`].
pub fn run_job(
    bytes: &[u8],
    fn_name: &str,
    args: &[JsVal],
    max_memory_bytes: u64,
    max_time_ms: u64,
    cpu_clock: &dyn Fn() -> f64,
) -> Result<JobRun, JobError> {
    let fail = JobError::Failed;
    let limits = Limits::new(max_memory_bytes, max_time_ms);
    let engine = engine();
    let module = compile(&engine, bytes).map_err(fail)?;
    if let Some((count, min, max, shared)) = memory_limits(bytes) {
        if count > 1 {
            return Err(fail("module declares multiple memories; rejected".into()));
        }
        if shared {
            return Err(fail("module declares shared memory; rejected".into()));
        }
        let Some(max) = max else {
            return Err(fail(
                "module memory is unbounded (no maximum); rejected".into(),
            ));
        };
        if max > limits.max_pages {
            return Err(fail(format!(
                "module memory maximum {max} pages exceeds limit {}",
                limits.max_pages
            )));
        }
        if min > limits.max_pages {
            return Err(fail("module memory minimum exceeds limit".into()));
        }
    }
    if let Some(imp) = module.imports().next() {
        return Err(fail(format!(
            "denied import: {}.{}",
            imp.module(),
            imp.name()
        )));
    }
    let state = HostState {
        stage: Stage::default(),
        writes: Vec::new(),
        spent: HashSet::new(),
        ready: false,
        err: None,
        limits: StoreLimitsBuilder::new()
            .memory_size((limits.max_pages * PAGE) as usize)
            .build(),
        he: None,
        zk: None,
        air: None,
        fhe: None,
    };
    let mut store = Store::new(&engine, state);
    store.limiter(|s| &mut s.limits);
    store
        .set_fuel(limits.fuel)
        .map_err(|e| fail(e.to_string()))?;
    let killed = |e: &wasmi::Error| e.as_trap_code() == Some(TrapCode::OutOfFuel);
    let linker = <Linker<HostState>>::new(&engine);
    let instance = match linker.instantiate_and_start(&mut store, &module) {
        Ok(i) => i,
        Err(e) if killed(&e) => return Err(JobError::Killed),
        Err(e) => return Err(fail(failure(&mut store, e))),
    };
    store.data_mut().ready = true;
    let memory = instance.get_memory(&store, "memory");
    if let Some(m) = memory {
        if m.data_size(&store) as u64 > limits.max_pages * PAGE {
            return Err(fail("exported memory exceeds limit".into()));
        }
    }
    let Some(entry) = instance.get_func(&store, fn_name) else {
        return Err(fail(format!("Function {fn_name} not found")));
    };
    let ty = entry.ty(&store);
    let mut ins = Vec::with_capacity(ty.params().len());
    for (i, p) in ty.params().iter().enumerate() {
        ins.push(to_wasm(args.get(i).unwrap_or(&JsVal::Undefined), p).map_err(fail)?);
    }
    let mut outs: Vec<Val> = ty.results().iter().map(zero).collect();
    let (c0, t0) = (cpu_clock(), std::time::Instant::now());
    let r = entry.call(&mut store, &ins, &mut outs);
    let wall_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let cpu_ms = cpu_clock() - c0;
    match r {
        Ok(()) => Ok(JobRun {
            result: out_of(&outs),
            cpu_ms,
            wall_ms,
            peak_mem_bytes: memory.map_or(0, |m| m.data_size(&store) as u64),
        }),
        Err(e) if killed(&e) => Err(JobError::Killed),
        Err(e) => Err(fail(failure(&mut store, e))),
    }
}
