//! General-purpose zero knowledge over the BabyBear field (packages/zero-knowledge/src/air.js): an AIR — an execution
//! trace of T rows by W columns and the polynomial transitions each row must satisfy against the next — proven by
//! blinded, salted column commitments, a masked composition and FRI, so the verifier learns the boundary cells it
//! pins and nothing else of the trace.
//!
//! A contract cannot stage constraints (they are code), so it names one of [`STATEMENTS`] and supplies only the
//! public value it claims; [`verify_statement`] is what the `airHost` contract host calls.
//!
//! EXPERIMENTAL and UNAUDITED, as the JS is.
use super::fri::{
    add, domain_of_size, e_add, e_from, e_json, e_mul, e_scale, ev, fri_prove, fri_verify, fs_ext,
    fs_index, fv, h, inv, mul, mverify_ext, mverify_salted, pw, reduce, sub, Layer0, Tree, E,
    EXT_BITS, GRIND_BITS, P,
};
use super::{at, is_num, js_str, len, prop, tag};
use num_bigint::{BigInt, Sign};
use serde_json::{json, Value};

/// `setup(o)`'s input. A zero `blowup`, `nq`, `nc` or `blind_degree` takes the JS default (`o.x || default`).
#[derive(Clone, Copy, Debug, Default)]
pub struct Params {
    pub trace_len: usize,
    pub width: usize,
    pub constraint_deg: usize,
    pub blowup: usize,
    pub nq: usize,
    pub nc: usize,
    pub grind_bits: Option<u32>,
    pub blind_degree: usize,
}

/// The sized proof system (`setup`'s return).
#[derive(Clone, Debug)]
pub struct Ctx {
    pub t: usize,
    pub w: usize,
    pub d: usize,
    pub k: usize,
    pub n: usize,
    pub blowup: usize,
    pub nq: usize,
    pub nc: usize,
    pub grind: u32,
    pub blind_deg: usize,
    /// The generator of the size-T trace subgroup.
    pub g: u64,
    pub dom: Vec<u64>,
    pub coset: Vec<u64>,
    pub shift: u64,
    pub step: usize,
    pub ext_bits: u32,
}

/// How many field elements the FRI transcript and the mask openings reveal (`ZK_REVEALED`).
fn zk_revealed(k: usize, nq: usize, nc: usize) -> usize {
    nq * (k.trailing_zeros() as usize + 1) + nc
}
/// Spare mask coefficients left over after everything the transcript reveals.
const ZK_MARGIN: usize = 64;
/// The coset shift: 31 generates `F_p*`, so the coset is disjoint from every power-of-two subgroup.
const SHIFT: u64 = 31;

/// `setup(o)`: size the proof system for a trace.
pub fn setup(o: &Params) -> Result<Ctx, String> {
    let (t, w, d) = (o.trace_len, o.width, o.constraint_deg);
    let or = |v: usize, dflt: usize| if v == 0 { dflt } else { v };
    let (blowup, nq, nc) = (or(o.blowup, 8), or(o.nq, 100), or(o.nc, 40));
    let grind = o.grind_bits.unwrap_or(GRIND_BITS);
    let blind_deg = or(o.blind_degree, 2 * nc + 8);
    let col_deg = 2 * t - 1 + blind_deg;
    let quotient_deg = d * col_deg - (t - 1);
    let mut k = (quotient_deg + 1).max(col_deg + 1).next_power_of_two();
    while k <= zk_revealed(k, nq, nc) + ZK_MARGIN {
        k <<= 1;
    }
    let n = k * blowup;
    if n > 1 << 22 {
        return Err(format!("air.setup: domain {n} exceeds the practical ceiling (2^22); reduce the trace length or the constraint degree"));
    }
    let g = pw(31, (P - 1) / t as u64);
    let dom = domain_of_size(n);
    if pw(SHIFT, n as u64) == 1 {
        return Err("air.setup: coset shift lies in the domain".into());
    }
    let coset = dom.iter().map(|x| mul(SHIFT, *x)).collect();
    if n % t != 0 {
        return Err("air.setup: trace length must divide the domain".into());
    }
    Ok(Ctx {
        t,
        w,
        d,
        k,
        n,
        blowup,
        nq,
        nc,
        grind,
        blind_deg,
        g,
        dom,
        coset,
        shift: SHIFT,
        step: n / t,
        ext_bits: EXT_BITS,
    })
}

/// A transition constraint `(cur, nxt) -> value`, zero on rows `0..T-2` of a correct trace.
pub type Transition = fn(&[u64], &[u64]) -> u64;

/// A pinned trace cell: the public statement. `value` is kept as given (the transcript absorbs its decimal text);
/// the arithmetic reduces it.
#[derive(Clone, Debug)]
pub struct Cell {
    pub row: usize,
    pub col: usize,
    pub value: BigInt,
}

/// `Z_T(x) = (x^T − 1)/(x − g^(T−1))`.
fn z_transition(ctx: &Ctx, x: u64) -> u64 {
    mul(
        sub(pw(x, ctx.t as u64), 1),
        inv(sub(x, pw(ctx.g, ctx.t as u64 - 1))),
    )
}

fn statement_tag(ctx: &Ctx, n_t: usize, boundary: &[Cell]) -> String {
    let cells: Vec<String> = boundary
        .iter()
        .map(|b| format!("{}/{}/{}", b.row, b.col, b.value))
        .collect();
    format!(
        "zk3|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
        ctx.t,
        ctx.w,
        ctx.d,
        ctx.k,
        ctx.n,
        ctx.blowup,
        ctx.nq,
        ctx.nc,
        ctx.grind,
        ctx.blind_deg,
        n_t,
        cells.join(";")
    )
}

struct Challenges {
    transcript: String,
    alphas: Vec<E>,
    betas: Vec<E>,
    gamma: E,
}

/// `challenges(roots, rootM, ctx, nT, boundary)`; `roots` already as the strings `roots.join(':')` joins.
fn challenges(
    roots: &[String],
    root_m: &str,
    ctx: &Ctx,
    n_t: usize,
    boundary: &[Cell],
) -> Challenges {
    let t = format!(
        "{}:{}:m:{root_m}",
        h(&statement_tag(ctx, n_t, boundary)),
        roots.join(":")
    );
    Challenges {
        alphas: (0..n_t).map(|k| fs_ext(&format!("{t}:alpha{k}"))).collect(),
        betas: (0..boundary.len())
            .map(|j| fs_ext(&format!("{t}:beta{j}")))
            .collect(),
        gamma: fs_ext(&format!("{t}:gamma")),
        transcript: t,
    }
}

/// The composition `Σ α_k·transition_k/Z_T + Σ β_j·(cur[col_j] − value_j)/(x − g^row_j)` at coset point `x`.
fn compose(
    ctx: &Ctx,
    ch: &Challenges,
    transitions: &[Transition],
    boundary: &[Cell],
    x: u64,
    cur: &[u64],
    nxt: &[u64],
) -> E {
    let z_inv = inv(z_transition(ctx, x));
    let mut acc = e_from(0);
    for (k, tr) in transitions.iter().enumerate() {
        acc = e_add(&acc, &e_scale(&ch.alphas[k], mul(tr(cur, nxt), z_inv)));
    }
    for (j, b) in boundary.iter().enumerate() {
        let d = mul(
            sub(cur[b.col], reduce(&b.value)),
            inv(sub(x, pw(ctx.g, b.row as u64))),
        );
        acc = e_add(&acc, &e_scale(&ch.betas[j], d));
    }
    acc
}

fn interp_over_subgroup(values: &[u64], g: u64, t: usize) -> Vec<u64> {
    let (g_inv, t_inv) = (inv(g), inv(t as u64));
    (0..t)
        .map(|k| {
            let step = pw(g_inv, k as u64);
            let (mut acc, mut w) = (0, 1);
            for v in values {
                acc = add(acc, mul(*v, w));
                w = mul(w, step);
            }
            mul(acc, t_inv)
        })
        .collect()
}

fn poly_add(a: &[u64], b: &[u64]) -> Vec<u64> {
    (0..a.len().max(b.len()))
        .map(|i| {
            add(
                a.get(i).copied().unwrap_or(0),
                b.get(i).copied().unwrap_or(0),
            )
        })
        .collect()
}
fn poly_mul(a: &[u64], b: &[u64]) -> Vec<u64> {
    let mut r = vec![0u64; a.len() + b.len() - 1];
    for (i, x) in a.iter().enumerate() {
        for (j, y) in b.iter().enumerate() {
            r[i + j] = add(r[i + j], mul(*x, *y));
        }
    }
    r
}

/// The randomness a proof draws: `n` bytes per call, in the order the JS calls `randomBytes(n)`.
pub trait Rng {
    fn bytes(&mut self, n: usize) -> Result<Vec<u8>, String>;
}
/// The system CSPRNG.
pub struct OsRng;
impl Rng for OsRng {
    fn bytes(&mut self, n: usize) -> Result<Vec<u8>, String> {
        let mut b = vec![0u8; n];
        getrandom::getrandom(&mut b).map_err(|e| format!("air: no system randomness: {e}"))?;
        Ok(b)
    }
}

/// `mod(BigInt('0x' + randomBytes(32).toString('hex')))`.
fn rand_felt(rng: &mut dyn Rng) -> Result<u64, String> {
    Ok(reduce(&BigInt::from_bytes_be(Sign::Plus, &rng.bytes(32)?)))
}

/// `prove(ctx, {trace, transitions, boundary})`, as the JS proof object (BigInts tagged). `trace` is T rows of W
/// field elements; `rng` supplies every blind, salt and mask coefficient.
pub fn prove(
    ctx: &Ctx,
    trace: &[Vec<u64>],
    transitions: &[Transition],
    boundary: &[Cell],
    rng: &mut dyn Rng,
) -> Result<Value, String> {
    let (t, w, n, k, step) = (ctx.t, ctx.w, ctx.n, ctx.k, ctx.step);
    if trace.len() != t {
        return Err(format!(
            "prove: trace has {} rows, expected {t}",
            trace.len()
        ));
    }
    // 1-2. interpolate each column over the trace subgroup and blind it with (x^T − 1)·r(x)
    let mut x_t = vec![0u64; t + 1];
    x_t[t] = 1;
    x_t[0] = P - 1;
    let mut cols = Vec::with_capacity(w);
    for j in 0..w {
        let column: Vec<u64> = trace
            .iter()
            .map(|r| r.get(j).copied().unwrap_or(0) % P)
            .collect();
        let base = interp_over_subgroup(&column, ctx.g, t);
        let r = (0..=ctx.blind_deg)
            .map(|_| rand_felt(rng))
            .collect::<Result<Vec<_>, _>>()?;
        cols.push(poly_add(&base, &poly_mul(&x_t, &r)));
    }
    // 3. evaluate on the coset
    let evals = cols
        .iter()
        .map(|c| super::fri::eval_coset(c, &ctx.dom, ctx.shift))
        .collect::<Result<Vec<_>, _>>()?;
    // 4. salted column commitments, then the mask, committed before any challenge
    let mut salts = Vec::with_capacity(w);
    for _ in 0..w {
        salts.push(
            (0..n)
                .map(|_| rng.bytes(16).map(hex::encode))
                .collect::<Result<Vec<_>, _>>()?,
        );
    }
    let coms: Vec<Tree> = evals
        .iter()
        .zip(&salts)
        .map(|(e, s)| Tree::salted(e, s))
        .collect();
    let roots: Vec<String> = coms.iter().map(|c| c.root().to_string()).collect();
    let mut m_limbs = Vec::with_capacity(4);
    for _ in 0..4 {
        let l = (0..k)
            .map(|_| rand_felt(rng))
            .collect::<Result<Vec<_>, _>>()?;
        m_limbs.push(super::fri::eval_coset(&l, &ctx.dom, ctx.shift)?);
    }
    let m: Vec<E> = (0..n)
        .map(|i| [m_limbs[0][i], m_limbs[1][i], m_limbs[2][i], m_limbs[3][i]])
        .collect();
    let com_m = Tree::ext(&m);
    let ch = challenges(&roots, com_m.root(), ctx, transitions.len(), boundary);
    // 5. compose, then mask
    let dw: Vec<E> = (0..n)
        .map(|i| {
            let ni = (i + step) % n;
            let cur: Vec<u64> = evals.iter().map(|e| e[i]).collect();
            let nxt: Vec<u64> = evals.iter().map(|e| e[ni]).collect();
            let x = ctx.coset[i];
            let acc = compose(ctx, &ch, transitions, boundary, x, &cur, &nxt);
            e_add(&acc, &e_mul(&ch.gamma, &m[i]))
        })
        .collect();
    // 6. the low-degree proof of the masked composition, and the trace and mask openings
    let com_d = Tree::ext(&dw);
    let fri_c = fri_prove(Layer0::Ext(dw.clone()), &ctx.coset, k, ctx.nq, ctx.grind);
    let opens: Vec<Value> = (0..ctx.nc)
        .map(|kk| {
            let i = fs_index(&format!("{}:{}:open{kk}", com_d.root(), ch.transcript), n);
            let ni = (i + step) % n;
            json!({
                "i": i,
                "cur": evals.iter().map(|e| tag(e[i])).collect::<Vec<_>>(),
                "nxt": evals.iter().map(|e| tag(e[ni])).collect::<Vec<_>>(),
                "sCur": salts.iter().map(|s| s[i].clone()).collect::<Vec<_>>(),
                "sNxt": salts.iter().map(|s| s[ni].clone()).collect::<Vec<_>>(),
                "pCur": coms.iter().map(|c| c.path(i)).collect::<Vec<_>>(),
                "pNxt": coms.iter().map(|c| c.path(ni)).collect::<Vec<_>>(),
                "Dv": e_json(&dw[i]), "pD": com_d.path(i),
                "Mv": e_json(&m[i]), "pM": com_m.path(i),
            })
        })
        .collect();
    Ok(json!({
        "roots": roots, "rootM": com_m.root(), "rootD": com_d.root(), "friC": fri_c, "opens": opens,
    }))
}

/// `verify(ctx, {proof, transitions, boundary})` over a staged proof, with the JS verdict (a throw is false).
///
/// Every opened trace value is read as a BigInt: the JS hands each to the transitions, whose arithmetic throws on
/// anything else, and every statement here reads every column.
pub fn verify(ctx: &Ctx, proof: &Value, transitions: &[Transition], boundary: &[Cell]) -> bool {
    verify_inner(ctx, proof, transitions, boundary).unwrap_or(false)
}

fn verify_inner(
    ctx: &Ctx,
    proof: &Value,
    transitions: &[Transition],
    boundary: &[Cell],
) -> Option<bool> {
    let pr = Some(proof);
    let Some(Value::Array(roots)) = prop(pr, "roots") else {
        return Some(false);
    };
    if roots.len() != ctx.w {
        return Some(false);
    }
    let root_m = match prop(pr, "rootM") {
        Some(v @ Value::String(s)) if !s.is_empty() => v,
        _ => return Some(false),
    };
    let fri_c = prop(pr, "friC");
    let root_d = prop(pr, "rootD");
    // `friC.roots[0] !== rootD`: only a string can pass the layer-0 openings FRI checks next, so compare strings.
    match (at(prop(fri_c, "roots"), 0), root_d) {
        (Some(Value::String(a)), Some(Value::String(b))) if a == b => {}
        _ => return Some(false),
    }
    if !fri_verify(fri_c, &ctx.coset, ctx.k, Some(ctx.nq), ctx.grind, true) {
        return Some(false);
    }
    let root_strs: Vec<String> = roots
        .iter()
        .map(|r| match r {
            Value::Null => String::new(),
            r => js_str(Some(r)),
        })
        .collect();
    let ch = challenges(
        &root_strs,
        &js_str(Some(root_m)),
        ctx,
        transitions.len(),
        boundary,
    );
    let root_d_s = js_str(root_d);
    let opens = prop(pr, "opens");
    if len(opens)? != ctx.nc as f64 {
        return Some(false);
    }
    for kk in 0..ctx.nc {
        let o = at(opens, kk);
        let i = fs_index(&format!("{root_d_s}:{}:open{kk}", ch.transcript), ctx.n);
        let ni = (i + ctx.step) % ctx.n;
        if !is_num(prop(o, "i"), i as f64) {
            return Some(false);
        }
        let (s_cur, s_nxt) = (prop(o, "sCur"), prop(o, "sNxt"));
        if !matches!(s_cur, Some(Value::Array(_))) || !matches!(s_nxt, Some(Value::Array(_))) {
            return Some(false);
        }
        let (oc, on) = (prop(o, "cur"), prop(o, "nxt"));
        let (pc, pn) = (prop(o, "pCur"), prop(o, "pNxt"));
        let mut cur = Vec::with_capacity(ctx.w);
        let mut nxt = Vec::with_capacity(ctx.w);
        for j in 0..ctx.w {
            let (c, nx) = (fv(at(oc, j))?, fv(at(on, j))?);
            if !mverify_salted(roots.get(j), &c, at(s_cur, j), i, at(pc, j))
                || !mverify_salted(roots.get(j), &nx, at(s_nxt, j), ni, at(pn, j))
            {
                return Some(false);
            }
            cur.push(c.v);
            nxt.push(nx.v);
        }
        let dv = ev(prop(o, "Dv"))?;
        if !mverify_ext(root_d, &dv, i, prop(o, "pD")) {
            return Some(false);
        }
        let mv = ev(prop(o, "Mv"))?;
        if !mverify_ext(Some(root_m), &mv, i, prop(o, "pM")) {
            return Some(false);
        }
        // a boundary on a column past the opened width reads `o.cur[col]` itself
        for b in boundary {
            if b.col >= ctx.w {
                let extra = fv(at(oc, b.col))?;
                cur.resize(b.col + 1, 0);
                cur[b.col] = extra.v;
            }
        }
        let x = ctx.coset[i];
        let acc = compose(ctx, &ch, transitions, boundary, x, &cur, &nxt);
        if !dv.eq(&e_add(&acc, &e_mul(&ch.gamma, &mv.v))) {
            return Some(false);
        }
    }
    Some(true)
}

// ── Named statements ─────────────────────────────────────────────────────────────────────────────

/// A registered statement: fixed constraints, and the boundary a claimed public value pins.
pub struct Statement {
    pub name: &'static str,
    pub params: Params,
    pub transitions: &'static [Transition],
    pub boundary: fn(&BigInt) -> Vec<Cell>,
    pub describe: &'static str,
}

fn fib_next0(c: &[u64], n: &[u64]) -> u64 {
    sub(n[0], c[1])
}
fn fib_next1(c: &[u64], n: &[u64]) -> u64 {
    sub(n[1], add(c[0], c[1]))
}
fn fib_boundary(claimed: &BigInt) -> Vec<Cell> {
    vec![
        Cell {
            row: 0,
            col: 0,
            value: BigInt::from(1),
        },
        Cell {
            row: 0,
            col: 1,
            value: BigInt::from(1),
        },
        Cell {
            row: 31,
            col: 0,
            value: claimed.clone(),
        },
    ]
}
/// The hash-chain round constant.
pub const RC: u64 = 987_654_321;
fn chain_next(c: &[u64], n: &[u64]) -> u64 {
    sub(n[0], add(mul(mul(c[0], c[0]), c[0]), RC))
}
fn chain_boundary(claimed: &BigInt) -> Vec<Cell> {
    vec![Cell {
        row: 15,
        col: 0,
        value: claimed.clone(),
    }]
}

/// `STATEMENTS`: the registry a contract names a statement from.
pub const STATEMENTS: [Statement; 2] = [
    Statement {
        name: "fib-32",
        params: Params {
            trace_len: 32,
            width: 2,
            constraint_deg: 1,
            blowup: 0,
            nq: 0,
            nc: 0,
            grind_bits: None,
            blind_degree: 0,
        },
        transitions: &[fib_next0, fib_next1],
        boundary: fib_boundary,
        describe: "Fibonacci, 32 rows from (1,1)",
    },
    Statement {
        name: "hashchain-16",
        params: Params {
            trace_len: 16,
            width: 1,
            constraint_deg: 3,
            blowup: 0,
            nq: 0,
            nc: 0,
            grind_bits: None,
            blind_degree: 0,
        },
        transitions: &[chain_next],
        boundary: chain_boundary,
        describe: "knowledge of a 16-round x^3+RC chain preimage",
    },
];

/// The statement registered under `name`.
pub fn statement(name: &str) -> Option<&'static Statement> {
    STATEMENTS.iter().find(|s| s.name == name)
}

/// `statementCtx(name)`.
pub fn statement_ctx(name: &str) -> Option<Ctx> {
    statement(name).and_then(|s| setup(&s.params).ok())
}

/// `verifyStatement(name, proof, claimed)`: false for an unknown name, a malformed proof or an unsupported claim.
/// `name` is the property key the JS looks the statement up by (`String(statement)`).
pub fn verify_statement(name: &str, proof: &Value, claimed: &BigInt) -> bool {
    let Some(st) = statement(name) else {
        return false;
    };
    let Ok(ctx) = setup(&st.params) else {
        return false;
    };
    verify(&ctx, proof, st.transitions, &(st.boundary)(claimed))
}
