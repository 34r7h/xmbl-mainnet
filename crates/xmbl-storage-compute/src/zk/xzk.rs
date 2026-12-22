//! xzk (packages/zero-knowledge/src/xzk.js): a blinded degree-bounded curve committed by FRI, proven to pass
//! through public anchor points and one derived point `(derivedX, derivedY)` without revealing its secret points.
//!
//! EXPERIMENTAL and UNAUDITED, as the JS is.
use super::fri::{
    add, domain_of_size, fri_prove, fri_verify, fv, h, interpolate, inv, mul, mverify, poly_eval,
    reduce, sub, Layer0, Tree, GRIND_BITS,
};
use super::{at, is_num, js_str, prop, tag};
use num_bigint::BigInt;
use serde_json::{json, Value};

/// The verifier's agreed parameters (`setup(opts)`).
#[derive(Clone, Debug)]
pub struct Ctx {
    pub k: usize,
    pub n: usize,
    pub nq: usize,
    pub nc: usize,
    pub grind: u32,
    pub dom: Vec<u64>,
}

impl Default for Ctx {
    /// `setup({})`: K = 32, N = 512, 88 queries, 32 constraint checks, 20 grind bits.
    fn default() -> Ctx {
        Ctx::new(32, 512, 88, 32, GRIND_BITS)
    }
}

impl Ctx {
    pub fn new(k: usize, n: usize, nq: usize, nc: usize, grind: u32) -> Ctx {
        Ctx {
            k,
            n,
            nq,
            nc,
            grind,
            dom: domain_of_size(n),
        }
    }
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
fn poly_sub(a: &[u64], b: &[u64]) -> Vec<u64> {
    (0..a.len().max(b.len()))
        .map(|i| {
            sub(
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
fn trim(a: &[u64]) -> Vec<u64> {
    let mut c = a.to_vec();
    while c.len() > 1 && c[c.len() - 1] == 0 {
        c.pop();
    }
    c
}
fn vanishing(roots: &[u64]) -> Vec<u64> {
    roots
        .iter()
        .fold(vec![1u64], |v, r| poly_mul(&v, &[sub(0, *r), 1]))
}
/// `polyDivmod(a, b).q`, with the JS's 4096-step cap.
fn poly_div(a: &[u64], b: &[u64]) -> Vec<u64> {
    let b = trim(b);
    let mut q = vec![0u64; 1.max((a.len() + 1).saturating_sub(b.len()))];
    let mut r = trim(a);
    let b_inv = inv(b[b.len() - 1]);
    for _ in 0..4096 {
        r = trim(&r);
        if r.len() < b.len() || (r.len() == 1 && r[0] == 0) {
            break;
        }
        let sh = r.len() - b.len();
        let c = mul(r[r.len() - 1], b_inv);
        q[sh] = c;
        for (i, bi) in b.iter().enumerate() {
            r[sh + i] = sub(r[sh + i], mul(c, *bi));
        }
    }
    trim(&q)
}

/// `fsIdx(t, N, n)`: `n` constraint positions below `N`.
fn fs_idx(t: &str, n_dom: usize, n: usize) -> Vec<usize> {
    (0..n)
        .map(|i| {
            let hx = h(&format!("{t}:c{i}"));
            (u64::from_str_radix(&hx[..12], 16).unwrap_or(0) % n_dom as u64) as usize
        })
        .collect()
}

fn hex_mod(hx: &str) -> u64 {
    BigInt::parse_bytes(hx.as_bytes(), 16).map_or(0, |b| reduce(&b))
}

/// `blindCoeffs(blindDegree, blindSeed)`: `blindDegree + 1` coefficients, from the seed when one is given (tests
/// only: a seeded blind is publicly recomputable) and from the system CSPRNG otherwise.
fn blind_coeffs(blind_degree: usize, seed: Option<&str>) -> Result<Vec<u64>, String> {
    let n = blind_degree + 1;
    match seed {
        Some(s) => Ok((0..n)
            .map(|i| hex_mod(&h(&format!("xzk:blind:{s}:{i}"))))
            .collect()),
        None => {
            let mut rb = vec![0u8; 32 * n];
            getrandom::getrandom(&mut rb).map_err(|e| format!("xzk: no system randomness: {e}"))?;
            Ok(rb.chunks(32).map(|c| hex_mod(&hex::encode(c))).collect())
        }
    }
}

/// A field point `(x, y)`.
pub type Pt = (u64, u64);

/// `blindedCurve(ctx, {publicPoints, secretPoints, derivedX, blindDegree, blindSeed})` → `(Pt, derivedY)`: the
/// interpolant through public then secret points, plus `Z_R · B` for a fresh blind `B` (so the public points and
/// the derived point stay on it).
pub fn blinded_curve(
    public: &[Pt],
    secret: &[Pt],
    derived_x: u64,
    blind_degree: usize,
    blind_seed: Option<&str>,
) -> Result<(Vec<u64>, u64), String> {
    let xs: Vec<u64> = public.iter().chain(secret).map(|q| q.0).collect();
    let ys: Vec<u64> = public.iter().chain(secret).map(|q| q.1).collect();
    let p = interpolate(&xs, &ys);
    let derived_y = poly_eval(&p, derived_x);
    let mut rxs: Vec<u64> = public.iter().map(|q| q.0).collect();
    rxs.push(derived_x);
    let zr = vanishing(&rxs);
    let b = blind_coeffs(blind_degree, blind_seed)?;
    Ok((poly_add(&p, &poly_mul(&zr, &b)), derived_y))
}

/// `prove(ctx, {Pt, publicPoints, derivedX, derivedY})`, as the JS proof object (BigInts tagged).
pub fn prove(ctx: &Ctx, pt: &[u64], public: &[Pt], derived_x: u64, derived_y: u64) -> Value {
    let mut rxs: Vec<u64> = public.iter().map(|q| q.0).collect();
    let mut rys: Vec<u64> = public.iter().map(|q| q.1).collect();
    rxs.push(derived_x);
    rys.push(derived_y);
    let ir = interpolate(&rxs, &rys);
    let zr = vanishing(&rxs);
    let c = poly_div(&poly_sub(pt, &ir), &zr);
    let ev_p: Vec<u64> = ctx.dom.iter().map(|x| poly_eval(pt, *x)).collect();
    let ev_c: Vec<u64> = ctx.dom.iter().map(|x| poly_eval(&c, *x)).collect();
    let (com_p, com_c) = (Tree::base(&ev_p), Tree::base(&ev_c));
    let idxs = fs_idx(&format!("{}:{}", com_p.root(), com_c.root()), ctx.n, ctx.nc);
    let cons: Vec<Value> = idxs
        .iter()
        .map(|&i| {
            json!({ "i": i, "Pv": tag(ev_p[i]), "Cv": tag(ev_c[i]), "pP": com_p.path(i), "pC": com_c.path(i) })
        })
        .collect();
    json!({
        "rootP": com_p.root(), "rootC": com_c.root(),
        "friP": fri_prove(Layer0::Base(ev_p.clone()), &ctx.dom, ctx.k, ctx.nq, ctx.grind),
        "friC": fri_prove(Layer0::Base(ev_c.clone()), &ctx.dom, ctx.k, ctx.nq, ctx.grind),
        "cons": cons,
    })
}

/// `verify(ctx, {proof, publicPoints, derivedX, derivedY})` over staged JSON, with the JS verdict (a throw is false).
pub fn verify(
    ctx: &Ctx,
    proof: &Value,
    public_points: &Value,
    derived_x: &BigInt,
    derived_y: &BigInt,
) -> bool {
    verify_inner(ctx, proof, public_points, derived_x, derived_y).unwrap_or(false)
}

fn verify_inner(
    ctx: &Ctx,
    proof: &Value,
    public_points: &Value,
    dx: &BigInt,
    dy: &BigInt,
) -> Option<bool> {
    // `publicPoints.map((q) => q.x)`: an array, each point's x and y BigInts (the interpolation does arithmetic
    // on every one of them as soon as there is a single public point).
    let Value::Array(pts) = public_points else {
        return None;
    };
    let mut rxs = Vec::with_capacity(pts.len() + 1);
    let mut rys = Vec::with_capacity(pts.len() + 1);
    for q in pts {
        rxs.push(fv(prop(Some(q), "x"))?.v);
        rys.push(fv(prop(Some(q), "y"))?.v);
    }
    rxs.push(reduce(dx));
    rys.push(reduce(dy));
    let ir = interpolate(&rxs, &rys);
    let zr = vanishing(&rxs);
    let proof = Some(proof);
    let (fri_p, fri_c) = (prop(proof, "friP"), prop(proof, "friC"));
    let (root_p, root_c) = (prop(proof, "rootP"), prop(proof, "rootC"));
    // `friP.roots[0] !== rootP`: only a string root can pass the openings that follow, so compare as strings.
    let same = |fri: Option<&Value>, root: Option<&Value>| match (at(prop(fri, "roots"), 0), root) {
        (Some(Value::String(a)), Some(Value::String(b))) => a == b,
        _ => false,
    };
    if !same(fri_p, root_p) || !same(fri_c, root_c) {
        return Some(false);
    }
    if !fri_verify(fri_p, &ctx.dom, ctx.k, Some(ctx.nq), ctx.grind, false)
        || !fri_verify(fri_c, &ctx.dom, ctx.k, Some(ctx.nq), ctx.grind, false)
    {
        return Some(false);
    }
    let idxs = fs_idx(
        &format!("{}:{}", js_str(root_p), js_str(root_c)),
        ctx.n,
        ctx.nc,
    );
    let cons = prop(proof, "cons");
    for (k, &i) in idxs.iter().enumerate() {
        let c = at(cons, k);
        let z = ctx.dom[i];
        if !is_num(prop(c, "i"), i as f64) {
            return Some(false);
        }
        let (pv, cv) = (fv(prop(c, "Pv"))?, fv(prop(c, "Cv"))?);
        if !mverify(root_p, &pv, i, prop(c, "pP")) || !mverify(root_c, &cv, i, prop(c, "pC")) {
            return Some(false);
        }
        if sub(pv.v, poly_eval(&ir, z)) != mul(poly_eval(&zr, z), cv.v) {
            return Some(false);
        }
    }
    Some(true)
}
