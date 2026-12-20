//! `mayo-c/` is a copy of part of `packages/identity/mayo-cube/`, the C the JS node's WASM artifact is built from.
//! Every file in it must be byte-identical to its original, so the two nodes sign with the same code. Skipped where
//! the monorepo is absent (inside the published crate).

use std::path::{Path, PathBuf};

fn files(dir: &Path, base: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            files(&p, base, out);
        } else {
            out.push(p.strip_prefix(base).unwrap().to_path_buf());
        }
    }
}

#[test]
fn vendored_mayo_matches_the_js_source() {
    let here = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let ours = here.join("mayo-c");
    let theirs = here.join("../../packages/identity/mayo-cube");
    if !theirs.exists() {
        if std::env::var("XMBL_INTEROP_REQUIRED").as_deref() == Ok("1") {
            panic!("XMBL_INTEROP_REQUIRED=1 but packages/identity/mayo-cube is missing");
        }
        eprintln!("skipping: no monorepo");
        return;
    }
    let mut list = Vec::new();
    files(&ours, &ours, &mut list);
    list.retain(|p| p != Path::new("README.md"));
    assert!(list.len() >= 24, "{list:?}");
    for f in &list {
        let a = std::fs::read(ours.join(f)).unwrap();
        let b = std::fs::read(theirs.join(f)).unwrap_or_else(|e| panic!("{}: {e}", f.display()));
        assert!(
            a == b,
            "mayo-c/{} differs from packages/identity/mayo-cube/{}",
            f.display(),
            f.display()
        );
    }
}
