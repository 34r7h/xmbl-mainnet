//! With feature `mayo`: compile the vendored MAYO-C in `mayo-c/` exactly as packages/identity/build-mayo-cube-wasm.sh
//! compiles it for the JS node: the same nine sources, `MAYO_VARIANT=MAYO_1`, `MAYO_BUILD_TYPE_OPT`, and the generic
//! (portable C) arithmetic on every target, never the NEON or AVX2 paths.

fn main() {
    #[cfg(feature = "mayo")]
    mayo();
}

#[cfg(feature = "mayo")]
fn mayo() {
    let d = std::path::Path::new("mayo-c");
    let sources = [
        "src/mayo.c",
        "src/arithmetic.c",
        "src/params.c",
        "src/mayo_1/api.c",
        "src/common/fips202.c",
        "src/common/aes_c.c",
        "src/common/aes128ctr.c",
        "src/common/mem.c",
        "src/common/randombytes_system.c",
    ];
    let mut b = cc::Build::new();
    for s in sources {
        b.file(d.join(s));
    }
    for i in ["include", "src", "src/common", "src/generic", "src/mayo_1"] {
        b.include(d.join(i));
    }
    b.define("MAYO_VARIANT", "MAYO_1")
        .define("MAYO_BUILD_TYPE_OPT", None)
        .opt_level(2)
        .warnings(false)
        .compile("xmbl_mayo1");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        println!("cargo:rustc-link-lib=advapi32");
    }
    println!("cargo:rerun-if-changed=mayo-c");
    println!("cargo:rerun-if-changed=build.rs");
}
