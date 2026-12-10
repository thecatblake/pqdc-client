//! With the `link` feature: compile the Lean modules behind EthLib's SHA-256
//! export to C with EthLib's own toolchain, build them with the C shim, and
//! link the shared Lean runtime.
//!
//! This calls `lean` directly instead of `lake build Exports`. The three
//! modules import nothing outside the Lean core, so the spike needs neither
//! Mathlib nor a build inside the EthLib checkout, which stays untouched.

use std::{
    env,
    path::{Path, PathBuf},
    process::Command,
};

/// In dependency order.
const MODULES: [&str; 3] =
    ["Cryptography/Hash/Padding", "Cryptography/Hash/Sha256", "Cryptography/Exports/Sha256"];

fn run(command: &mut Command) -> String {
    let output = command.output().unwrap_or_else(|e| panic!("cannot run {command:?}: {e}"));
    assert!(
        output.status.success(),
        "{command:?} failed:\n{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().to_string()
}

fn main() {
    println!("cargo:rerun-if-env-changed=ETHLIB_DIR");
    println!("cargo:rerun-if-changed=c/shim.c");
    if env::var_os("CARGO_FEATURE_LINK").is_none() {
        return;
    }
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let ethlib = env::var_os("ETHLIB_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| manifest.join("../../../EthLib"));
    let ethlib = ethlib
        .canonicalize()
        .unwrap_or_else(|_| panic!("no EthLib checkout at {}; set ETHLIB_DIR", ethlib.display()));
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());

    // Run in the checkout so that elan selects the toolchain EthLib pins.
    let lean = |args: &[&str]| run(Command::new("lean").args(args).current_dir(&ethlib).env("LEAN_PATH", &out));
    let prefix = PathBuf::from(lean(&["--print-prefix"]));

    let mut build = cc::Build::new();
    build.include(prefix.join("include")).file("c/shim.c").warnings(false);
    for module in MODULES {
        let source = format!("EthLib/{module}.lean");
        println!("cargo:rerun-if-changed={}", ethlib.join(&source).display());
        let stem = out.join("EthLib").join(module);
        std::fs::create_dir_all(stem.parent().unwrap()).unwrap();
        let path = |ext: &str| stem.with_extension(ext).to_str().unwrap().to_string();
        lean(&["-o", &path("olean"), "-i", &path("ilean"), "-c", &path("c"), &source]);
        build.file(Path::new(&path("c")));
    }
    build.compile("pqdc_ethlib_lean");

    let lib = prefix.join("lib/lean");
    println!("cargo:rustc-link-search=native={}", lib.display());
    println!("cargo:rustc-link-lib=dylib=leanshared");
    // For this crate's own tests and examples. A binary elsewhere needs the same
    // rpath (or the runtime bundled next to it).
    println!("cargo:rustc-link-arg=-Wl,-rpath,{}", lib.display());
    println!("cargo:lean-lib-dir={}", lib.display());
}
