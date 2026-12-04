// Compile the C shim to LLVM bitcode; bpf-linker links it into the Rust object.
fn main() {
    println!("cargo:rerun-if-changed=shim/skb.c");
    if std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() != Ok("bpf") {
        return;
    }
    let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap()).join("skb.bc");
    let status = std::process::Command::new("clang")
        .args(["-target", "bpfel", "-O2", "-g", "-emit-llvm", "-c", "shim/skb.c", "-o"])
        .arg(&out)
        .status()
        .expect("run clang");
    assert!(status.success(), "shim compilation failed");
    println!("cargo:rustc-link-arg={}", out.display());
}
