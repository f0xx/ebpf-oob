use std::path::PathBuf;
use std::process::Command;

fn clang() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("CLANG") {
        return Some(PathBuf::from(path));
    }
    let candidates = [
        "/usr/bin/clang",
        "/usr/lib/llvm/22/bin/clang",
        "/usr/lib/llvm/21/bin/clang",
        "/usr/lib/llvm/20/bin/clang",
        "/usr/lib/llvm/19/bin/clang",
    ];
    candidates
        .into_iter()
        .map(PathBuf::from)
        .find(|path| path.exists())
}

fn main() {
    println!("cargo:rustc-link-search=native=/usr/lib64");
    println!("cargo:rustc-link-search=native=/usr/local/lib");
    println!("cargo:rustc-link-search=native=/usr/local/lib/ebpf-oob");
    println!("cargo:rerun-if-changed=probe.bpf.c");
    println!("cargo:rerun-if-changed=probe.bpf.o");
    let out = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    let dest = out.join("probe.bpf.o");
    if let Some(clang) = clang() {
        let status = Command::new(clang)
            .args([
                "-O2",
                "-g",
                "-target",
                "bpf",
                "-D__TARGET_ARCH_x86",
                "-I/usr/include",
                "-c",
                "probe.bpf.c",
                "-o",
            ])
            .arg(&dest)
            .status()
            .expect("run clang");
        if status.success() {
            return;
        }
    }
    std::fs::copy("probe.bpf.o", dest).expect("prebuilt probe.bpf.o");
}
