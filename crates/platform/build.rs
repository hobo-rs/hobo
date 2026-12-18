fn main() {
    println!("cargo:rerun-if-env-changed=HOBO_HELPERS");
    println!("cargo:rustc-check-cfg=cfg(hobo_embedded)");
    if let Some(base) = std::env::var_os("HOBO_HELPERS") {
        for arch in ["x86_64", "aarch64"] {
            let path = std::path::Path::new(&base)
                .join(format!("{arch}-unknown-linux-musl/release/hobo-target"));
            assert!(
                path.is_file(),
                "build both Linux helpers with cargo xtask build"
            );
            println!("cargo:rerun-if-changed={}", path.display());
            println!("cargo:rustc-env=HOBO_{arch}={}", path.display());
        }
        println!("cargo:rustc-cfg=hobo_embedded");
    }
}
