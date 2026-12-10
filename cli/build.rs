fn main() {
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os == "macos" {
        println!("cargo:rerun-if-changed=src/fido_agent_cmd/macos_hid_shim.c");
        cc::Build::new()
            .file("src/fido_agent_cmd/macos_hid_shim.c")
            .flag("-fblocks")
            .flag_if_supported("-Wno-nullability-completeness")
            .compile("p43_hid_shim");

        // IOHIDUserDevice (IOKit) and CoreFoundation/dispatch.
        println!("cargo:rustc-link-lib=framework=IOKit");
        println!("cargo:rustc-link-lib=framework=CoreFoundation");
    }
}
