use std::env;
use std::path::PathBuf;

fn main() {
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();

    if target_os == "windows" && target_env == "msvc" {
        let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
        let out_manifest = out_dir.join("sweeprs-gui.manifest");
        // Write into OUT_DIR (always a local Windows path) so mt.exe never chokes on \\wsl.localhost UNC paths.
        std::fs::write(&out_manifest, include_bytes!("sweeprs-gui.manifest"))
            .expect("failed to write sweeprs-gui.manifest to OUT_DIR");
        println!("cargo:rerun-if-changed=sweeprs-gui.manifest");
        // Embed Common-Controls v6 manifest so tray-icon/muda (`muda-common-controls-v6`)
        // resolves TaskDialogIndirect & SetWindowSubclass in comctl32.dll v6.
        println!("cargo:rustc-link-arg-bins=/MANIFEST:EMBED");
        println!(
            "cargo:rustc-link-arg-bins=/MANIFESTINPUT:{}",
            out_manifest.display()
        );
    }
}
