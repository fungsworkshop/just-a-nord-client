use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=resources/nordlite.manifest");
    println!("cargo:rerun-if-changed=resources/nordlite.rc");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();

    if target_env == "msvc" {
        let manifest = manifest_dir.join("resources").join("nordlite.manifest");
        println!("cargo:rustc-link-arg=/MANIFEST:EMBED");
        println!("cargo:rustc-link-arg=/MANIFESTINPUT:{}", manifest.display());
    } else if target_env == "gnu" {
        let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
        let res_obj = out_dir.join("nordlite_res.o");
        let rc_file = manifest_dir.join("resources").join("nordlite.rc");
        let status = Command::new("x86_64-w64-mingw32-windres")
            .args(["-O", "coff", "-i"])
            .arg(&rc_file)
            .arg("-o")
            .arg(&res_obj)
            .status()
            .expect("failed to invoke x86_64-w64-mingw32-windres");
        assert!(status.success(), "x86_64-w64-mingw32-windres failed");
        println!("cargo:rustc-link-arg={}", res_obj.display());
    }
}
