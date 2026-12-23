use std::env;
use std::path::PathBuf;
use std::process::Command;

fn find_msvc_rc() -> Option<PathBuf> {
    if let Ok(output) = Command::new("where").arg("rc.exe").output() {
        if output.status.success() {
            if let Some(first) = String::from_utf8_lossy(&output.stdout)
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty())
            {
                return Some(PathBuf::from(first));
            }
        }
    }
    let kits = PathBuf::from(r"C:\Program Files (x86)\Windows Kits\10\bin");
    let entries = std::fs::read_dir(kits).ok()?;
    let mut versions: Vec<PathBuf> = entries
        .filter_map(|e| e.ok())
        .map(|e| e.path().join("x64").join("rc.exe"))
        .filter(|p| p.is_file())
        .collect();
    versions.sort();
    versions.pop()
}

fn main() {
    println!("cargo:rerun-if-changed=resources/app.manifest");
    println!("cargo:rerun-if-changed=resources/app.rc");
    println!("cargo:rerun-if-changed=resources/app.ico");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let res_dir = manifest_dir.join("resources");
    let rc_file = res_dir.join("app.rc");

    if target_env == "msvc" {
        let manifest = res_dir.join("app.manifest");
        println!("cargo:rustc-link-arg=/MANIFEST:EMBED");
        println!("cargo:rustc-link-arg=/MANIFESTINPUT:{}", manifest.display());

        if let Some(rc_exe) = find_msvc_rc() {
            let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
            let res_file = out_dir.join("app.res");
            let status = Command::new(rc_exe)
                .arg("/nologo")
                .arg("/fo")
                .arg(&res_file)
                .arg(&rc_file)
                .current_dir(&res_dir)
                .status();
            if let Ok(st) = status {
                if st.success() {
                    println!("cargo:rustc-link-arg={}", res_file.display());
                } else {
                    println!("cargo:warning=rc.exe failed; exe icon/version resource skipped");
                }
            }
        } else {
            println!("cargo:warning=rc.exe not found; exe icon/version resource skipped");
        }
    } else if target_env == "gnu" {
        let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
        let res_obj = out_dir.join("app_res.o");
        let status = Command::new("x86_64-w64-mingw32-windres")
            .args(["-DINCLUDE_MANIFEST", "-O", "coff", "-i"])
            .arg(&rc_file)
            .arg("-o")
            .arg(&res_obj)
            .current_dir(&res_dir)
            .status()
            .expect("failed to invoke x86_64-w64-mingw32-windres");
        assert!(status.success(), "x86_64-w64-mingw32-windres failed");
        println!("cargo:rustc-link-arg={}", res_obj.display());
    }
}
