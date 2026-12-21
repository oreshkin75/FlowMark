use std::{env, path::PathBuf, process::Command};
fn main() {
    for file in ["FlowMark.rc", "FlowMark.manifest", "FlowMark.ico"] {
        println!("cargo:rerun-if-changed={file}")
    }
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let msvc = env::var("CARGO_CFG_TARGET_ENV").unwrap() == "msvc";
    let path = out.join(if msvc { "flow.res" } else { "flow.o" });
    let status = if msvc {
        Command::new("rc.exe")
            .args(["/nologo", "/fo"])
            .arg(&path)
            .arg("FlowMark.rc")
            .status()
    } else {
        Command::new("windres.exe")
            .args(["-i", "FlowMark.rc", "-O", "coff", "-o"])
            .arg(&path)
            .status()
    };
    assert!(status.expect("Missing Windows resource compiler").success());
    println!("cargo:rustc-link-arg={}", path.display());
}
