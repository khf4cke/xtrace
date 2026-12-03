use std::path::PathBuf;

use wdk_build::{ApiSubset, BuilderExt, Config};

fn main() -> Result<(), wdk_build::ConfigError> {
    // IoCreateDeviceSecure (WdmlibIoCreateDeviceSecure) は wdmsec.lib に入っている
    println!("cargo::rustc-link-lib=wdmsec");
    println!("cargo::rustc-link-lib=fltmgr");
    generate_flt_bindings()?;
    // バインディング生成と /DRIVER /INTEGRITYCHECK などのリンカ設定
    wdk_build::configure_wdk_binary_build()
}

/// wdk-sys に無い Filter Manager (fltKernel.h) と ntifs.h のバインディングを生成する。
/// wdk-sys と重複しないよう、この 2 ファイルで定義されたものだけを出力する。
fn generate_flt_bindings() -> Result<(), wdk_build::ConfigError> {
    let config = Config::from_env_auto()?;
    let header = config.bindgen_header_contents([ApiSubset::Base])? + "#include <fltKernel.h>\n";
    let out = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR")).join("flt.rs");
    bindgen::Builder::wdk_default(&config)?
        .header_contents("flt-input.h", &header)
        .allowlist_file("(?i).*[\\\\/]fltkernel\\.h")
        .allowlist_file("(?i).*[\\\\/]fltuserstructures\\.h")
        .allowlist_file("(?i).*[\\\\/]ntifs\\.h")
        .allowlist_recursively(false)
        .generate()
        .expect("fltKernel bindings should generate")
        .write_to_file(&out)
        .expect("write flt.rs");
    Ok(())
}
