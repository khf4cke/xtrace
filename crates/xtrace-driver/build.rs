use std::path::PathBuf;

use wdk_build::{ApiSubset, BuilderExt, Config};

fn main() -> Result<(), wdk_build::ConfigError> {
    // IoCreateDeviceSecure (WdmlibIoCreateDeviceSecure) は wdmsec.lib に入っている
    println!("cargo::rustc-link-lib=wdmsec");
    println!("cargo::rustc-link-lib=fltmgr");
    // WFP (コールアウト fwpsk / 管理 fwpmk) と NDIS (NET_BUFFER_LIST) は fwpkclnt.lib / ndis.lib
    println!("cargo::rustc-link-lib=fwpkclnt");
    println!("cargo::rustc-link-lib=ndis");
    generate_flt_bindings()?;
    generate_wfp_bindings()?;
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

/// wdk-sys に無い WFP (fwpsk.h / fwpmk.h とその型) と NDIS の NET_BUFFER_LIST 周りのバインディングを生成する。
/// レイヤーなどの GUID (DEFINE_GUID) は出てこないので wfp.rs に手で書く
fn generate_wfp_bindings() -> Result<(), wdk_build::ConfigError> {
    let config = Config::from_env_auto()?;
    let header = config.bindgen_header_contents([ApiSubset::Base])?
        + "#define NDIS_SUPPORT_NDIS6 1\n#define NDIS630 1\n#include <ndis.h>\n#include <fwpsk.h>\n#include <fwpmk.h>\n";
    let out = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR")).join("wfp.rs");
    bindgen::Builder::wdk_default(&config)?
        .header_contents("wfp-input.h", &header)
        .allowlist_file("(?i).*[\\\\/]fwp[a-z]*\\.h")
        .allowlist_file("(?i).*[\\\\/]iketypes\\.h")
        .allowlist_file("(?i).*[\\\\/]ipsectypes\\.h")
        .allowlist_file("(?i).*[\\\\/]ndis[\\\\/]nbl[a-z0-9]*\\.h")
        .allowlist_file("(?i).*[\\\\/]ndis[\\\\/]mdlapi\\.h")
        .allowlist_file("(?i).*[\\\\/]ws2def\\.h")
        .allowlist_file("(?i).*[\\\\/]ws2ipdef\\.h")
        .allowlist_file("(?i).*[\\\\/]in6addr\\.h")
        .allowlist_file("(?i).*[\\\\/]inaddr\\.h")
        // 参照先の型 (NDIS_HANDLE、IF_LUID など) も出すが、wdk-sys にあるもの (wdm.h など) は出さない
        .blocklist_file("(?i).*[\\\\/](wdm|ntddk|ntdef|basetsd|guiddef|ntstatus|ntifs|fltkernel|bugcodes|ntiologc|winnt|vadefs|excpt|stdarg|stddef|sal|specstrings[a-z_]*|concurrencysal|driverspecs|kernelspecs|ctype|string|limits|stdlib|crtdefs|corecrt[a-z_]*|vcruntime[a-z_]*|mmintrin|emmintrin|xmmintrin|intrin[a-z0-9]*)\\.h")
        .generate()
        .expect("WFP bindings should generate")
        .write_to_file(&out)
        .expect("write wfp.rs");
    Ok(())
}
