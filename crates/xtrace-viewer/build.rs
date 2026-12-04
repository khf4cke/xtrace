//! リリースビルドの exe に「管理者として実行」のマニフェストを埋め込む。
//! DB (C:\ProgramData\xtrace) は SYSTEM と Administrators しか読めないため。
//! デバッグビルドは開発中に UAC が出ないよう埋め込まない (コピーした DB を指定して使う)。

use embed_manifest::{embed_manifest, manifest::ExecutionLevel, new_manifest};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_WINDOWS").is_ok()
        && std::env::var("PROFILE").as_deref() == Ok("release")
    {
        embed_manifest(
            new_manifest("xtrace-viewer")
                .requested_execution_level(ExecutionLevel::RequireAdministrator),
        )
        .expect("embedding manifest");
    }
}
