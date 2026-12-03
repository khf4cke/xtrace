fn main() -> Result<(), wdk_build::ConfigError> {
    // IoCreateDeviceSecure (WdmlibIoCreateDeviceSecure) は wdmsec.lib に入っている
    println!("cargo::rustc-link-lib=wdmsec");
    // バインディング生成と /DRIVER /INTEGRITYCHECK などのリンカ設定
    wdk_build::configure_wdk_binary_build()
}
