fn main() -> Result<(), wdk_build::ConfigError> {
    // WDK のヘッダからバインディングを生成し、/DRIVER /INTEGRITYCHECK などのリンカ設定を行う
    wdk_build::configure_wdk_binary_build()
}
