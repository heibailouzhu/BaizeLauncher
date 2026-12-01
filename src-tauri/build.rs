//! Tauri 构建脚本。
//!
//! 只有启用 `tauri-app` feature 时才调用 `tauri_build::build()`；
//! `--no-default-features` 下是空操作，这样 `cargo test` 不需要
//! 任何 Tauri 系统依赖（WebView / WebKitGTK 等）也能跑全部后端测试。

#[cfg(feature = "tauri-app")]
fn main() {
    tauri_build::build();
}

#[cfg(not(feature = "tauri-app"))]
fn main() {}
