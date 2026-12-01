//! Baize Launcher —— Mac 独立代理启动器（Tauri v2）。
//!
//! Phase 0–5：脚手架 + SQLite + 扫描添加 + 代理档案 + 翻译器 +
//! 启动 + 测通 + 简化版 UI（2026-11-25 起内置模板与三层匹配已整个去掉；
//! 默认只注 env，高级里「添加 --proxy-server 参数」默认勾选、按所选档案自动生成，
//! --disable-gpu 等仍由用户在高级里手填）。
//! - 默认 feature `tauri-app`：跑完整 Tauri 应用（需要系统 WebView）。
//! - `--no-default-features`：只跑核心逻辑 + dev CLI（见 main.rs），
//!   不需要任何 Tauri 系统依赖，本 Linux VM 上可验证全部后端。

pub mod commands;
pub mod db;
pub mod detector;
pub mod launcher;
pub mod prober;
pub mod redact;
pub mod scanner;
pub mod secret_store;
pub mod translator;

pub use commands::AppState;

use std::path::PathBuf;

/// 开发期数据目录：`<工程根>/.dev-data/`（Linux 开发期，
/// 任务书明确标注的 dev 路径；正式发布用 Tauri app_data_dir）。
/// 工程根 = CARGO_MANIFEST_DIR 的父目录（manifest 在 src-tauri/ 下时）；
/// 非 cargo 启动时退回当前目录。
pub fn dev_data_dir() -> PathBuf {
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."));
    let root = if manifest_dir.file_name().and_then(|n| n.to_str()) == Some("src-tauri") {
        manifest_dir.parent().map(PathBuf::from).unwrap_or(manifest_dir)
    } else {
        manifest_dir
    };
    root.join(".dev-data")
}

/// 开发期默认库路径：`<工程>/.dev-data/launcher.db`。
pub fn dev_db_path() -> PathBuf {
    dev_data_dir().join("launcher.db")
}

/// 解析数据库路径：环境变量 `BAIZE_LAUNCHER_DB_PATH` 优先（测试与
/// dev CLI 覆盖用），否则调用方传入的默认路径。
pub fn resolve_db_path(default: PathBuf) -> PathBuf {
    match std::env::var("BAIZE_LAUNCHER_DB_PATH") {
        Ok(p) if !p.trim().is_empty() => PathBuf::from(p),
        _ => default,
    }
}

/// 启动完整 Tauri v2 应用（仅 `tauri-app` feature）。
#[cfg(feature = "tauri-app")]
pub fn run_tauri() -> anyhow::Result<()> {
    use tauri::Manager;

    tauri::Builder::default()
        .setup(|app| {
            // 数据库放 Tauri app_data_dir；BAIZE_LAUNCHER_DB_PATH 可覆盖。
            let db_path = match app.path().app_data_dir() {
                Ok(d) => resolve_db_path(d.join("launcher.db")),
                Err(_) => resolve_db_path(dev_db_path()),
            };
            let state = AppState::open(&db_path)?;
            println!("baize-launcher: 数据库 {}", db_path.display());
            app.manage(state);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            ping,
            get_db_status,
            scan_apps,
            list_apps,
            get_app,
            add_app,
            remove_app,
            list_profiles,
            create_profile,
            update_profile,
            delete_profile,
            test_profile,
            get_config,
            save_config,
            check_running,
            launch_app,
            quit_app,
            probe_app,
            list_logs,
            prune_logs
        ])
        .run(tauri::generate_context!())
        .map_err(|e| anyhow::anyhow!("Tauri 启动失败：{e}"))
}

/// Tauri command：`ping` —— 证明 invoke 链路通。
#[cfg(feature = "tauri-app")]
#[tauri::command]
fn ping() -> &'static str {
    commands::handle_ping()
}

/// Tauri command：`get_db_status` —— 真实读库。
#[cfg(feature = "tauri-app")]
#[tauri::command]
fn get_db_status(state: tauri::State<'_, AppState>) -> Result<commands::DbStatus, String> {
    commands::handle_get_db_status(&state)
}

#[cfg(feature = "tauri-app")]
#[tauri::command]
fn scan_apps(
    state: tauri::State<'_, AppState>,
    dirs: Option<Vec<String>>,
) -> Result<Vec<scanner::ScannedApp>, String> {
    commands::handle_scan_apps(&state, dirs)
}

#[cfg(feature = "tauri-app")]
#[tauri::command]
fn list_apps(state: tauri::State<'_, AppState>) -> Result<Vec<commands::AppDto>, String> {
    commands::handle_list_apps(&state)
}

#[cfg(feature = "tauri-app")]
#[tauri::command]
fn get_app(state: tauri::State<'_, AppState>, app_id: String) -> Result<commands::AppDto, String> {
    commands::handle_get_app(&state, &app_id)
}

#[cfg(feature = "tauri-app")]
#[tauri::command]
fn add_app(
    state: tauri::State<'_, AppState>,
    app_path: String,
) -> Result<commands::AppDto, String> {
    commands::handle_add_app(&state, &app_path)
}

#[cfg(feature = "tauri-app")]
#[tauri::command]
fn remove_app(state: tauri::State<'_, AppState>, app_id: String) -> Result<(), String> {
    commands::handle_remove_app(&state, &app_id)
}

#[cfg(feature = "tauri-app")]
#[tauri::command]
fn list_profiles(
    state: tauri::State<'_, AppState>,
) -> Result<Vec<commands::ProfileDto>, String> {
    commands::handle_list_profiles(&state)
}

#[cfg(feature = "tauri-app")]
#[tauri::command]
fn create_profile(
    state: tauri::State<'_, AppState>,
    input: commands::ProfileInput,
) -> Result<commands::ProfileDto, String> {
    commands::handle_create_profile(&state, input)
}

#[cfg(feature = "tauri-app")]
#[tauri::command]
fn update_profile(
    state: tauri::State<'_, AppState>,
    id: String,
    input: commands::ProfileInput,
) -> Result<commands::ProfileDto, String> {
    commands::handle_update_profile(&state, &id, input)
}

#[cfg(feature = "tauri-app")]
#[tauri::command]
fn delete_profile(state: tauri::State<'_, AppState>, id: String) -> Result<(), String> {
    commands::handle_delete_profile(&state, &id)
}

#[cfg(feature = "tauri-app")]
#[tauri::command]
fn test_profile(
    state: tauri::State<'_, AppState>,
    id: String,
) -> Result<commands::ConnectivityDto, String> {
    commands::handle_test_profile(&state, &id)
}

#[cfg(feature = "tauri-app")]
#[tauri::command]
fn get_config(
    state: tauri::State<'_, AppState>,
    app_id: String,
) -> Result<commands::ConfigDto, String> {
    commands::handle_get_config(&state, &app_id)
}

#[cfg(feature = "tauri-app")]
#[tauri::command]
fn save_config(
    state: tauri::State<'_, AppState>,
    app_id: String,
    input: commands::ConfigInput,
) -> Result<commands::ConfigDto, String> {
    commands::handle_save_config(&state, &app_id, input)
}

#[cfg(feature = "tauri-app")]
#[tauri::command]
fn check_running(
    state: tauri::State<'_, AppState>,
    app_id: String,
) -> Result<commands::RunningDto, String> {
    commands::handle_check_running(&state, &app_id)
}

#[cfg(feature = "tauri-app")]
#[tauri::command]
fn launch_app(
    state: tauri::State<'_, AppState>,
    app_id: String,
    restart_confirmed: bool,
) -> Result<commands::LaunchDto, String> {
    commands::handle_launch(&state, &app_id, restart_confirmed)
}

#[cfg(feature = "tauri-app")]
#[tauri::command]
fn quit_app(state: tauri::State<'_, AppState>, app_id: String) -> Result<String, String> {
    commands::handle_quit_app(&state, &app_id)
}

#[cfg(feature = "tauri-app")]
#[tauri::command]
fn probe_app(
    state: tauri::State<'_, AppState>,
    app_id: String,
) -> Result<commands::ProbeDto, String> {
    commands::handle_probe(&state, &app_id)
}

#[cfg(feature = "tauri-app")]
#[tauri::command]
fn list_logs(
    state: tauri::State<'_, AppState>,
    app_id: Option<String>,
) -> Result<Vec<commands::LogDto>, String> {
    commands::handle_list_logs(&state, app_id)
}

#[cfg(feature = "tauri-app")]
#[tauri::command]
fn prune_logs(state: tauri::State<'_, AppState>) -> Result<usize, String> {
    commands::handle_prune_logs(&state)
}
