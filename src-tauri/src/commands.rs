//! Tauri command 处理器（Phase 1–5；2026-11-25 去掉内置模板后的新模型）。
//!
//! 接线链路：前端 `src/main.ts` → Tauri command（lib.rs `invoke_handler`
//! 注册）→ 本文件 `handle_*` → [`crate::db::Db`] / scanner / translator /
//! launcher / prober。零调用者就算没接线——每个 handler
//! 在 lib.rs 注册、在前端真实调用、在 dev CLI 里也有对应入口。
//!
//! 新模型（用户 2026-11-25 拍板，无模板）：配置只剩四样——绑哪个代理档案、
//! 高级里“添加 --proxy-server 参数”是否勾选（默认开，按档案自动生成）、
//! 高级里手填的自定义 env/args、最近一次测通结果；默认永远注入 6 个 proxy
//! 环境变量 + 2 个 noproxy，--disable-gpu 等仍由用户在高级里手填。
//!
//! 安全红线（设计文档 12.4 / 13.2）：密码只经 SecretStore 读写、只驻内存；
//! 库里只存 keychain_ref；日志与预览一律脱敏（`redact` 模块）。

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::db::{AppConfigRow, AppRow, Db, DbError, ProxyProfileRow};
use crate::detector::detect;
use crate::launcher::{self, LaunchedPids, RunningStatus};
use crate::prober;
use crate::redact;
use crate::scanner;
use crate::secret_store::{keychain_ref_for, SecretStore};
#[cfg(not(target_os = "macos"))]
use crate::secret_store::secret_store_for_platform;
use crate::translator::{self, Translation};

/// 全部应用状态：数据库 + 秘密存储 + 经启动器启动的 PID 登记表 + 日志目录。
/// launched 用 Arc 包起来：启动后要起一个回收线程 wait() 子进程、退出后
/// 清掉登记，避免僵尸进程。
pub struct AppState {
    pub db: Db,
    pub db_path: PathBuf,
    pub secrets: Box<dyn SecretStore>,
    pub launched: std::sync::Arc<LaunchedPids>,
    pub log_dir: PathBuf,
    /// dev CLI / 测试用的扫描目录覆盖（BAIZE_LAUNCHER_SCAN_DIRS 同效）。
    pub scan_dirs_override: Mutex<Option<Vec<PathBuf>>>,
}

impl AppState {
    /// 打开数据库（不存在则创建并建表），按保留天数清理过期日志。
    /// 2026-11-25 起不再导入内置模板（模板已整个去掉）。
    pub fn open(db_path: &Path) -> Result<Self, DbError> {
        let db = Db::open(db_path)?;
        let pruned = db.prune_launch_logs(db.log_retention_days()).unwrap_or(0);
        if pruned > 0 {
            eprintln!("baize-launcher: 启动时清理过期日志 {pruned} 条");
        }
        let data_dir = db_path
            .parent()
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        let secrets: Box<dyn SecretStore> = {
            #[cfg(target_os = "macos")]
            {
                let _ = &data_dir;
                Box::new(crate::secret_store::MacKeychainStore)
            }
            #[cfg(not(target_os = "macos"))]
            {
                // Linux 开发期：DEV-ONLY 文件 fallback，路径与库同目录。
                secret_store_for_platform(&data_dir)
            }
        };
        Ok(Self {
            db,
            db_path: db_path.to_path_buf(),
            secrets,
            launched: std::sync::Arc::new(LaunchedPids::default()),
            log_dir: data_dir.join("logs"),
            scan_dirs_override: Mutex::new(None),
        })
    }

    /// 测试用：用指定的 SecretStore 打开（避免碰开发机 keychain-dev.json）。
    #[cfg(test)]
    pub fn open_with_secrets(
        db_path: &Path,
        secrets: Box<dyn SecretStore>,
    ) -> Result<Self, DbError> {
        let db = Db::open(db_path)?;
        let data_dir = db_path
            .parent()
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        Ok(Self {
            db,
            db_path: db_path.to_path_buf(),
            secrets,
            launched: std::sync::Arc::new(LaunchedPids::default()),
            log_dir: data_dir.join("logs"),
            scan_dirs_override: Mutex::new(None),
        })
    }

    pub fn set_scan_dirs_override(&self, dirs: Vec<PathBuf>) {
        *self.scan_dirs_override.lock().unwrap() = Some(dirs);
    }

    fn scan_dirs(&self) -> Vec<PathBuf> {
        if let Some(dirs) = self.scan_dirs_override.lock().unwrap().clone() {
            return dirs;
        }
        scanner::resolve_scan_dirs()
    }

    /// 读出档案的密码（仅驻内存）。keychain_ref 为 None → Ok(None)；
    /// 有引用但取不到 → Err（fail-closed，不降级为无密码重试，设计文档 13.2）。
    fn profile_password(&self, profile: &ProxyProfileRow) -> Result<Option<String>, String> {
        match &profile.keychain_ref {
            None => Ok(None),
            Some(r) => match self.secrets.get(r) {
                Ok(Some(pw)) => Ok(Some(pw)),
                Ok(None) => Err(format!(
                    "Keychain 里找不到档案「{}」的密码（引用 {r}），拒绝无密码启动",
                    profile.name
                )),
                Err(e) => Err(format!("读取 Keychain 失败：{e}")),
            },
        }
    }
}

/// `ping` 的处理器：证明 invoke 链路通。
pub fn handle_ping() -> &'static str {
    "pong"
}

/// `get_db_status` 返回的数据库状态（前端直接展示）。
#[derive(Debug, Serialize)]
pub struct DbStatus {
    pub db_path: String,
    pub tables: Vec<String>,
    pub proxy_profile_count: i64,
    pub app_count: i64,
    pub log_count: i64,
    pub wal_mode: String,
}

pub fn handle_get_db_status(state: &AppState) -> Result<DbStatus, String> {
    let logs = state
        .db
        .list_launch_logs(None, 1_000_000)
        .map_err(|e| e.to_string())?;
    Ok(DbStatus {
        db_path: state.db_path.display().to_string(),
        tables: state.db.table_names().map_err(|e| e.to_string())?,
        proxy_profile_count: state.db.count_proxy_profiles().map_err(|e| e.to_string())?,
        app_count: state.db.list_apps().map_err(|e| e.to_string())?.len() as i64,
        log_count: logs.len() as i64,
        wal_mode: state.db.journal_mode().map_err(|e| e.to_string())?,
    })
}

// ============================== Phase 1：扫描添加 ==============================

pub fn handle_scan_apps(
    state: &AppState,
    dirs: Option<Vec<String>>,
) -> Result<scanner::ScanReport, String> {
    let dirs: Vec<PathBuf> = match dirs {
        Some(d) if !d.is_empty() => d.iter().map(PathBuf::from).collect(),
        _ => state.scan_dirs(),
    };
    let mut report = scanner::scan_dirs_with_report(&dirs);
    for app in &mut report.apps {
        app.already_added = state
            .db
            .get_app_by_bundle_id(&app.bundle_id)
            .map_err(|e| e.to_string())?
            .is_some();
    }
    Ok(report)
}

/// 规范化手动输入的路径：去首尾空白、去 Explorer「复制路径」带的一对双引号。
fn normalize_manual_path(raw: &str) -> String {
    let mut s = raw.trim().to_string();
    while s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        s = s[1..s.len() - 1].trim().to_string();
    }
    s
}

/// 把手动输入解析成最终要添加的路径：.lnk 解析到目标 .exe；文件夹里只有
/// 一个 .exe 时直接用它；其余原样返回。
fn resolve_add_path(cleaned: &str) -> Result<PathBuf, String> {
    let path = PathBuf::from(cleaned);
    if path
        .extension()
        .map(|e| e.eq_ignore_ascii_case("lnk"))
        .unwrap_or(false)
    {
        let bytes =
            std::fs::read(&path).map_err(|e| format!("读快捷方式失败 {cleaned}：{e}"))?;
        let base = path.parent().map(|p| p.to_path_buf());
        let target = scanner::parse_lnk_target_with_base(&bytes, base.as_deref()).ok_or_else(
            || format!("无法解析快捷方式 {cleaned} 的目标（不是指向 .exe 的快捷方式？）"),
        )?;
        return Ok(target);
    }
    if path.is_dir() {
        let mut exes: Vec<PathBuf> = std::fs::read_dir(&path)
            .map_err(|e| format!("读文件夹失败 {cleaned}：{e}"))?
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.is_file()
                    && p.extension()
                        .map(|e| e.eq_ignore_ascii_case("exe"))
                        .unwrap_or(false)
            })
            .collect();
        exes.sort();
        match exes.len() {
            0 => {
                return Err(format!(
                    "文件夹 {cleaned} 里没有 .exe，请直接指向 .exe 文件（如 C:\\Program Files\\Cursor\\Cursor.exe）"
                ));
            }
            1 => return Ok(exes.into_iter().next().unwrap()),
            n => {
                let names: Vec<String> = exes
                    .iter()
                    .take(5)
                    .map(|p| {
                        p.file_name()
                            .map(|n| n.to_string_lossy().to_string())
                            .unwrap_or_default()
                    })
                    .collect();
                return Err(format!(
                    "文件夹 {cleaned} 里有 {n} 个 .exe，请直接指向要添加的那一个：{}",
                    names.join("、")
                ));
            }
        }
    }
    Ok(path)
}

/// 前端/CLI 传给 add_app 的应用 DTO（入库后的完整行 + 运行状态）。
#[derive(Debug, Clone, Serialize)]
pub struct AppDto {
    pub id: String,
    pub bundle_id: String,
    pub display_name: String,
    pub app_path: String,
    pub executable_path: String,
    pub version: Option<String>,
    pub detected_framework: String,
    pub detection_evidence: Option<String>,
    pub path_valid: bool,
    pub proxy_profile_id: Option<String>,
    pub proxy_name: Option<String>,
    pub last_probe_status: String,
    pub running_status: String,
    pub running_label: String,
    pub already_added: bool,
}

fn app_to_dto(
    state: &AppState,
    app: &AppRow,
    already_added: bool,
) -> Result<AppDto, String> {
    let config = state
        .db
        .get_app_config(&app.id)
        .map_err(|e| e.to_string())?;
    let (proxy_profile_id, last_probe_status) = match &config {
        Some(c) => (c.proxy_profile_id.clone(), c.last_probe_status.clone()),
        None => (None, "never".to_string()),
    };
    let proxy_name = match &proxy_profile_id {
        Some(pid) => state
            .db
            .get_proxy_profile(pid)
            .map_err(|e| e.to_string())?
            .map(|p| p.name),
        None => None,
    };
    // 路径有效性：可执行文件还在不在。
    let path_valid = Path::new(&app.executable_path).exists();
    if path_valid != app.path_valid {
        let _ = state.db.set_app_path_valid(&app.id, path_valid);
    }
    let running = launcher::check_running(&app.id, &app.executable_path, &state.launched)
        .unwrap_or(RunningStatus::NotRunning);
    Ok(AppDto {
        id: app.id.clone(),
        bundle_id: app.bundle_id.clone(),
        display_name: app.display_name.clone(),
        app_path: app.app_path.clone(),
        executable_path: app.executable_path.clone(),
        version: app.version.clone(),
        detected_framework: app.detected_framework.clone(),
        detection_evidence: app.detection_evidence.clone(),
        path_valid,
        proxy_profile_id,
        proxy_name,
        last_probe_status,
        running_status: match &running {
            RunningStatus::NotRunning => "not_running".to_string(),
            RunningStatus::RunningByLauncher { .. } => "by_launcher".to_string(),
            RunningStatus::RunningExternally { .. } => "external".to_string(),
        },
        running_label: running.label().to_string(),
        already_added,
    })
}

pub fn handle_list_apps(state: &AppState) -> Result<Vec<AppDto>, String> {
    let apps = state.db.list_apps().map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for app in &apps {
        out.push(app_to_dto(state, app, true)?);
    }
    Ok(out)
}

pub fn handle_get_app(state: &AppState, app_id: &str) -> Result<AppDto, String> {
    let app = state
        .db
        .get_app(app_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("找不到应用 {app_id}"))?;
    app_to_dto(state, &app, true)
}

/// 添加应用：`.app` 解析 Info.plist；可执行文件路径按 CLI 处理。
/// 已存在（同 bundle id）时返回已有的行（already_added=true），不重复插。
pub fn handle_add_app(state: &AppState, app_path: &str) -> Result<AppDto, String> {
    let cleaned = normalize_manual_path(app_path);
    let path = resolve_add_path(&cleaned)?;
    if !path.exists() {
        return Err(format!("路径不存在：{cleaned}"));
    }
    let is_app_bundle = path
        .extension()
        .map(|e| e.eq_ignore_ascii_case("app"))
        .unwrap_or(false);
    let is_exe = path
        .extension()
        .map(|e| e.eq_ignore_ascii_case("exe"))
        .unwrap_or(false);
    let (bundle_id, display_name, app_path, executable_path, version, icon_cache_path) =
        if is_app_bundle {
            let scanned = scanner::parse_app(&path).ok_or_else(|| {
                format!(
                    "无法解析 {} 的 Info.plist（缺 CFBundleIdentifier？）",
                    path.display()
                )
            })?;
            (
                scanned.bundle_id,
                scanned.display_name,
                scanned.app_path,
                scanned.executable_path,
                scanned.version,
                scanned.icon_cache_path,
            )
        } else if is_exe {
            // Windows：.exe 走扫描同一路解析（身份即 exe 路径，
            // app_path 为安装目录，残留清理按目录匹配子进程）。
            let scanned = scanner::parse_app(&path).ok_or_else(|| {
                format!("无法解析 {}（不是可用的 .exe？）", path.display())
            })?;
            (
                scanned.bundle_id,
                scanned.display_name,
                scanned.app_path,
                scanned.executable_path,
                scanned.version,
                scanned.icon_cache_path,
            )
        } else {
            // CLI：以可执行文件方式添加（设计文档 6.1）。
            if !path.is_file() {
                return Err(format!(
                    "不是 .app 也不是可执行文件：{}",
                    path.display()
                ));
            }
            let stem = path
                .file_stem()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| "cli-tool".to_string());
            (
                format!("cli:{stem}"),
                stem,
                path.display().to_string(),
                path.display().to_string(),
                None,
                None,
            )
        };
    if let Some(existing) = state
        .db
        .get_app_by_bundle_id(&bundle_id)
        .map_err(|e| e.to_string())?
    {
        return app_to_dto(state, &existing, true);
    }
    // .exe 看它所在的安装目录（resources/app.asar 等都在 exe 旁边）；
    // .app 与 CLI 可执行文件看路径本身。
    let (framework, evidence) = if is_exe {
        detect(path.parent().unwrap_or(&path))
    } else {
        detect(&path)
    };
    let now = crate::db::utc_now_iso();
    let row = AppRow {
        id: crate::db::new_id(),
        bundle_id,
        display_name,
        app_path,
        executable_path,
        version,
        icon_cache_path,
        detected_framework: framework.as_str().to_string(),
        detection_evidence: Some(evidence),
        path_valid: true,
        created_at: now.clone(),
        updated_at: now,
    };
    state.db.insert_app(&row).map_err(|e| e.to_string())?;
    state
        .db
        .insert_default_app_config(&row.id)
        .map_err(|e| e.to_string())?;
    app_to_dto(state, &row, true)
}

pub fn handle_remove_app(state: &AppState, app_id: &str) -> Result<(), String> {
    state.db.delete_app(app_id).map_err(|e| e.to_string())?;
    Ok(())
}

// ============================== Phase 2：代理档案 ==============================

#[derive(Debug, Clone, Serialize)]
pub struct ProfileDto {
    pub id: String,
    pub name: String,
    pub scope: String,
    pub protocol: String,
    pub host: String,
    pub port: i64,
    pub username: Option<String>,
    pub has_password: bool,
    pub dns_via_proxy: bool,
    pub no_proxy: String,
    pub ref_count: i64,
    /// 最近一次代理测试：never（从未测过）/ passed / failed + 详情 + 时间，
    /// 代理行下方展示用。
    pub last_test_status: String,
    pub last_test_detail: Option<String>,
    pub last_test_at: Option<String>,
}

fn profile_to_dto(state: &AppState, row: &ProxyProfileRow) -> Result<ProfileDto, String> {
    Ok(ProfileDto {
        id: row.id.clone(),
        name: row.name.clone(),
        scope: row.scope.clone(),
        protocol: row.protocol.clone(),
        host: row.host.clone(),
        port: row.port,
        username: row.username.clone(),
        has_password: row.keychain_ref.is_some(),
        dns_via_proxy: row.dns_via_proxy,
        no_proxy: row.no_proxy.clone(),
        ref_count: state
            .db
            .count_profile_references(&row.id)
            .map_err(|e| e.to_string())?,
        last_test_status: row.last_test_status.clone(),
        last_test_detail: row.last_test_detail.clone(),
        last_test_at: row.last_test_at.clone(),
    })
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProfileInput {
    pub name: String,
    pub scope: String,
    pub protocol: String,
    pub host: String,
    pub port: i64,
    pub username: Option<String>,
    /// 创建/更新时的密码：None = 不动（更新时）/ 无密码（创建时）；
    /// Some("") = 清空密码；Some(pw) = 设置新密码。
    pub password: Option<String>,
    pub dns_via_proxy: bool,
    pub no_proxy: String,
}

fn validate_profile_input(input: &ProfileInput) -> Result<(), String> {
    if input.name.trim().is_empty() {
        return Err("档案名称不能为空".to_string());
    }
    if !matches!(input.scope.as_str(), "shared" | "dedicated") {
        return Err(format!("scope 非法：{}（只允许 shared/dedicated）", input.scope));
    }
    if !matches!(input.protocol.as_str(), "http" | "https" | "socks5") {
        return Err(format!(
            "protocol 非法：{}（只允许 http/https/socks5）",
            input.protocol
        ));
    }
    if input.host.trim().is_empty() {
        return Err("host 不能为空".to_string());
    }
    if !(1..=65535).contains(&input.port) {
        return Err(format!("port 非法：{}（1..65535）", input.port));
    }
    Ok(())
}

pub fn handle_list_profiles(state: &AppState) -> Result<Vec<ProfileDto>, String> {
    let rows = state.db.list_proxy_profiles().map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for row in &rows {
        out.push(profile_to_dto(state, row)?);
    }
    Ok(out)
}

pub fn handle_create_profile(
    state: &AppState,
    input: ProfileInput,
) -> Result<ProfileDto, String> {
    validate_profile_input(&input)?;
    let mut row = ProxyProfileRow::new(
        input.name.trim(),
        &input.scope,
        &input.protocol,
        input.host.trim(),
        input.port,
        input.username.as_deref().filter(|s| !s.is_empty()),
        None,
    );
    row.dns_via_proxy = input.dns_via_proxy;
    row.no_proxy = if input.no_proxy.trim().is_empty() {
        "localhost,127.0.0.1,::1".to_string()
    } else {
        input.no_proxy.trim().to_string()
    };
    // 密码经 SecretStore 写（macOS 走 Keychain，Linux 走 DEV-ONLY fallback），
    // 库里只存 keychain_ref=proxy/<profile_id>。
    if let Some(pw) = input.password.as_deref().filter(|s| !s.is_empty()) {
        let r = keychain_ref_for(&row.id);
        state
            .secrets
            .set(&r, pw)
            .map_err(|e| format!("写 Keychain 失败：{e}"))?;
        row.keychain_ref = Some(r);
    }
    state.db.insert_proxy_profile(&row).map_err(|e| e.to_string())?;
    profile_to_dto(state, &row)
}

pub fn handle_update_profile(
    state: &AppState,
    id: &str,
    input: ProfileInput,
) -> Result<ProfileDto, String> {
    validate_profile_input(&input)?;
    let mut row = state
        .db
        .get_proxy_profile(id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("找不到代理档案 {id}"))?;
    row.name = input.name.trim().to_string();
    row.scope = input.scope;
    row.protocol = input.protocol;
    row.host = input.host.trim().to_string();
    row.port = input.port;
    row.username = input.username.filter(|s| !s.is_empty());
    row.dns_via_proxy = input.dns_via_proxy;
    row.no_proxy = if input.no_proxy.trim().is_empty() {
        "localhost,127.0.0.1,::1".to_string()
    } else {
        input.no_proxy.trim().to_string()
    };
    match input.password {
        None => {} // 不动
        Some(ref pw) if pw.is_empty() => {
            // 清空密码：同步删秘密。
            if let Some(r) = row.keychain_ref.take() {
                let _ = state.secrets.delete(&r);
            }
        }
        Some(ref pw) => {
            let r = keychain_ref_for(&row.id);
            state
                .secrets
                .set(&r, pw)
                .map_err(|e| format!("写 Keychain 失败：{e}"))?;
            row.keychain_ref = Some(r);
        }
    }
    state.db.update_proxy_profile(&row).map_err(|e| e.to_string())?;
    profile_to_dto(state, &row)
}

pub fn handle_delete_profile(state: &AppState, id: &str) -> Result<(), String> {
    let refs = state.db.count_profile_references(id).map_err(|e| e.to_string())?;
    if refs > 0 {
        return Err(format!(
            "该档案正被 {refs} 个应用引用，请先解绑（把应用的代理改成其他档案）再删除"
        ));
    }
    let row = state
        .db
        .get_proxy_profile(id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("找不到代理档案 {id}"))?;
    // 删除档案时同步删秘密。
    if let Some(r) = &row.keychain_ref {
        let _ = state.secrets.delete(r);
    }
    state.db.delete_proxy_profile(id).map_err(|e| e.to_string())?;
    Ok(())
}

/// 测代理连通（代理管理每行的“测试”按钮；与配置页的 probe_app 不同，
/// 这里只测代理本身，不测应用注入）：
/// 1. TCP connect 到 host:port（超时 5 秒）；
/// 2. 经代理真实发一次请求——http/https 用 CONNECT 到
///    `api.anthropic.com:443`，socks5 做真正的 SOCKS5 握手 + CONNECT
///    到同一目标（2026-11-25 补上之前“socks5 只测 TCP”的缺口：Clash
///    默认 7890 常为 HTTP/mixed 口，TCP 通不等于 SOCKS5 通）。
/// 只有两段都过才算 passed，结果写回 proxy_profiles（上次测试：通过/
/// 失败 + 详情 + 时间），前端刷新列表后在档案行下方展示。
/// 需要认证的档案先从 Keychain 取密码（取不到则 fail-closed 报错，
/// 不降级为无密码重试）。
#[derive(Debug, Clone, Serialize)]
pub struct ConnectivityDto {
    pub reachable: bool,
    pub connect_verified: Option<bool>,
    pub detail: String,
}

pub fn handle_test_profile(state: &AppState, id: &str) -> Result<ConnectivityDto, String> {
    let profile = state
        .db
        .get_proxy_profile(id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("找不到代理档案 {id}"))?;
    let password = state.profile_password(&profile)?;
    let base = format!(
        "{}://{}:{} TCP 可达",
        profile.protocol, profile.host, profile.port
    );
    let (reachable, connect_verified, detail) =
        match prober::tcp_connect(&profile.host, profile.port as u16, prober::PROBE_TIMEOUT) {
            Err(e) => (
                false,
                Some(false),
                redact::redact_text(&format!(
                    "代理 {}://{}:{} 不可达：{e}——请确认 Clash 等代理客户端已启动、端口无误",
                    profile.protocol, profile.host, profile.port
                )),
            ),
            Ok(()) => {
                // TCP 通了，再经代理真实发一次请求。
                let through = if profile.protocol == "socks5" {
                    match prober::socks5_connect_via_proxy(
                        &profile,
                        password.as_deref(),
                        prober::PROBE_CONNECT_TARGET,
                        prober::PROBE_TIMEOUT,
                    ) {
                        Ok(true) => (
                            true,
                            format!("{base}；SOCKS5 握手 + CONNECT {} 通过", prober::PROBE_CONNECT_TARGET),
                        ),
                        Ok(false) => (
                            false,
                            format!(
                                "{base}；SOCKS5 握手失败：端口可能不是 SOCKS5 代理（Clash 默认 7890 常为 HTTP/mixed 口），请检查协议与端口"
                            ),
                        ),
                        Err(e) => (
                            false,
                            format!("{base}；SOCKS5 握手出错：{}", redact::redact_text(&e)),
                        ),
                    }
                } else {
                    match prober::http_connect_via_proxy(
                        &profile,
                        password.as_deref(),
                        prober::PROBE_CONNECT_TARGET,
                        prober::PROBE_TIMEOUT,
                    ) {
                        Ok(true) => (
                            true,
                            format!("{base}；CONNECT {} 通过", prober::PROBE_CONNECT_TARGET),
                        ),
                        _ => (
                            false,
                            format!(
                                "{base}；CONNECT {} 未通过（目标不可达或代理未响应）",
                                prober::PROBE_CONNECT_TARGET
                            ),
                        ),
                    }
                };
                (true, Some(through.0), through.1)
            }
        };
    let status = if reachable && connect_verified == Some(true) {
        "passed"
    } else {
        "failed"
    };
    // 结果写回档案行（写库失败不掩盖测试结果本身，只打日志）。
    if let Err(e) = state
        .db
        .update_profile_test_status(&profile.id, status, &detail)
    {
        eprintln!("baize-launcher: 写回代理测试结果失败：{e}");
    }
    Ok(ConnectivityDto {
        reachable,
        connect_verified,
        detail,
    })
}

// ============================== Phase 3：匹配 + 翻译预览 ==============================

/// `get_config` 的返回：配置页的完整视图。
/// - `preview_*` / `command_preview`：供配置页预览与一键测通；`env`
///   永远脱敏。默认永远注入 6 个 proxy 环境变量 + 2 个 noproxy；
///   `add_proxy_server` 勾选（默认开）时 args 最前面有按档案自动生成的
///   `--proxy-server=...`，其余 args 来自用户在高级里手填的自定义参数。
#[derive(Debug, Clone, Serialize)]
pub struct ConfigDto {
    pub app_id: String,
    pub proxy_profile_id: Option<String>,
    pub add_proxy_server: bool,
    pub custom_env: serde_json::Value,
    pub custom_args: Vec<String>,
    pub last_probe_status: String,
    pub last_probe_at: Option<String>,
    pub last_probe_detail: Option<String>,
    // 翻译预览（脱敏后）。
    pub preview_env: Vec<(String, String)>,
    pub preview_args: Vec<String>,
    pub command_preview: String,
}

/// 解析 custom_env/custom_args JSON（非法时返回空 + 调用方已在保存时校验）。
fn parse_custom(config: &AppConfigRow) -> (Vec<(String, String)>, Vec<String>) {
    let env_map: serde_json::Map<String, serde_json::Value> =
        serde_json::from_str(&config.custom_env).unwrap_or_default();
    let env: Vec<(String, String)> = env_map
        .into_iter()
        .map(|(k, v)| {
            (
                k,
                v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string()),
            )
        })
        .collect();
    let args: Vec<String> = serde_json::from_str(&config.custom_args).unwrap_or_default();
    (env, args)
}

/// 取出应用 + 配置 + 档案 + 密码 + 翻译结果（启动/测通/预览的公共前置）。
/// 密码仅驻内存，调用方不得落盘、不得进日志。
struct ResolvedContext {
    app: AppRow,
    config: AppConfigRow,
    profile: Option<ProxyProfileRow>,
    password: Option<String>,
    translation: Translation,
}

fn resolve_context(state: &AppState, app_id: &str) -> Result<ResolvedContext, String> {
    let app = state
        .db
        .get_app(app_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("找不到应用 {app_id}"))?;
    if state.db.get_app_config(app_id).map_err(|e| e.to_string())?.is_none() {
        state
            .db
            .insert_default_app_config(app_id)
            .map_err(|e| e.to_string())?;
    }
    let config = state
        .db
        .get_app_config(app_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "应用配置缺失".to_string())?;
    let profile = match &config.proxy_profile_id {
        Some(pid) => Some(
            state
                .db
                .get_proxy_profile(pid)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("绑定的代理档案 {pid} 不存在，请重新选择"))?,
        ),
        None => None,
    };
    let password = match &profile {
        Some(p) => state.profile_password(p)?,
        None => None,
    };
    let (custom_env, custom_args) = parse_custom(&config);
    let translation = match &profile {
        Some(p) => translator::translate(
            p,
            password.as_deref(),
            &custom_env,
            &custom_args,
            config.add_proxy_server,
        ),
        None => Translation {
            env: custom_env,
            args: custom_args,
        },
    };
    Ok(ResolvedContext {
        app,
        config,
        profile,
        password,
        translation,
    })
}

pub fn handle_get_config(state: &AppState, app_id: &str) -> Result<ConfigDto, String> {
    let ctx = resolve_context(state, app_id)?;
    let (_, custom_args) = parse_custom(&ctx.config);
    let preview_env = translator::redacted_env_preview(&ctx.translation.env);
    let preview_args = translator::redacted_args_preview(&ctx.translation.args);
    let command_preview =
        launcher::command_preview(&ctx.app.executable_path, &preview_env, &preview_args);
    let custom_env_json: serde_json::Value = serde_json::from_str(&ctx.config.custom_env)
        .unwrap_or(serde_json::Value::Object(Default::default()));
    Ok(ConfigDto {
        app_id: ctx.app.id.clone(),
        proxy_profile_id: ctx.config.proxy_profile_id.clone(),
        add_proxy_server: ctx.config.add_proxy_server,
        custom_env: custom_env_json,
        custom_args,
        last_probe_status: ctx.config.last_probe_status.clone(),
        last_probe_at: ctx.config.last_probe_at.clone(),
        last_probe_detail: ctx.config.last_probe_detail.clone(),
        preview_env,
        preview_args,
        command_preview,
    })
}

#[derive(Debug, Clone, Deserialize)]
pub struct ConfigInput {
    /// 全量替换语义（前端总是先 get_config 再整体发回）：
    /// proxy_profile_id None = 尚未绑定代理档案（前端会要求先选档案再保存）。
    pub proxy_profile_id: Option<String>,
    /// None = 不动（保留库里的值）；Some(v) = 存 v。
    pub add_proxy_server: Option<bool>,
    pub custom_env: Option<serde_json::Value>,
    pub custom_args: Option<Vec<String>>,
}

pub fn handle_save_config(
    state: &AppState,
    app_id: &str,
    input: ConfigInput,
) -> Result<ConfigDto, String> {
    let mut config = state
        .db
        .get_app_config(app_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("找不到应用 {app_id} 的配置"))?;
    if let Some(pid) = &input.proxy_profile_id {
        if state
            .db
            .get_proxy_profile(pid)
            .map_err(|e| e.to_string())?
            .is_none()
        {
            return Err(format!("代理档案 {pid} 不存在"));
        }
    }
    config.proxy_profile_id = input.proxy_profile_id;
    if let Some(v) = input.add_proxy_server {
        config.add_proxy_server = v;
    }
    if let Some(v) = input.custom_env {
        if !v.is_object() {
            return Err("custom_env 必须是 JSON 对象".to_string());
        }
        config.custom_env = serde_json::to_string(&v).map_err(|e| e.to_string())?;
    }
    if let Some(v) = input.custom_args {
        config.custom_args = serde_json::to_string(&v).map_err(|e| e.to_string())?;
    }
    state.db.update_app_config(&config).map_err(|e| e.to_string())?;
    handle_get_config(state, app_id)
}

// ============================== Phase 4：启动 + 测通 ==============================

#[derive(Debug, Clone, Serialize)]
pub struct RunningDto {
    pub status: String,
    pub label: String,
    pub pid: Option<u32>,
    pub pids: Vec<u32>,
}

pub fn handle_check_running(state: &AppState, app_id: &str) -> Result<RunningDto, String> {
    let app = state
        .db
        .get_app(app_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("找不到应用 {app_id}"))?;
    let running = launcher::check_running(&app.id, &app.executable_path, &state.launched)?;
    Ok(match running {
        RunningStatus::NotRunning => RunningDto {
            status: "not_running".to_string(),
            label: RunningStatus::NotRunning.label().to_string(),
            pid: None,
            pids: vec![],
        },
        RunningStatus::RunningByLauncher { pid } => RunningDto {
            status: "by_launcher".to_string(),
            label: RunningStatus::RunningByLauncher { pid }.label().to_string(),
            pid: Some(pid),
            pids: vec![pid],
        },
        RunningStatus::RunningExternally { pids } => RunningDto {
            status: "external".to_string(),
            label: RunningStatus::RunningExternally { pids: pids.clone() }
                .label()
                .to_string(),
            pid: pids.first().copied(),
            pids,
        },
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct LaunchDto {
    /// `started` | `needs_confirm`。
    pub status: String,
    pub pid: Option<u32>,
    pub command_preview: String,
    pub message: String,
}

/// 启动应用（2026-11-25 起只有直启一种方式：open 模式已随模板一并去掉）。
/// - 已运行且 `restart_confirmed=false` → 返回 needs_confirm，不产生新进程、
///   不写成功日志（前端弹窗让用户选；选取消就停在这里）。
/// - 已运行且 `restart_confirmed=true` → 先正常 quit（SIGTERM 等 10 秒），
///   再清残留（`cleanup_residual_processes`：按 `.app` 路径找语言服务器等
///   子进程，先 SIGTERM 等 2 秒，仍活着再 SIGKILL——2026-11-25 偏离说明
///   见 launcher.rs 模块头），再启动。
pub fn handle_launch(
    state: &AppState,
    app_id: &str,
    restart_confirmed: bool,
) -> Result<LaunchDto, String> {
    let ctx = resolve_context(state, app_id)?;
    let started = std::time::Instant::now();
    let channels = launcher::channels_json(!ctx.translation.args.is_empty());
    let preview_env = translator::redacted_env_preview(&ctx.translation.env);
    let preview_args = translator::redacted_args_preview(&ctx.translation.args);

    // 1. 运行状态检测。
    let running = launcher::check_running(&ctx.app.id, &ctx.app.executable_path, &state.launched)?;
    if running.is_running() {
        if !restart_confirmed {
            return Ok(LaunchDto {
                status: "needs_confirm".to_string(),
                pid: None,
                command_preview: String::new(),
                message: format!(
                    "「{}」{}，直接打开不会应用新代理。请选择“退出并重新启动”或“取消”。",
                    ctx.app.display_name,
                    running.label()
                ),
            });
        }
        // 退出并重新启动：正常 quit，超时中止报错；再清残留子进程
        //（语言服务器不随主进程死，带着旧环境继续跑会让新进程的 Code
        // Assist 仍直连——见 launcher.rs 模块头偏离说明）。
        let pids: Vec<u32> = match &running {
            RunningStatus::RunningByLauncher { pid } => vec![*pid],
            RunningStatus::RunningExternally { pids } => pids.clone(),
            RunningStatus::NotRunning => vec![],
        };
        for pid in pids {
            launcher::quit_pid_gracefully(pid).map_err(|e| {
                launcher::write_launch_log(
                    &state.db,
                    Some(&ctx.app.id),
                    ctx.config.proxy_profile_id.as_deref(),
                    "launch",
                    &channels,
                    "failed",
                    Some(format!("退出旧进程失败：{e}")),
                    Some(started.elapsed().as_millis() as i64),
                );
                e
            })?;
        }
        launcher::cleanup_residual_processes(&ctx.app.app_path).map_err(|e| {
            launcher::write_launch_log(
                &state.db,
                Some(&ctx.app.id),
                ctx.config.proxy_profile_id.as_deref(),
                "launch",
                &channels,
                "failed",
                Some(format!("清理残留进程失败：{e}")),
                Some(started.elapsed().as_millis() as i64),
            );
            e
        })?;
    }

    // 2. 直启。
    let preview = launcher::command_preview(&ctx.app.executable_path, &preview_env, &preview_args);
    // Windows 的 bundle_id 就是 exe 路径，含 `\` 与盘符 `:`，都要换掉，
    // 否则拼出来的日志文件名非法。
    let log_stem = ctx.app.bundle_id.replace(['/', '\\', ':', '.'], "_");
    match launcher::launch_direct(
        &ctx.app.executable_path,
        &ctx.translation.env,
        &ctx.translation.args,
        &state.log_dir,
        &log_stem,
    ) {
        Ok((mut child, _log_path)) => {
            let pid = child.id();
            state.launched.record(&ctx.app.id, pid);
            // 回收线程：wait() 子进程防僵尸，退出后清登记（不阻塞启动返回）。
            let launched = state.launched.clone();
            let app_id = ctx.app.id.clone();
            std::thread::spawn(move || {
                let _ = child.wait();
                launched.clear_if_pid(&app_id, pid);
            });
            launcher::write_launch_log(
                &state.db,
                Some(&ctx.app.id),
                ctx.config.proxy_profile_id.as_deref(),
                "launch",
                &channels,
                "success",
                None,
                Some(started.elapsed().as_millis() as i64),
            );
            Ok(LaunchDto {
                status: "started".to_string(),
                pid: Some(pid),
                command_preview: preview,
                message: format!("已启动「{}」（pid {pid}）", ctx.app.display_name),
            })
        }
        Err(e) => {
            let msg = redact::redact_text(&e);
            launcher::write_launch_log(
                &state.db,
                Some(&ctx.app.id),
                ctx.config.proxy_profile_id.as_deref(),
                "launch",
                &channels,
                "failed",
                Some(msg.clone()),
                Some(started.elapsed().as_millis() as i64),
            );
            Err(msg)
        }
    }
}

/// 退出应用（独立入口，供“退出”按钮用）：先正常 quit 主进程，再清残留
/// 子进程（语言服务器等，见 launcher.rs 模块头偏离说明；SIGKILL 只发给
/// 按该应用自己的 `.app` 路径匹配到的残留进程）。
pub fn handle_quit_app(state: &AppState, app_id: &str) -> Result<String, String> {
    let app = state
        .db
        .get_app(app_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("找不到应用 {app_id}"))?;
    let running = launcher::check_running(&app.id, &app.executable_path, &state.launched)?;
    match running {
        RunningStatus::NotRunning => Ok(format!("「{}」未运行，无需退出", app.display_name)),
        RunningStatus::RunningByLauncher { pid } => {
            launcher::quit_pid_gracefully(pid)?;
            let cleaned = launcher::cleanup_residual_processes(&app.app_path)?;
            Ok(format!(
                "已退出「{}」（pid {pid}{}）",
                app.display_name,
                if cleaned.is_empty() {
                    String::new()
                } else {
                    format!("，另清理残留进程 {} 个", cleaned.len())
                }
            ))
        }
        RunningStatus::RunningExternally { pids } => {
            for pid in &pids {
                launcher::quit_pid_gracefully(*pid)?;
            }
            let cleaned = launcher::cleanup_residual_processes(&app.app_path)?;
            Ok(format!(
                "已退出「{}」（{} 个进程{}）",
                app.display_name,
                pids.len(),
                if cleaned.is_empty() {
                    String::new()
                } else {
                    format!("，另清理残留进程 {} 个", cleaned.len())
                }
            ))
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ProbeDto {
    pub status: String,
    pub stage_a_tcp_ok: bool,
    pub stage_a_connect: Option<bool>,
    pub stage_b_ok: bool,
    pub detail: String,
}

pub fn handle_probe(state: &AppState, app_id: &str) -> Result<ProbeDto, String> {
    let ctx = resolve_context(state, app_id)?;
    let started = std::time::Instant::now();
    let result = prober::probe(
        ctx.profile.as_ref(),
        ctx.password.as_deref(),
        &ctx.translation,
    );
    let channels = launcher::channels_json(!ctx.translation.args.is_empty());
    state
        .db
        .update_probe_status(&ctx.app.id, &result.status, Some(&result.detail))
        .map_err(|e| e.to_string())?;
    launcher::write_launch_log(
        &state.db,
        Some(&ctx.app.id),
        ctx.config.proxy_profile_id.as_deref(),
        "probe",
        &channels,
        if result.status == "passed" { "success" } else { "failed" },
        Some(result.detail.clone()),
        Some(started.elapsed().as_millis() as i64),
    );
    Ok(ProbeDto {
        status: result.status,
        stage_a_tcp_ok: result.stage_a_tcp_ok,
        stage_a_connect: result.stage_a_connect,
        stage_b_ok: result.stage_b_ok,
        detail: result.detail,
    })
}

// ============================== Phase 4/5：日志 ==============================

#[derive(Debug, Clone, Serialize)]
pub struct LogDto {
    pub id: String,
    pub app_id: Option<String>,
    pub app_name: Option<String>,
    pub proxy_profile_id: Option<String>,
    pub action: String,
    pub channels_used: String,
    pub result: String,
    pub error_summary: Option<String>,
    pub duration_ms: Option<i64>,
    pub created_at: String,
}

pub fn handle_list_logs(
    state: &AppState,
    app_id: Option<String>,
) -> Result<Vec<LogDto>, String> {
    let rows = state
        .db
        .list_launch_logs(app_id.as_deref(), 500)
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for row in &rows {
        let app_name = match &row.app_id {
            Some(id) => state
                .db
                .get_app(id)
                .map_err(|e| e.to_string())?
                .map(|a| a.display_name),
            None => None,
        };
        out.push(LogDto {
            id: row.id.clone(),
            app_id: row.app_id.clone(),
            app_name,
            proxy_profile_id: row.proxy_profile_id.clone(),
            action: row.action.clone(),
            channels_used: row.channels_used.clone(),
            result: row.result.clone(),
            error_summary: row.error_summary.clone(),
            duration_ms: row.duration_ms,
            created_at: row.created_at.clone(),
        });
    }
    Ok(out)
}

pub fn handle_prune_logs(state: &AppState) -> Result<usize, String> {
    let days = state.db.log_retention_days();
    state.db.prune_launch_logs(days).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::LaunchLogRow;
    use crate::secret_store::DevFileSecretStore;
    use tempfile::TempDir;

    fn test_state() -> (TempDir, AppState) {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("launcher.db");
        let secrets_path = DevFileSecretStore::default_path(dir.path());
        let state =
            AppState::open_with_secrets(&db_path, Box::new(DevFileSecretStore::new(&secrets_path)))
                .unwrap();
        (dir, state)
    }

    #[test]
    fn manual_add_strips_quotes_around_path() {
        // Explorer「复制路径」会给路径包一对双引号，粘贴进来要能直接加。
        assert_eq!(
            normalize_manual_path(r#""C:\Program Files\Cursor\Cursor.exe""#),
            r"C:\Program Files\Cursor\Cursor.exe"
        );
        assert_eq!(normalize_manual_path("  /bin/true  "), "/bin/true");
        let (_dir, state) = test_state();
        let app = handle_add_app(&state, r#""/bin/true""#).unwrap();
        assert_eq!(app.executable_path, "/bin/true");
    }

    #[test]
    fn manual_add_resolves_lnk_and_folders() {
        use std::fs;
        // .lnk：解析到目标 exe（夹具指向 C:\Program Files\Cursor\Cursor.exe）。
        let lnk = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/StartMenu/Cursor.lnk");
        assert_eq!(
            resolve_add_path(&lnk.to_string_lossy()).unwrap(),
            PathBuf::from(r"C:\Program Files\Cursor\Cursor.exe")
        );
        // 文件夹：只有一个 .exe 时直接用它；没有时报错；多个时报错并列出。
        let dir = TempDir::new().unwrap();
        let one = dir.path().join("only");
        fs::create_dir_all(&one).unwrap();
        fs::write(one.join("tool.exe"), b"MZ").unwrap();
        assert_eq!(
            resolve_add_path(&one.to_string_lossy()).unwrap(),
            one.join("tool.exe")
        );
        let empty = dir.path().join("empty");
        fs::create_dir_all(&empty).unwrap();
        assert!(resolve_add_path(&empty.to_string_lossy()).is_err());
        let many = dir.path().join("many");
        fs::create_dir_all(&many).unwrap();
        fs::write(many.join("a.exe"), b"MZ").unwrap();
        fs::write(many.join("b.exe"), b"MZ").unwrap();
        let err = resolve_add_path(&many.to_string_lossy()).unwrap_err();
        assert!(err.contains("a.exe") && err.contains("b.exe"), "{err}");
    }

    #[test]
    fn ping_returns_pong() {
        assert_eq!(handle_ping(), "pong");
    }

    #[test]
    fn app_state_open_and_status_reads_db() {
        let (_dir, state) = test_state();
        let status = handle_get_db_status(&state).unwrap();
        assert_eq!(status.tables.len(), 5);
        assert_eq!(status.wal_mode, "wal");
    }

    #[test]
    fn profile_crud_with_secret_and_refcount_guard() {
        let (_dir, state) = test_state();
        let dto = handle_create_profile(
            &state,
            ProfileInput {
                name: "本机 Clash".to_string(),
                scope: "shared".to_string(),
                protocol: "http".to_string(),
                host: "127.0.0.1".to_string(),
                port: 7890,
                username: Some("bob".to_string()),
                password: Some("s3cret-pw".to_string()),
                dns_via_proxy: true,
                no_proxy: "localhost,127.0.0.1,::1".to_string(),
            },
        )
        .unwrap();
        assert!(dto.has_password);
        // 秘密不在库里：DB 文本搜不到密码。
        let db_text = std::fs::read(
            state.db.path().to_path_buf(),
        )
        .unwrap();
        assert!(!String::from_utf8_lossy(&db_text).contains("s3cret-pw"));
        // 建应用并绑定 → 删除被拒绝。
        let app = handle_add_app(&state, "/bin/true").unwrap();
        handle_save_config(
            &state,
            &app.id,
            ConfigInput {
                proxy_profile_id: Some(dto.id.clone()),
                add_proxy_server: None,
                custom_env: None,
                custom_args: None,
            },
        )
        .unwrap();
        let err = handle_delete_profile(&state, &dto.id).unwrap_err();
        assert!(err.contains("先解绑"), "{err}");
        // 解绑后可删，且秘密同步删除。
        handle_save_config(
            &state,
            &app.id,
            ConfigInput {
                proxy_profile_id: None,
                add_proxy_server: None,
                custom_env: None,
                custom_args: None,
            },
        )
        .unwrap();
        handle_delete_profile(&state, &dto.id).unwrap();
        assert_eq!(handle_list_profiles(&state).unwrap().len(), 0);
        assert!(state
            .secrets
            .get(&keychain_ref_for(&dto.id))
            .unwrap()
            .is_none());
    }

    #[test]
    fn profile_validation_rejects_bad_values() {
        let (_dir, state) = test_state();
        let bad_port = handle_create_profile(
            &state,
            ProfileInput {
                name: "x".to_string(),
                scope: "shared".to_string(),
                protocol: "http".to_string(),
                host: "127.0.0.1".to_string(),
                port: 70000,
                username: None,
                password: None,
                dns_via_proxy: true,
                no_proxy: String::new(),
            },
        );
        assert!(bad_port.is_err());
        let bad_proto = handle_create_profile(
            &state,
            ProfileInput {
                name: "x".to_string(),
                scope: "shared".to_string(),
                protocol: "ftp".to_string(),
                host: "127.0.0.1".to_string(),
                port: 21,
                username: None,
                password: None,
                dns_via_proxy: true,
                no_proxy: String::new(),
            },
        );
        assert!(bad_proto.is_err());
    }

    #[test]
    fn add_cli_executable_and_dedup() {
        let (_dir, state) = test_state();
        let a = handle_add_app(&state, "/bin/true").unwrap();
        assert_eq!(a.detected_framework, "cli");
        assert_eq!(a.bundle_id, "cli:true");
        let b = handle_add_app(&state, "/bin/true").unwrap();
        assert_eq!(a.id, b.id);
        assert!(b.already_added);
        assert_eq!(handle_list_apps(&state).unwrap().len(), 1);
    }

    #[test]
    fn launch_fake_script_env_passthrough_and_cancel_leaves_no_success_log() {
        use std::fs;
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("launcher.db");
        let secrets_path = DevFileSecretStore::default_path(dir.path());
        let state =
            AppState::open_with_secrets(&db_path, Box::new(DevFileSecretStore::new(&secrets_path)))
                .unwrap();
        // 假可执行文件：把 env 写文件后长睡（模拟应用常驻）。
        let script = dir.path().join("fakeapp");
        let out_file = dir.path().join("env-out.txt");
        fs::write(
            &script,
            format!("#!/bin/sh\nenv > {}\nexec sleep 30\n", out_file.display()),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let app = handle_add_app(&state, &script.to_string_lossy()).unwrap();
        let profile = handle_create_profile(
            &state,
            ProfileInput {
                name: "http".to_string(),
                scope: "shared".to_string(),
                protocol: "http".to_string(),
                host: "127.0.0.1".to_string(),
                port: 7890,
                username: None,
                password: None,
                dns_via_proxy: true,
                no_proxy: String::new(),
            },
        )
        .unwrap();
        handle_save_config(
            &state,
            &app.id,
            ConfigInput {
                proxy_profile_id: Some(profile.id.clone()),
                add_proxy_server: None,
                custom_env: None,
                custom_args: None,
            },
        )
        .unwrap();
        // 启动：env 透传到假应用。
        let launched = handle_launch(&state, &app.id, false).unwrap();
        assert_eq!(launched.status, "started");
        let pid = launched.pid.unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        let mut content = String::new();
        while std::time::Instant::now() < deadline {
            if let Ok(c) = fs::read_to_string(&out_file) {
                if c.contains("http_proxy=") {
                    content = c;
                    break;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert!(content.contains("http_proxy=http://127.0.0.1:7890"), "{content}");
        // 已运行再点启动：先返回 needs_confirm，不产生新进程与成功日志。
        let logs_before = handle_list_logs(&state, Some(app.id.clone())).unwrap();
        let success_before = logs_before.iter().filter(|l| l.result == "success").count();
        let again = handle_launch(&state, &app.id, false).unwrap();
        assert_eq!(again.status, "needs_confirm");
        assert!(again.pid.is_none());
        let logs_after = handle_list_logs(&state, Some(app.id.clone())).unwrap();
        assert_eq!(
            logs_after.iter().filter(|l| l.result == "success").count(),
            success_before,
            "取消启动不得新增成功日志"
        );
        // 退出并重新启动：旧进程退出、新进程起来。
        let relaunched = handle_launch(&state, &app.id, true).unwrap();
        assert_eq!(relaunched.status, "started");
        assert_ne!(relaunched.pid, Some(pid));
        assert!(!launcher::pid_alive(pid), "旧进程应已退出");
        // 收尾：退出新进程。
        handle_quit_app(&state, &app.id).unwrap();
        assert!(!launcher::pid_alive(relaunched.pid.unwrap()));
    }

    #[test]
    fn probe_passes_and_updates_status() {
        use std::net::TcpListener;
        let (_dir, state) = test_state();
        // 本地 TCP 监听器当代理夹具。
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            // 阶段 A 恰好发起 2 次连接（TCP + CONNECT），等满 2 个即退出。
            for _ in 0..2 {
                match listener.accept() {
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
        });
        let app = handle_add_app(&state, "/bin/true").unwrap();
        let profile = handle_create_profile(
            &state,
            ProfileInput {
                name: "local".to_string(),
                scope: "shared".to_string(),
                protocol: "http".to_string(),
                host: "127.0.0.1".to_string(),
                port: port as i64,
                username: None,
                password: None,
                dns_via_proxy: true,
                no_proxy: String::new(),
            },
        )
        .unwrap();
        handle_save_config(
            &state,
            &app.id,
            ConfigInput {
                proxy_profile_id: Some(profile.id.clone()),
                add_proxy_server: None,
                custom_env: None,
                custom_args: None,
            },
        )
        .unwrap();
        let probe = handle_probe(&state, &app.id).unwrap();
        assert_eq!(probe.status, "passed", "detail: {}", probe.detail);
        // 测通结果写回配置：重进配置能看到 passed。
        let cfg = handle_get_config(&state, &app.id).unwrap();
        assert_eq!(cfg.last_probe_status, "passed");
        assert!(cfg.last_probe_detail.is_some());
        let _ = handle.join();
    }

    #[test]
    fn add_proxy_server_toggle_round_trips_and_drives_preview() {
        // 高级里的 --proxy-server 开关：默认开（新建配置行缺省 true），
        // 预览里有自动生成的 --proxy-server；关掉后预览 args 为空；
        // 再打开又回来；开关值落库（重读仍在）。
        let (_dir, state) = test_state();
        let app = handle_add_app(&state, "/bin/true").unwrap();
        let profile = handle_create_profile(
            &state,
            ProfileInput {
                name: "local".to_string(),
                scope: "shared".to_string(),
                protocol: "socks5".to_string(),
                host: "127.0.0.1".to_string(),
                port: 1080,
                username: None,
                password: None,
                dns_via_proxy: true,
                no_proxy: String::new(),
            },
        )
        .unwrap();
        handle_save_config(
            &state,
            &app.id,
            ConfigInput {
                proxy_profile_id: Some(profile.id.clone()),
                add_proxy_server: None,
                custom_env: None,
                custom_args: None,
            },
        )
        .unwrap();
        let cfg = handle_get_config(&state, &app.id).unwrap();
        assert!(cfg.add_proxy_server, "新建配置默认应勾选");
        assert_eq!(
            cfg.preview_args,
            vec!["--proxy-server=socks5://127.0.0.1:1080".to_string()],
            "默认勾选时预览里应有自动生成的 --proxy-server"
        );
        // 关掉。
        handle_save_config(
            &state,
            &app.id,
            ConfigInput {
                proxy_profile_id: Some(profile.id.clone()),
                add_proxy_server: Some(false),
                custom_env: None,
                custom_args: None,
            },
        )
        .unwrap();
        let cfg = handle_get_config(&state, &app.id).unwrap();
        assert!(!cfg.add_proxy_server);
        assert!(cfg.preview_args.is_empty(), "取消勾选后预览 args 应为空：{:?}", cfg.preview_args);
        assert!(
            !state
                .db
                .get_app_config(&app.id)
                .unwrap()
                .unwrap()
                .add_proxy_server,
            "开关关掉应落库"
        );
        // 再打开。
        handle_save_config(
            &state,
            &app.id,
            ConfigInput {
                proxy_profile_id: Some(profile.id.clone()),
                add_proxy_server: Some(true),
                custom_env: None,
                custom_args: None,
            },
        )
        .unwrap();
        let cfg = handle_get_config(&state, &app.id).unwrap();
        assert!(cfg.add_proxy_server);
        assert_eq!(
            cfg.preview_args,
            vec!["--proxy-server=socks5://127.0.0.1:1080".to_string()]
        );
    }

    /// 最小假代理：一个端口同时会两种协议——首字节 0x05 走 SOCKS5（无认证，
    /// CONNECT 回 REP=0），否则按 HTTP CONNECT 回 200。每个连接处理完即关。
    fn run_fake_proxy() -> u16 {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming().take(16) {
                let Ok(mut s) = stream else { continue };
                let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                let _ = s.set_write_timeout(Some(std::time::Duration::from_secs(5)));
                let mut first = [0u8; 1];
                if s.read_exact(&mut first).is_err() {
                    continue;
                }
                if first[0] == 0x05 {
                    // SOCKS5：读完问候回 [5,0]，读完 CONNECT 回 REP=0。
                    let mut h = [0u8; 1];
                    if s.read_exact(&mut h).is_err() {
                        continue;
                    }
                    let mut methods = vec![0u8; h[0] as usize];
                    if s.read_exact(&mut methods).is_err() {
                        continue;
                    }
                    if s.write_all(&[0x05, 0x00]).is_err() {
                        continue;
                    }
                    let mut head = [0u8; 4];
                    if s.read_exact(&mut head).is_err() {
                        continue;
                    }
                    let rest_len = match head[3] {
                        0x01 => 6,
                        0x03 => {
                            let mut l = [0u8; 1];
                            if s.read_exact(&mut l).is_err() {
                                continue;
                            }
                            l[0] as usize + 2
                        }
                        0x04 => 18,
                        _ => continue,
                    };
                    let mut rest = vec![0u8; rest_len];
                    if s.read_exact(&mut rest).is_err() {
                        continue;
                    }
                    let _ = s.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
                } else {
                    // HTTP CONNECT：读到空行回 200。
                    let mut buf = vec![first[0]];
                    let mut tmp = [0u8; 1024];
                    loop {
                        match s.read(&mut tmp) {
                            Ok(0) => break,
                            Ok(n) => {
                                buf.extend_from_slice(&tmp[..n]);
                                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    let _ = s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
                }
            }
        });
        port
    }

    #[test]
    fn test_profile_real_handshake_http_and_socks5_pass_and_persists() {
        let (_dir, state) = test_state();
        let port = run_fake_proxy();
        let http = handle_create_profile(
            &state,
            ProfileInput {
                name: "fake-http".to_string(),
                scope: "shared".to_string(),
                protocol: "http".to_string(),
                host: "127.0.0.1".to_string(),
                port: port as i64,
                username: None,
                password: None,
                dns_via_proxy: true,
                no_proxy: String::new(),
            },
        )
        .unwrap();
        let out = handle_test_profile(&state, &http.id).unwrap();
        assert!(out.reachable && out.connect_verified == Some(true), "detail: {}", out.detail);
        let back = handle_list_profiles(&state)
            .unwrap()
            .into_iter()
            .find(|p| p.id == http.id)
            .unwrap();
        assert_eq!(back.last_test_status, "passed");
        assert!(back.last_test_detail.is_some() && back.last_test_at.is_some());
        // socks5：同一假代理，真握手也应通过（以前只测 TCP 的版本到不了这里）。
        let socks = handle_create_profile(
            &state,
            ProfileInput {
                name: "fake-socks".to_string(),
                scope: "shared".to_string(),
                protocol: "socks5".to_string(),
                host: "127.0.0.1".to_string(),
                port: port as i64,
                username: None,
                password: None,
                dns_via_proxy: true,
                no_proxy: String::new(),
            },
        )
        .unwrap();
        let out = handle_test_profile(&state, &socks.id).unwrap();
        assert!(out.reachable && out.connect_verified == Some(true), "detail: {}", out.detail);
        let back = handle_list_profiles(&state)
            .unwrap()
            .into_iter()
            .find(|p| p.id == socks.id)
            .unwrap();
        assert_eq!(back.last_test_status, "passed");
    }

    #[test]
    fn test_profile_dead_port_fails_and_persists() {
        use std::net::TcpListener;
        let (_dir, state) = test_state();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let dead = listener.local_addr().unwrap().port();
        drop(listener);
        let p = handle_create_profile(
            &state,
            ProfileInput {
                name: "dead".to_string(),
                scope: "shared".to_string(),
                protocol: "socks5".to_string(),
                host: "127.0.0.1".to_string(),
                port: dead as i64,
                username: None,
                password: None,
                dns_via_proxy: true,
                no_proxy: String::new(),
            },
        )
        .unwrap();
        let out = handle_test_profile(&state, &p.id).unwrap();
        assert!(!out.reachable && out.connect_verified == Some(false), "detail: {}", out.detail);
        let back = handle_list_profiles(&state)
            .unwrap()
            .into_iter()
            .find(|x| x.id == p.id)
            .unwrap();
        assert_eq!(back.last_test_status, "failed");
    }

    #[test]
    fn test_profile_tcp_only_listener_fails_socks5_handshake() {
        // 只接受 TCP、不回任何协议的端口：socks5 握手读不到回包，应判失败
        //（这正是旧版“只测 TCP”会误报的场景：TCP 通 ≠ 代理通）。
        use std::net::TcpListener;
        let (_dir, state) = test_state();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            // 最多接 1 个连接后关掉读端（握手方读到 EOF 即失败）。
            if let Ok((s, _)) = listener.accept() {
                std::thread::sleep(std::time::Duration::from_millis(200));
                drop(s);
            }
        });
        let p = handle_create_profile(
            &state,
            ProfileInput {
                name: "tcp-only".to_string(),
                scope: "shared".to_string(),
                protocol: "socks5".to_string(),
                host: "127.0.0.1".to_string(),
                port: port as i64,
                username: None,
                password: None,
                dns_via_proxy: true,
                no_proxy: String::new(),
            },
        )
        .unwrap();
        let out = handle_test_profile(&state, &p.id).unwrap();
        assert!(out.reachable, "TCP 本身应通：{}", out.detail);
        assert_eq!(out.connect_verified, Some(false), "detail: {}", out.detail);
        let _ = handle.join();
    }

    #[test]
    fn launch_logs_prune_by_retention() {
        let (_dir, state) = test_state();
        let row = LaunchLogRow::new(
            None,
            None,
            "launch",
            "{}",
            "success",
            None,
            Some(10),
        );
        state.db.insert_launch_log(&row).unwrap();
        assert_eq!(handle_list_logs(&state, None).unwrap().len(), 1);
        // prune(-1) 的截止点是“明天”，刚写入的日志也在截止点之前，
        // 确定性地删掉（不用等时间流逝，避免 flaky）。
        assert_eq!(state.db.prune_launch_logs(-1).unwrap(), 1);
        assert_eq!(handle_list_logs(&state, None).unwrap().len(), 0);
    }

}
