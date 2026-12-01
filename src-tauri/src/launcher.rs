//! 启动器（设计文档第 9.3 节，Phase 4）。
//!
//! - 运行状态三态：未运行 / 运行中（经启动器）/ 运行中（非经启动器）。
//!   Linux 上用 `pgrep -f <可执行路径>` 检查；Mac 上同理；Windows 上用
//!   sysinfo 按 exe 完整路径查（路径比较不区分大小写）。经启动器启动的
//!   PID 启动时记在内存里，进程退出后清除。
//! - Windows 的 quit 对应关系：SIGTERM → `taskkill /PID`（给 GUI 应用发
//!   WM_CLOSE，礼貌退出）；SIGKILL → `taskkill /F /PID`。`quit_pid_gracefully`
//!   本身在任何平台都不强杀，只礼貌退出 + 等 10 秒。
//! - 已运行点启动必须先弹窗确认（前端 confirm 流程 + 后端 check_running）：
//!   选取消不产生新进程、不写成功日志；选“退出并重新启动”走两段式 quit：
//!   先正常 quit（主 PID 发 SIGTERM 等 10 秒，`quit_pid_gracefully` 本身
//!   绝不 SIGKILL）；再清残留（`cleanup_residual_processes`：`pgrep -f`
//!   按 `.app` 路径找残留进程，先 SIGTERM 等 2 秒，仍活着的再 SIGKILL）。
//! - 偏离说明（2026-11-25，按用户提供的已跑通脚本改）：原设计“绝不
//!   SIGKILL”只对主进程成立。Antigravity 的语言服务器是独立子进程，主
//!   进程退出后它还活着，带着旧环境（无代理）继续跑，重启后 Code Assist
//!   仍直连超时；只有把 `.app` 路径下的残留进程清干净，新起的进程才会
//!   继承新代理环境。SIGKILL 只发给按该应用自己的 `.app` 路径匹配到的
//!   残留进程，不动无关进程；匹配串做正则转义，不当通配符用。
//! - 直启（2026-11-25 起唯一启动方式，open 模式已随模板一并去掉）：
//!   Rust Command 直启 executable_path，传入 env+args，
//!   stdout/stderr 重定向到日志文件（脱敏后）。

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::db::{Db, LaunchLogRow};
use crate::redact::redact_text;

/// 运行状态三态（设计文档 14.3 文案）。
#[derive(Debug, Clone, PartialEq)]
pub enum RunningStatus {
    NotRunning,
    /// 经启动器启动（pid 在内存登记表里且仍存活）。
    RunningByLauncher { pid: u32 },
    /// 运行中，但不是经启动器启动的。
    RunningExternally { pids: Vec<u32> },
}

impl RunningStatus {
    pub fn label(&self) -> &'static str {
        match self {
            RunningStatus::NotRunning => "未运行",
            RunningStatus::RunningByLauncher { .. } => "运行中（经启动器）",
            RunningStatus::RunningExternally { .. } => "运行中（非经启动器，注入不会生效）",
        }
    }

    pub fn is_running(&self) -> bool {
        !matches!(self, RunningStatus::NotRunning)
    }
}

/// 经启动器启动的 PID 登记表（内存，进程退出后清除）。
#[derive(Default)]
pub struct LaunchedPids {
    pids: Mutex<HashMap<String, u32>>,
}

impl LaunchedPids {
    pub fn record(&self, app_id: &str, pid: u32) {
        self.pids.lock().unwrap().insert(app_id.to_string(), pid);
    }

    pub fn get(&self, app_id: &str) -> Option<u32> {
        self.pids.lock().unwrap().get(app_id).copied()
    }

    pub fn clear_if_dead(&self, app_id: &str) {
        let mut map = self.pids.lock().unwrap();
        if let Some(&pid) = map.get(app_id) {
            if !pid_alive(pid) {
                map.remove(app_id);
            }
        }
    }

    /// 只有登记的 pid 仍是 `pid` 时才清除（回收线程用：避免重启动后
    /// 旧线程误删新登记）。
    pub fn clear_if_pid(&self, app_id: &str, pid: u32) {
        let mut map = self.pids.lock().unwrap();
        if map.get(app_id).copied() == Some(pid) {
            map.remove(app_id);
        }
    }
}

/// pid 是否存活：Linux 读 /proc/<pid>/stat 的状态字段（僵尸 Z 态算已死，
/// 否则 kill 后等 10 秒会误判超时）；Mac 用 `kill -0` 子进程探针
///（signal 0 不发信号，只做存在性检查）；Windows 用 sysinfo 查进程表。
pub fn pid_alive(pid: u32) -> bool {
    #[cfg(target_os = "windows")]
    {
        let mut sys = sysinfo::System::new();
        sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
        sys.process(sysinfo::Pid::from_u32(pid)).is_some()
    }
    #[cfg(target_os = "linux")]
    {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"));
        match stat {
            Ok(s) => {
                // stat 格式：pid (comm) state ...；comm 可能含空格/括号，
                // 取最后一个 ')' 后的第一个字段即 state。
                match s.rfind(')') {
                    Some(idx) => {
                        let rest = s[idx + 1..].trim_start();
                        !matches!(rest.chars().next(), Some('Z') | None)
                    }
                    None => false,
                }
            }
            Err(_) => false,
        }
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        match std::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .output()
        {
            Ok(o) => o.status.success(),
            Err(_) => false,
        }
    }
}

/// Windows 路径比较：不区分大小写，`/` 与 `\` 等价。
/// 纯函数，本机可测（Windows 分支的进程匹配都走它）。
pub fn exe_paths_equal(a: &Path, b: &Path) -> bool {
    let norm = |p: &Path| p.to_string_lossy().replace('/', "\\").to_lowercase();
    norm(a) == norm(b)
}

/// Windows 进程表快照（sysinfo）：每次调用都重新刷新，调用方按需取。
#[cfg(target_os = "windows")]
fn refresh_processes() -> sysinfo::System {
    let mut sys = sysinfo::System::new();
    sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
    sys
}

/// 用 `pgrep -f <可执行路径>` 找存活的进程 pid 列表（排除 pgrep 自身）。
/// 返回空列表 = 未运行。pgrep 不可用时返回 Err。
#[cfg(not(target_os = "windows"))]
pub fn pgrep_by_executable(executable_path: &str) -> Result<Vec<u32>, String> {
    let out = Command::new("pgrep")
        .args(["-f", executable_path])
        .output()
        .map_err(|e| format!("pgrep 调用失败：{e}"))?;
    let mut pids = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if let Ok(pid) = line.trim().parse::<u32>() {
            // 排除当前进程（pgrep -f 可能匹配到自己的命令行）。
            if pid != std::process::id() {
                pids.push(pid);
            }
        }
    }
    Ok(pids)
}

/// Windows：sysinfo 按 exe 完整路径找进程（路径比较不区分大小写，
/// `/` 与 `\` 等价）。返回空列表 = 未运行。
#[cfg(target_os = "windows")]
pub fn pgrep_by_executable(executable_path: &str) -> Result<Vec<u32>, String> {
    let expected = Path::new(executable_path);
    let mut pids = Vec::new();
    for (pid, proc_) in refresh_processes().processes() {
        if pid.as_u32() == std::process::id() {
            continue;
        }
        if let Some(exe) = proc_.exe() {
            if exe_paths_equal(exe, expected) {
                pids.push(pid.as_u32());
            }
        }
    }
    Ok(pids)
}

/// 查一个应用的运行状态。
pub fn check_running(
    app_id: &str,
    executable_path: &str,
    launched: &LaunchedPids,
) -> Result<RunningStatus, String> {
    launched.clear_if_dead(app_id);
    if let Some(pid) = launched.get(app_id) {
        if pid_alive(pid) {
            return Ok(RunningStatus::RunningByLauncher { pid });
        }
        launched.clear_if_dead(app_id);
    }
    let pids = pgrep_by_executable(executable_path)?;
    if pids.is_empty() {
        Ok(RunningStatus::NotRunning)
    } else {
        Ok(RunningStatus::RunningExternally { pids })
    }
}

/// Windows：`taskkill /PID <pid>`（sig 15，礼貌退出，给 GUI 应用发
/// WM_CLOSE）或 `taskkill /F /PID <pid>`（sig 9，强杀）。
/// taskkill 找不到进程时再探一次：已死就当成功（竞态下进程刚好退出）。
#[cfg(target_os = "windows")]
fn kill_with_signal(pid: u32, sig: i32) -> Result<(), String> {
    let mut cmd = Command::new("taskkill");
    if sig == 9 {
        cmd.arg("/F");
    }
    cmd.args(["/PID", &pid.to_string()]);
    let out = cmd
        .output()
        .map_err(|e| format!("taskkill 调用失败：{e}"))?;
    if out.status.success() {
        return Ok(());
    }
    if !pid_alive(pid) {
        return Ok(());
    }
    Err(format!(
        "taskkill /PID {pid} 失败：{}",
        String::from_utf8_lossy(&out.stderr).trim()
    ))
}

/// 给指定 pid 发指定信号（unix `kill -<sig> <pid>`；仅供本模块的
/// quit/清理流程用，sig 取 15=TERM、9=KILL）。
#[cfg(unix)]
fn kill_with_signal(pid: u32, sig: i32) -> Result<(), String> {
    let ok = Command::new("kill")
        .args([format!("-{sig}"), pid.to_string()])
        .status()
        .map_err(|e| format!("kill 调用失败：{e}"))?
        .success();
    if ok {
        Ok(())
    } else {
        Err(format!("向进程 {pid} 发送信号 {sig} 失败（进程可能已退出）"))
    }
}

#[cfg(not(any(unix, target_os = "windows")))]
fn kill_with_signal(_pid: u32, _sig: i32) -> Result<(), String> {
    Err("当前平台不支持 quit 流程".to_string())
}

/// 正则元字符转义：`pgrep -f` 的匹配串是 ERE 正则，`.app` 路径里的 `.`
/// 等字符必须转义，否则会当通配符误匹配无关进程。
/// 只在非 Windows 平台用（Windows 的 pgrep_by_fixed_string 走 sysinfo，
/// 按字面量包含匹配，不用正则）。
#[cfg(not(target_os = "windows"))]
fn escape_regex(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for c in s.chars() {
        if matches!(c, '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// 用 `pgrep -f <固定串>` 找 cmdline 含该固定串的进程 pid 列表（排除
/// 当前进程与 pgrep 自身；匹配串按字面量转义，不当正则用）。
#[cfg(not(target_os = "windows"))]
pub fn pgrep_by_fixed_string(fixed: &str) -> Result<Vec<u32>, String> {
    let out = Command::new("pgrep")
        .args(["-f", &escape_regex(fixed)])
        .output()
        .map_err(|e| format!("pgrep 调用失败：{e}"))?;
    let mut pids = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if let Ok(pid) = line.trim().parse::<u32>() {
            if pid != std::process::id() {
                pids.push(pid);
            }
        }
    }
    Ok(pids)
}

/// Windows：找 exe 路径或命令行里含该固定串的进程（残留清理用：
/// 固定串是应用的安装目录，语言服务器等子进程的 exe 路径都在它下面）。
/// 比较不区分大小写，`/` 与 `\` 等价。
#[cfg(target_os = "windows")]
pub fn pgrep_by_fixed_string(fixed: &str) -> Result<Vec<u32>, String> {
    let needle = fixed.replace('/', "\\").to_lowercase();
    let mut pids = Vec::new();
    for (pid, proc_) in refresh_processes().processes() {
        if pid.as_u32() == std::process::id() {
            continue;
        }
        let exe_hit = proc_
            .exe()
            .map(|e| {
                e.to_string_lossy()
                    .replace('/', "\\")
                    .to_lowercase()
                    .contains(&needle)
            })
            .unwrap_or(false);
        // sysinfo 0.32 的 cmd() 返回 &[OsString]（参数未必是 UTF-8），
        // 先转 lossy 再比较。
        let cmd_hit = proc_
            .cmd()
            .iter()
            .any(|a| a.to_string_lossy().to_lowercase().contains(&needle));
        if exe_hit || cmd_hit {
            pids.push(pid.as_u32());
        }
    }
    Ok(pids)
}

/// 退出后清残留（2026-11-25 新增，见模块头偏离说明）：
/// `pgrep -f <app_bundle_path>` 找该 `.app` 路径下的残留进程（主进程的
/// 语言服务器等子进程），每个先发 SIGTERM、等最多 2 秒，仍活着的再发
/// SIGKILL、再等最多 2 秒。返回被清理掉的 pid 列表（为空 = 无残留）。
/// SIGKILL 仍活着的进程返回 Err。只杀按该应用自己的 `.app` 路径匹配到
/// 的进程，不动无关进程。
pub fn cleanup_residual_processes(app_bundle_path: &str) -> Result<Vec<u32>, String> {
    let pids = pgrep_by_fixed_string(app_bundle_path)?;
    let mut cleaned = Vec::new();
    for pid in pids {
        if !pid_alive(pid) {
            continue;
        }
        // 先礼貌退出：SIGTERM，等最多 2 秒。
        let _ = kill_with_signal(pid, 15);
        let deadline = Instant::now() + Duration::from_secs(2);
        while pid_alive(pid) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(100));
        }
        if pid_alive(pid) {
            // 仍活着：SIGKILL，再等最多 2 秒。
            kill_with_signal(pid, 9)?;
            let deadline = Instant::now() + Duration::from_secs(2);
            while pid_alive(pid) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        if pid_alive(pid) {
            return Err(format!("残留进程 {pid} 在 SIGKILL 后仍存活"));
        }
        cleaned.push(pid);
    }
    Ok(cleaned)
}

/// 正常退出指定 pid：SIGTERM（Windows 上 `taskkill /PID`）后等待退出，
/// 最多 10 秒；超时中止报错。
/// 本函数绝不 SIGKILL（设计文档 9.3：退出走正常 quit 流程）；
/// 需要清残留子进程时由调用方另调 `cleanup_residual_processes`。
pub fn quit_pid_gracefully(pid: u32) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        if !pid_alive(pid) {
            return Ok(());
        }
        // taskkill 礼貌退出（不带 /F）；10 秒后仍活着由调用方决定，
        // 本函数绝不强杀（与 Unix 分支一致）。
        kill_with_signal(pid, 15)?;
    }
    #[cfg(unix)]
    {
        let ok = Command::new("kill")
            .args([pid.to_string()])
            .status()
            .map_err(|e| format!("kill 调用失败：{e}"))?
            .success();
        if !ok {
            return Err(format!("向进程 {pid} 发送 SIGTERM 失败（进程可能已退出）"));
        }
    }
    #[cfg(not(any(unix, target_os = "windows")))]
    {
        let _ = pid;
        return Err("当前平台不支持 quit 流程".to_string());
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if !pid_alive(pid) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Err(format!(
        "进程 {pid} 在 10 秒内未退出，已中止重启（未发送 SIGKILL）"
    ))
}

/// 直启命令预览（脱敏后，供界面“完整启动命令”展示与日志用）。
/// 格式：`ENV=*** ... <可执行路径> <args...>`（env 值脱敏）。
pub fn command_preview(
    executable_path: &str,
    env: &[(String, String)],
    args: &[String],
) -> String {
    let mut parts: Vec<String> = Vec::new();
    for (k, v) in env {
        if crate::redact::is_secret_key(k) {
            parts.push(format!("{k}=***"));
        } else {
            parts.push(format!("{k}={}", redact_text(v)));
        }
    }
    parts.push(shell_quote(executable_path));
    for a in args {
        parts.push(shell_quote(&redact_text(a)));
    }
    parts.join(" ")
}

fn shell_quote(s: &str) -> String {
    if s.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '-' | '_' | ':' | '=' | '@'))
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

/// 直启一个应用：Command 直启 executable_path，传入 env+args，
/// stdout/stderr 重定向到日志文件（脱敏后写入启动行，子进程输出原样
/// 落盘——子进程输出若含秘密是应用自身行为，启动行本身已脱敏）。
/// 返回子进程句柄（调用方 spawn 后立即返回，不等待退出）。
pub fn launch_direct(
    executable_path: &str,
    env: &[(String, String)],
    args: &[String],
    log_dir: &Path,
    log_stem: &str,
) -> Result<(Child, PathBuf), String> {
    std::fs::create_dir_all(log_dir)
        .map_err(|e| format!("创建日志目录失败：{e}"))?;
    let ts = chrono::Utc::now().format("%Y%m%d-%H%M%S").to_string();
    let log_path = log_dir.join(format!("{log_stem}-{ts}.log"));
    let log_file = std::fs::File::create(&log_path)
        .map_err(|e| format!("创建启动日志文件失败：{e}"))?;
    let err_file = log_file
        .try_clone()
        .map_err(|e| format!("复制日志句柄失败：{e}"))?;
    // 文件头只写脱敏后的命令；env 密码原文不写进文件头。
    let header = format!(
        "# baize-launcher launch log\n# command: {}\n",
        redact_text(&command_preview(executable_path, env, args))
    );
    {
        let mut f = log_file
            .try_clone()
            .map_err(|e| format!("复制日志句柄失败：{e}"))?;
        let _ = f.write_all(header.as_bytes());
    }
    let child = Command::new(executable_path)
        .args(args)
        .envs(env.iter().cloned())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(err_file))
        .spawn()
        .map_err(|e| format!("启动 {executable_path} 失败：{e}"))?;
    Ok((child, log_path))
}

/// 写一条 launch_logs（只追加不修改；error_summary 必须已脱敏）。
pub fn write_launch_log(
    db: &Db,
    app_id: Option<&str>,
    proxy_profile_id: Option<&str>,
    action: &str,
    channels_used_json: &str,
    result: &str,
    error_summary: Option<String>,
    duration_ms: Option<i64>,
) {
    let row = LaunchLogRow::new(
        app_id,
        proxy_profile_id,
        action,
        channels_used_json,
        result,
        error_summary.map(|e| redact_text(&e)),
        duration_ms,
    );
    if let Err(e) = db.insert_launch_log(&row) {
        eprintln!("写 launch_logs 失败：{e}");
    }
}

/// channels_used JSON 摘要（只记通道，不记 env 值）。
/// 新模型下 env 永远注入；`has_custom_args` 为真表示 args 非空——自动生成
/// 的 `--proxy-server` 或用户在高级里手填的自定义启动参数，记为 `args` 通道。
pub fn channels_json(has_custom_args: bool) -> String {
    serde_json::json!({
        "env": true,
        "args": has_custom_args,
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn command_preview_redacts_auth_url() {
        let env = vec![(
            "http_proxy".to_string(),
            "http://bob:s3cret@127.0.0.1:7890".to_string(),
        )];
        let preview = command_preview("/Applications/X.app/Contents/MacOS/X", &env, &["--proxy-server=http://bob:s3cret@127.0.0.1:7890".to_string()]);
        assert!(!preview.contains("s3cret"), "{preview}");
        assert!(preview.contains("http://127.0.0.1:7890"));
    }

    #[test]
    fn channels_json_always_env_and_args_only_when_custom_args() {
        assert_eq!(
            channels_json(false),
            serde_json::json!({"env": true, "args": false}).to_string()
        );
        assert_eq!(
            channels_json(true),
            serde_json::json!({"env": true, "args": true}).to_string()
        );
    }

    #[test]
    fn pid_alive_for_self_and_not_for_dead_pid() {
        assert!(pid_alive(std::process::id()));
        // 999999 几乎不可能存在；若存在则测试环境异常，跳过断言强度。
        assert!(!pid_alive(999999));
    }

    #[test]
    fn exe_paths_equal_ignores_case_and_separator() {
        assert!(exe_paths_equal(
            Path::new(r"C:\Program Files\Cursor\Cursor.exe"),
            Path::new("c:/program files/cursor/cursor.exe"),
        ));
        assert!(!exe_paths_equal(
            Path::new(r"C:\Program Files\Cursor\Cursor.exe"),
            Path::new(r"C:\Program Files\Code\Code.exe"),
        ));
    }

    #[test]
    fn pid_alive_treats_zombie_as_dead() {
        // /bin/true 瞬间退出、未 wait → 僵尸；/proc 仍在，但必须判死，
        // 否则 quit 流程会在它身上白等 10 秒。
        let mut child = Command::new("/bin/true").spawn().unwrap();
        let pid = child.id();
        let deadline = Instant::now() + Duration::from_secs(3);
        while pid_alive(pid) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(!pid_alive(pid), "僵尸进程应判为已死");
        let _ = child.wait();
    }

    #[test]
    fn launch_direct_spawns_fake_executable_and_env_reaches_it() {
        let dir = TempDir::new().unwrap();
        let script = dir.path().join("fakeapp");
        // 假可执行文件：把 env 写到指定文件（e2e 透传验证的探针）。
        let out_file = dir.path().join("env-out.txt");
        fs::write(
            &script,
            format!("#!/bin/sh\nenv > {}\nexec sleep 5\n", out_file.display()),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let env = vec![("http_proxy".to_string(), "http://127.0.0.1:7890".to_string())];
        let (mut child, log_path) = launch_direct(
            &script.to_string_lossy(),
            &env,
            &["--proxy-server=http://127.0.0.1:7890".to_string()],
            &dir.path().join("logs"),
            "fakeapp",
        )
        .unwrap();
        let pid = child.id();
        assert!(pid_alive(pid));
        // 等脚本把 env 落盘：轮询到内容出现 http_proxy 再读（最多 3 秒），
        // 只等文件存在不够——`env > file` 重定向建文件与写完内容之间有竞态。
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut content = String::new();
        while Instant::now() < deadline {
            if let Ok(c) = fs::read_to_string(&out_file) {
                if c.contains("http_proxy=") {
                    content = c;
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(content.contains("http_proxy=http://127.0.0.1:7890"), "{content}");
        assert!(log_path.exists());
        // 退出：SIGTERM 等待退出（quit 流程的最小验证）。
        quit_pid_gracefully(pid).unwrap();
        let _ = child.wait();
        assert!(!pid_alive(pid));
    }

    #[test]
    fn cleanup_residual_kills_term_ignoring_process_under_app_path() {
        // 假 .app 路径下的顽固进程（忽略 SIGTERM，模拟 Antigravity 的
        // 语言服务器）：清理先等 2 秒 SIGTERM，仍活着必须 SIGKILL。
        let dir = TempDir::new().unwrap();
        let app_dir = dir.path().join("FakeApp.app").join("Contents").join("MacOS");
        fs::create_dir_all(&app_dir).unwrap();
        let script = app_dir.join("FakeApp");
        fs::write(&script, "#!/bin/sh\ntrap '' TERM\nsleep 30\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let mut child = Command::new(&script)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();
        assert!(pid_alive(pid));
        let cleaned =
            cleanup_residual_processes(&dir.path().join("FakeApp.app").to_string_lossy())
                .unwrap();
        assert!(cleaned.contains(&pid), "应清理掉顽固进程 {pid}：{cleaned:?}");
        assert!(!pid_alive(pid));
        let _ = child.wait();
    }

    #[test]
    fn cleanup_residual_returns_empty_when_nothing_running() {
        let dir = TempDir::new().unwrap();
        let cleaned =
            cleanup_residual_processes(&dir.path().join("NoSuch.app").to_string_lossy())
                .unwrap();
        assert!(cleaned.is_empty());
    }

    #[test]
    fn quit_gracefully_times_out_on_ignoring_process() {
        let dir = TempDir::new().unwrap();
        let script = dir.path().join("stubborn");
        fs::write(&script, "#!/bin/sh\ntrap '' TERM\nsleep 30\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let mut child = Command::new(&script)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();
        let started = Instant::now();
        let err = quit_pid_gracefully(pid).unwrap_err();
        assert!(err.contains("10 秒内未退出"), "{err}");
        assert!(started.elapsed() >= Duration::from_secs(10));
        // 收尾：直接 kill（测试清理用，不是产品流程）。
        let _ = child.kill();
        let _ = child.wait();
    }
}
