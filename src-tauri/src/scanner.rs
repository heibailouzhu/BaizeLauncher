//! 应用扫描（设计文档第 9.1 节，Phase 1）。
//!
//! 扫描范围：`/Applications` 与 `~/Applications`，递归一层（含 Utilities
//! 等子目录中的应用）。读取每个 `.app/Contents/Info.plist` 的
//! CFBundleName、CFBundleIdentifier、CFBundleExecutable、
//! CFBundleShortVersionString，并提取图标缓存路径（不存在可空）。
//!
//! 扫描目录可注入：环境变量 `BAIZE_LAUNCHER_SCAN_DIRS`（`:` 分隔的多目录）
//! 或调用方直接传目录列表。不要写死只扫真 `/Applications`，否则 Linux
//! 上无法用模拟夹具验证。
//!
//! Info.plist 解析：不引入 plist 依赖，手写最小 XML plist 解析——
//! 只找 `<key>NAME</key>` 后紧跟的 `<string>VALUE</string>`。
//! 只读文件，不执行被扫描应用的任何代码。
//!
//! 二进制 plist（如 Muse.app 的 Info.plist）：XML 文本直读失败时，
//! macOS 上调 `/usr/bin/plutil -convert xml1 -o - <path>` 转成 XML
//! 再解析；plutil 不存在或转换失败时返回 None（保持旧行为，不崩）。
//! 测试用环境变量 `BAIZE_LAUNCHER_PLUTIL` 覆盖 plutil 可执行文件路径，
//! Linux 上也能测转换分支。

use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::detector::detect;

/// 默认扫描目录：macOS 上 `/Applications` 与 `~/Applications`；
/// Windows 上开始菜单的两个 Programs 目录（公共 + 当前用户）。
pub fn default_scan_dirs() -> Vec<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        let mut dirs = Vec::new();
        if let Some(pd) = std::env::var_os("ProgramData") {
            dirs.push(
                PathBuf::from(pd)
                    .join("Microsoft")
                    .join("Windows")
                    .join("Start Menu")
                    .join("Programs"),
            );
        }
        if let Some(appdata) = std::env::var_os("APPDATA") {
            dirs.push(
                PathBuf::from(appdata)
                    .join("Microsoft")
                    .join("Windows")
                    .join("Start Menu")
                    .join("Programs"),
            );
        }
        return dirs;
    }
    #[cfg(not(target_os = "windows"))]
    {
        let mut dirs = vec![PathBuf::from("/Applications")];
        if let Some(home) = std::env::var_os("HOME") {
            dirs.push(PathBuf::from(home).join("Applications"));
        }
        dirs
    }
}

/// 解析扫描目录：环境变量 `BAIZE_LAUNCHER_SCAN_DIRS` 优先（macOS/Linux
/// 用 `:` 分隔，Windows 用 `;` 分隔），否则用默认目录。
pub fn resolve_scan_dirs() -> Vec<PathBuf> {
    if let Ok(v) = std::env::var("BAIZE_LAUNCHER_SCAN_DIRS") {
        let sep = if cfg!(target_os = "windows") { ';' } else { ':' };
        let dirs: Vec<PathBuf> = v
            .split(sep)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .collect();
        if !dirs.is_empty() {
            return dirs;
        }
    }
    default_scan_dirs()
}

/// 扫描到的一条应用（尚未入库；`already_added` 由调用方按 bundle id
/// 对照库里已有记录填写）。
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ScannedApp {
    pub bundle_id: String,
    pub display_name: String,
    pub app_path: String,
    pub executable_path: String,
    pub version: Option<String>,
    pub icon_cache_path: Option<String>,
    pub detected_framework: String,
    pub detection_evidence: String,
    #[serde(default)]
    pub already_added: bool,
}

/// 从 XML plist 文本里取 `<key>name</key>` 后紧跟的 `<string>value</string>`。
/// 找不到返回 None（不猜、不报错，调用方用 fallback）。
pub fn plist_string_value(text: &str, key: &str) -> Option<String> {
    let key_tag = format!("<key>{key}</key>");
    let pos = text.find(&key_tag)? + key_tag.len();
    let rest = &text[pos..];
    // 跳过空白与注释；只接受紧跟的 <string>…</string>。
    let rest = rest.trim_start();
    let open = "<string>";
    let close = "</string>";
    let rest = rest.strip_prefix(open)?;
    let end = rest.find(close)?;
    let raw = &rest[..end];
    Some(unescape_xml(raw))
}

/// XML 转义还原（plist 里常见的五种实体；其余原样）。
fn unescape_xml(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

/// 读 Info.plist 文本：XML 文本直接读；二进制 plist 在 macOS 上经
/// plutil 转 XML。plutil 路径可用 `BAIZE_LAUNCHER_PLUTIL` 环境变量
/// 覆盖（测试用）；转换失败、输出非 UTF-8、plutil 不存在时返回 None。
pub fn read_plist_text(plist_path: &Path) -> Option<String> {
    if let Ok(text) = std::fs::read_to_string(plist_path) {
        return Some(text);
    }
    // 二进制 plist（read_to_string 因非 UTF-8 失败）才走到这里。
    let plutil = match std::env::var("BAIZE_LAUNCHER_PLUTIL") {
        Ok(v) if !v.trim().is_empty() => v,
        _ => {
            if cfg!(target_os = "macos") {
                "/usr/bin/plutil".to_string()
            } else {
                return None;
            }
        }
    };
    let output = std::process::Command::new(&plutil)
        .args(["-convert", "xml1", "-o", "-"])
        .arg(plist_path)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout).ok()
}

/// 解析一个 Windows 快捷方式（.lnk，MS-SHLLINK）：只读 LinkInfo 里的
/// LocalBasePath（IsUnicode 时读 Unicode 版偏移），返回目标路径。
/// 纯函数，不碰系统、不调 PowerShell，本机用 tests/fixtures/StartMenu/
/// 的两个夹具验证；真机上的真实快捷方式靠 Windows 构建后实扫验证。
/// LinkInfo 里没有本地路径（如纯网络快捷方式）时返回 None。
pub fn parse_lnk_target(bytes: &[u8]) -> Option<PathBuf> {
    if bytes.len() < 76 {
        return None;
    }
    let header_size = u32::from_le_bytes(bytes[0..4].try_into().ok()?);
    if header_size != 76 {
        return None;
    }
    let flags = u32::from_le_bytes(bytes[20..24].try_into().ok()?);
    let has_id_list = flags & 0x1 != 0;
    let has_link_info = flags & 0x2 != 0;
    let is_unicode = flags & 0x80 != 0;
    if !has_link_info {
        return None;
    }
    let mut off = 76usize;
    if has_id_list {
        if bytes.len() < off + 2 {
            return None;
        }
        let id_size = u16::from_le_bytes(bytes[off..off + 2].try_into().ok()?) as usize;
        off += 2 + id_size;
    }
    // LinkInfo 至少 28 字节（到 CommonPathSuffixOffset 为止）。
    if bytes.len() < off + 28 {
        return None;
    }
    let link_info_size = u32::from_le_bytes(bytes[off..off + 4].try_into().ok()?) as usize;
    let info_header_size = u32::from_le_bytes(bytes[off + 4..off + 8].try_into().ok()?) as usize;
    let info_flags = u32::from_le_bytes(bytes[off + 8..off + 12].try_into().ok()?);
    if info_flags & 0x1 == 0 {
        return None; // 无 VolumeIDAndLocalBasePath，没有本地目标路径。
    }
    let base_off = u32::from_le_bytes(bytes[off + 16..off + 20].try_into().ok()?) as usize;
    // Unicode 快捷方式优先读 +28 处的 Unicode 偏移（须 header_size >= 36）。
    let target_off = if is_unicode && info_header_size >= 36 {
        let uoff = u32::from_le_bytes(bytes[off + 28..off + 32].try_into().ok()?) as usize;
        if uoff != 0 {
            uoff
        } else {
            base_off
        }
    } else {
        base_off
    };
    if target_off == 0 {
        return None;
    }
    let start = off.checked_add(target_off)?;
    let end_limit = off.saturating_add(link_info_size).min(bytes.len());
    if start >= end_limit {
        return None;
    }
    let text = if is_unicode {
        // UTF-16LE，按 2 字节单元扫到 0x0000 为止。
        let mut units = Vec::new();
        let mut i = start;
        while i + 1 < end_limit {
            let u = u16::from_le_bytes([bytes[i], bytes[i + 1]]);
            if u == 0 {
                break;
            }
            units.push(u);
            i += 2;
        }
        String::from_utf16_lossy(&units)
    } else {
        let mut end = start;
        while end < end_limit && bytes[end] != 0 {
            end += 1;
        }
        String::from_utf8_lossy(&bytes[start..end]).into_owned()
    };
    if text.trim().is_empty() {
        return None;
    }
    Some(PathBuf::from(text))
}

/// 递归收集给定目录下的 .lnk 快捷方式（深度最多 4 层，覆盖开始菜单的
/// 子文件夹），返回（快捷方式名去后缀，目标路径）。纯函数，本机可测；
/// 目标是否存在、是不是 .exe 由调用方（Windows 扫描分支）再筛。
pub fn collect_lnk_targets(dirs: &[PathBuf]) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    for dir in dirs {
        collect_lnk_in(dir, 0, &mut out);
    }
    out
}

fn collect_lnk_in(dir: &Path, depth: usize, out: &mut Vec<(String, PathBuf)>) {
    if depth > 4 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for path in paths {
        if path.is_dir() {
            collect_lnk_in(&path, depth + 1, out);
        } else if path
            .extension()
            .map(|e| e.eq_ignore_ascii_case("lnk"))
            .unwrap_or(false)
        {
            if let Ok(bytes) = std::fs::read(&path) {
                if let Some(target) = parse_lnk_target(&bytes) {
                    let name = path
                        .file_stem()
                        .map(|s| s.to_string_lossy().to_string())
                        .unwrap_or_default();
                    out.push((name, target));
                }
            }
        }
    }
}

/// 解析一个 Windows `.exe`：身份即 exe 绝对路径（Windows 没有 bundle id；
/// 日志文件名那处已把 `\` 也换成下划线），显示名取 exe 文件名，
/// app_path 取 exe 所在安装目录（残留清理按目录匹配子进程），
/// version 暂无（PE 版本信息不在本批做）。纯函数，本机可测。
pub fn parse_windows_exe(exe_path: &Path) -> Option<ScannedApp> {
    if !exe_path.is_file() {
        return None;
    }
    if !exe_path
        .extension()
        .map(|e| e.eq_ignore_ascii_case("exe"))
        .unwrap_or(false)
    {
        return None;
    }
    let install_dir = exe_path.parent()?.to_path_buf();
    let stem = exe_path
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())?;
    let (framework, evidence) = detect(&install_dir);
    Some(ScannedApp {
        bundle_id: exe_path.display().to_string(),
        display_name: stem,
        app_path: install_dir.display().to_string(),
        executable_path: exe_path.display().to_string(),
        version: None,
        icon_cache_path: None,
        detected_framework: framework.as_str().to_string(),
        detection_evidence: evidence,
        already_added: false,
    })
}

/// 解析一个 `.app` 目录。Info.plist 缺失或 bundle id 缺失时返回 None
/// （扫描时跳过该项，不让它进列表）。
/// `.exe` 文件走 [`parse_windows_exe`]（Windows 扫描与手动添加共用）。
pub fn parse_app(app_path: &Path) -> Option<ScannedApp> {
    if app_path
        .extension()
        .map(|e| e.eq_ignore_ascii_case("exe"))
        .unwrap_or(false)
    {
        return parse_windows_exe(app_path);
    }
    let plist_path = app_path.join("Contents/Info.plist");
    let text = read_plist_text(&plist_path)?;
    let bundle_id = plist_string_value(&text, "CFBundleIdentifier")?;
    if bundle_id.trim().is_empty() {
        return None;
    }
    let bundle_name = plist_string_value(&text, "CFBundleName");
    let display_name = bundle_name.clone().unwrap_or_else(|| {
        app_path
            .file_stem()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| bundle_id.clone())
    });
    let executable_name = plist_string_value(&text, "CFBundleExecutable")
        .unwrap_or_else(|| display_name.clone());
    let executable_path = app_path
        .join("Contents/MacOS")
        .join(&executable_name);
    let version = plist_string_value(&text, "CFBundleShortVersionString");
    let icon_cache_path = find_icon(app_path).map(|p| p.display().to_string());
    let (framework, evidence) = detect(app_path);
    Some(ScannedApp {
        bundle_id,
        display_name,
        app_path: app_path.display().to_string(),
        executable_path: executable_path.display().to_string(),
        version,
        icon_cache_path,
        detected_framework: framework.as_str().to_string(),
        detection_evidence: evidence,
        already_added: false,
    })
}

/// 图标：优先 `Contents/Resources/AppIcon.icns`，否则取 Resources 下
/// 第一个 `.icns`（按文件名排序取其一）；都没有返回 None。
fn find_icon(app_path: &Path) -> Option<PathBuf> {
    let resources = app_path.join("Contents/Resources");
    let preferred = resources.join("AppIcon.icns");
    if preferred.is_file() {
        return Some(preferred);
    }
    let entries = std::fs::read_dir(&resources).ok()?;
    let mut icns: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.extension()
                .map(|e| e.eq_ignore_ascii_case("icns"))
                .unwrap_or(false)
        })
        .collect();
    icns.sort();
    icns.into_iter().next()
}

/// 扫描给定目录列表：macOS 上每目录直属的 `.app` + 一层子目录里的
/// `.app`（覆盖 Utilities 等子目录）；Windows 上递归收集 .lnk 快捷方式
/// 并解析出目标 .exe。结果按显示名排序；同 bundle id 去重
///（保留先扫到的那条）。
pub fn scan_dirs(dirs: &[PathBuf]) -> Vec<ScannedApp> {
    #[cfg(target_os = "windows")]
    {
        return scan_windows_dirs(dirs);
    }
    #[cfg(not(target_os = "windows"))]
    {
        let mut out: Vec<ScannedApp> = Vec::new();
        let mut seen: Vec<String> = Vec::new();
        for dir in dirs {
            scan_one_level(dir, &mut out, &mut seen);
        }
        out.sort_by(|a, b| a.display_name.cmp(&b.display_name));
        out
    }
}

/// Windows 扫描：.lnk 目标必须是真实存在的 .exe；显示名优先用快捷方式
/// 名（比 exe 文件名更像用户认识的名字，如“Google Chrome”）。
#[cfg(target_os = "windows")]
fn scan_windows_dirs(dirs: &[PathBuf]) -> Vec<ScannedApp> {
    let mut out: Vec<ScannedApp> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for (name, target) in collect_lnk_targets(dirs) {
        if !target.exists() {
            continue;
        }
        if !target
            .extension()
            .map(|e| e.eq_ignore_ascii_case("exe"))
            .unwrap_or(false)
        {
            continue;
        }
        if let Some(mut app) = parse_windows_exe(&target) {
            if !name.trim().is_empty() {
                app.display_name = name;
            }
            if !seen.contains(&app.bundle_id) {
                seen.push(app.bundle_id.clone());
                out.push(app);
            }
        }
    }
    out.sort_by(|a, b| a.display_name.cmp(&b.display_name));
    out
}

/// 只在非 Windows 平台用（Windows 扫描走 .lnk 收集）。
#[cfg(not(target_os = "windows"))]
fn scan_one_level(dir: &Path, out: &mut Vec<ScannedApp>, seen: &mut Vec<String>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for path in paths {
        if path
            .extension()
            .map(|e| e.eq_ignore_ascii_case("app"))
            .unwrap_or(false)
            && path.is_dir()
        {
            if let Some(app) = parse_app(&path) {
                if !seen.contains(&app.bundle_id) {
                    seen.push(app.bundle_id.clone());
                    out.push(app);
                }
            }
        } else if path.is_dir() {
            // 递归一层：子目录（如 Utilities）里的 .app。
            let Ok(sub) = std::fs::read_dir(&path) else {
                continue;
            };
            let mut sub_paths: Vec<PathBuf> =
                sub.flatten().map(|e| e.path()).collect();
            sub_paths.sort();
            for sub_path in sub_paths {
                if sub_path
                    .extension()
                    .map(|e| e.eq_ignore_ascii_case("app"))
                    .unwrap_or(false)
                    && sub_path.is_dir()
                {
                    if let Some(app) = parse_app(&sub_path) {
                        if !seen.contains(&app.bundle_id) {
                            seen.push(app.bundle_id.clone());
                            out.push(app);
                        }
                    }
                }
            }
        }
    }
}

/// 搜索过滤：按显示名 / bundle id 子串匹配（大小写不敏感；拼音是 P1，不做）。
pub fn filter_apps<'a>(apps: &'a [ScannedApp], query: &str) -> Vec<&'a ScannedApp> {
    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return apps.iter().collect();
    }
    apps.iter()
        .filter(|a| {
            a.display_name.to_lowercase().contains(&q)
                || a.bundle_id.to_lowercase().contains(&q)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    const PLIST: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key>
    <string>FakeCursor</string>
    <key>CFBundleIdentifier</key>
    <string>com.example.fakecursor</string>
    <key>CFBundleExecutable</key>
    <string>FakeCursor</string>
    <key>CFBundleShortVersionString</key>
    <string>1.2.3</string>
</dict>
</plist>"#;

    pub fn make_fixture_app(dir: &Path, name: &str, plist: &str) -> PathBuf {
        let app = dir.join(name);
        fs::create_dir_all(app.join("Contents/MacOS")).unwrap();
        fs::create_dir_all(app.join("Contents/Resources")).unwrap();
        fs::write(app.join("Contents/Info.plist"), plist).unwrap();
        fs::write(app.join("Contents/MacOS").join(name.trim_end_matches(".app")), "#!/bin/sh\n").unwrap();
        app
    }

    #[test]
    fn plist_string_value_reads_keys() {
        assert_eq!(
            plist_string_value(PLIST, "CFBundleIdentifier").as_deref(),
            Some("com.example.fakecursor")
        );
        assert_eq!(
            plist_string_value(PLIST, "CFBundleShortVersionString").as_deref(),
            Some("1.2.3")
        );
        assert_eq!(plist_string_value(PLIST, "NoSuchKey"), None);
    }

    #[test]
    fn parse_app_extracts_all_fields() {
        let dir = TempDir::new().unwrap();
        let app = make_fixture_app(dir.path(), "FakeCursor.app", PLIST);
        let parsed = parse_app(&app).expect("fixture app must parse");
        assert_eq!(parsed.bundle_id, "com.example.fakecursor");
        assert_eq!(parsed.display_name, "FakeCursor");
        assert_eq!(parsed.version.as_deref(), Some("1.2.3"));
        assert!(parsed.executable_path.ends_with("Contents/MacOS/FakeCursor"));
        assert_eq!(parsed.detected_framework, "native");
    }

    #[test]
    fn parse_app_without_bundle_id_is_skipped() {
        let dir = TempDir::new().unwrap();
        let app = dir.path().join("NoId.app");
        fs::create_dir_all(app.join("Contents/MacOS")).unwrap();
        fs::write(
            app.join("Contents/Info.plist"),
            "<plist><dict><key>CFBundleName</key><string>X</string></dict></plist>",
        )
        .unwrap();
        assert!(parse_app(&app).is_none());
    }

    // BAIZE_LAUNCHER_PLUTIL 是进程级环境变量，测转换分支的用例用
    // 同一把锁串行，避免并行跑时互相干扰。
    static PLUTIL_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn bin_fixture_app() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/BinTest.app")
    }

    fn fake_plutil() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fake-plutil.sh")
    }

    #[test]
    fn parse_app_reads_binary_plist_via_plutil_env() {
        let _guard = PLUTIL_ENV_LOCK.lock().unwrap();
        let app = bin_fixture_app();
        assert!(
            app.join("Contents/Info.plist").is_file(),
            "缺二进制夹具 tests/fixtures/BinTest.app"
        );
        std::env::set_var("BAIZE_LAUNCHER_PLUTIL", fake_plutil());
        let parsed = parse_app(&app);
        std::env::remove_var("BAIZE_LAUNCHER_PLUTIL");
        let parsed = parsed.expect("二进制 plist 经假 plutil 应能解析");
        assert_eq!(parsed.bundle_id, "com.example.bintest");
        assert_eq!(parsed.display_name, "BinTest");
        assert_eq!(parsed.version.as_deref(), Some("2.0.0"));
        assert!(parsed.executable_path.ends_with("Contents/MacOS/BinTest"));
    }

    #[test]
    fn read_plist_text_bad_plutil_returns_none() {
        let _guard = PLUTIL_ENV_LOCK.lock().unwrap();
        let plist = bin_fixture_app().join("Contents/Info.plist");
        std::env::set_var("BAIZE_LAUNCHER_PLUTIL", "/nonexistent/plutil");
        let got = read_plist_text(&plist);
        std::env::remove_var("BAIZE_LAUNCHER_PLUTIL");
        assert!(got.is_none(), "plutil 不存在时应返回 None");
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn parse_app_binary_plist_without_plutil_is_skipped_on_linux() {
        let _guard = PLUTIL_ENV_LOCK.lock().unwrap();
        // Linux 上没有 /usr/bin/plutil、也不设 BAIZE_LAUNCHER_PLUTIL：
        // 二进制 plist 保持旧行为（解析失败、扫描时跳过）。
        std::env::remove_var("BAIZE_LAUNCHER_PLUTIL");
        assert!(parse_app(&bin_fixture_app()).is_none());
    }

    #[test]
    fn scan_dirs_recurses_one_level_and_dedups() {
        let dir = TempDir::new().unwrap();
        let apps_dir = dir.path().join("Applications");
        fs::create_dir_all(apps_dir.join("Utilities")).unwrap();
        make_fixture_app(&apps_dir, "FakeCursor.app", PLIST);
        let java_plist = PLIST.replace("com.example.fakecursor", "com.example.fakejava")
            .replace("FakeCursor", "FakeJava");
        make_fixture_app(&apps_dir.join("Utilities"), "FakeJava.app", &java_plist);
        // 同 bundle id 的第二份（升级残留）：只保留第一条。
        make_fixture_app(&apps_dir.join("Utilities"), "FakeCursor2.app", PLIST);
        let found = scan_dirs(std::slice::from_ref(&apps_dir));
        assert_eq!(found.len(), 2, "expected 2 unique apps, got {found:?}");
        assert!(found.iter().any(|a| a.bundle_id == "com.example.fakecursor"));
        assert!(found.iter().any(|a| a.bundle_id == "com.example.fakejava"));
    }

    #[test]
    fn filter_apps_matches_name_and_bundle_id() {
        let dir = TempDir::new().unwrap();
        let app = make_fixture_app(dir.path(), "FakeCursor.app", PLIST);
        let parsed = parse_app(&app).unwrap();
        let apps = vec![parsed];
        assert_eq!(filter_apps(&apps, "cursor").len(), 1);
        assert_eq!(filter_apps(&apps, "com.example").len(), 1);
        assert_eq!(filter_apps(&apps, "nomatch").len(), 0);
        assert_eq!(filter_apps(&apps, "").len(), 1);
    }

    #[test]
    fn resolve_scan_dirs_prefers_env_var() {
        std::env::set_var("BAIZE_LAUNCHER_SCAN_DIRS", "/tmp/a:/tmp/b");
        let dirs = resolve_scan_dirs();
        assert_eq!(dirs, vec![PathBuf::from("/tmp/a"), PathBuf::from("/tmp/b")]);
        std::env::remove_var("BAIZE_LAUNCHER_SCAN_DIRS");
    }

    fn start_menu_fixtures() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/StartMenu")
    }

    #[test]
    fn parse_lnk_target_reads_ansi_and_unicode_fixtures() {
        let dir = start_menu_fixtures();
        let ansi = std::fs::read(dir.join("Cursor.lnk")).unwrap();
        assert_eq!(
            parse_lnk_target(&ansi).as_deref(),
            Some(Path::new(r"C:\Program Files\Cursor\Cursor.exe"))
        );
        let unicode = std::fs::read(dir.join("Notepad++.lnk")).unwrap();
        assert_eq!(
            parse_lnk_target(&unicode).as_deref(),
            Some(Path::new(r"C:\Program Files\Notepad++\notepad++.exe"))
        );
    }

    #[test]
    fn parse_lnk_target_rejects_garbage() {
        assert!(parse_lnk_target(&[]).is_none());
        assert!(parse_lnk_target(b"not a shortcut at all, way too short").is_none());
        // 76 字节全零：header_size 为 0，不通过。
        assert!(parse_lnk_target(&[0u8; 76]).is_none());
    }

    #[test]
    fn collect_lnk_targets_walks_fixture_start_menu() {
        let found = collect_lnk_targets(&[start_menu_fixtures()]);
        assert_eq!(found.len(), 2, "expected 2 lnk targets, got {found:?}");
        assert!(found.iter().any(|(n, t)| n == "Cursor"
            && t == Path::new(r"C:\Program Files\Cursor\Cursor.exe")));
        assert!(found.iter().any(|(n, t)| n == "Notepad++"
            && t == Path::new(r"C:\Program Files\Notepad++\notepad++.exe")));
    }

    #[test]
    fn parse_windows_exe_builds_scanned_app() {
        let dir = TempDir::new().unwrap();
        let install = dir.path().join("Cursor");
        fs::create_dir_all(&install).unwrap();
        let exe = install.join("Cursor.exe");
        fs::write(&exe, b"MZ fake").unwrap();
        let parsed = parse_windows_exe(&exe).expect("fake exe must parse");
        assert_eq!(parsed.bundle_id, exe.display().to_string());
        assert_eq!(parsed.display_name, "Cursor");
        assert_eq!(parsed.app_path, install.display().to_string());
        assert_eq!(parsed.executable_path, exe.display().to_string());
        assert_eq!(parsed.version, None);
        // 空安装目录：无 Electron/Java 信号，推测原生。
        assert_eq!(parsed.detected_framework, "native");
        // 非 .exe 与不存在的文件解析失败。
        assert!(parse_windows_exe(&install.join("readme.txt")).is_none());
        assert!(parse_windows_exe(&install.join("Missing.exe")).is_none());
    }

    #[test]
    fn parse_windows_exe_detects_electron_via_resources_asar() {
        let dir = TempDir::new().unwrap();
        let install = dir.path().join("Antigravity");
        fs::create_dir_all(install.join("resources")).unwrap();
        let exe = install.join("Antigravity.exe");
        fs::write(&exe, b"MZ fake").unwrap();
        fs::write(install.join("resources/app.asar"), b"fake").unwrap();
        let parsed = parse_windows_exe(&exe).unwrap();
        assert_eq!(parsed.detected_framework, "electron");
    }
}
