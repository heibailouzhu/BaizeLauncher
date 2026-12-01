//! 框架自动识别（设计文档第 6 章）。
//!
//! 2026-11-25 起只当展示信息用（扫描列表里“推测为 electron”那行），
//! 不再驱动任何通道默认值——内置模板与三层匹配已整个去掉。
//!
//! 只看包内容，不猜名字、不执行被添加应用的任何代码、不联网：
//! - Electron：包内有 `Electron Framework.framework` 或 `Resources/app.asar`
//!   或 `Resources/app/`；
//! - Java：包内有 `jbr/` 或 `*.vmoptions`；
//! - CLI：以可执行文件方式添加（路径不是 `.app`）；
//! - 原生/未知：以上信号均不成立。
//! 结果存 `apps.detected_framework` + `detection_evidence`（命中信号原文），
//! 界面文案必须写“推测”。

use std::path::Path;

/// 识别出的框架（与 apps.detected_framework 的 CHECK 约束一致）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framework {
    Electron,
    Java,
    Cli,
    Native,
    Unknown,
}

impl Framework {
    pub fn as_str(&self) -> &'static str {
        match self {
            Framework::Electron => "electron",
            Framework::Java => "java",
            Framework::Cli => "cli",
            Framework::Native => "native",
            Framework::Unknown => "unknown",
        }
    }
}

/// 识别一个应用包。`app_path` 为 `.app` 目录、Windows 安装目录
/// 或可执行文件路径。返回（框架，命中信号原文；无信号时为空字符串）。
///
/// 两套布局都看，不按平台分流（纯路径检查，本机可全测）：
/// macOS `.app` 看 Contents 内；Windows 安装目录看目录本身
///（`resources/app.asar`、`jbr/`、`*.vmoptions` 都在 exe 旁边）。
pub fn detect(app_path: &Path) -> (Framework, String) {
    // 非 .app 目录：Windows 安装目录布局（exe 所在目录）。
    let is_app_bundle = app_path
        .extension()
        .map(|e| e.eq_ignore_ascii_case("app"))
        .unwrap_or(false);
    if !is_app_bundle && app_path.is_dir() {
        return detect_install_dir(app_path);
    }
    if !is_app_bundle {
        // 可执行文件本身：用户以可执行文件方式手动添加 → CLI。
        return (
            Framework::Cli,
            "以可执行文件方式添加，无 .app 窗口结构".to_string(),
        );
    }
    let contents = app_path.join("Contents");
    if !contents.is_dir() {
        return (Framework::Unknown, "包内无 Contents 目录".to_string());
    }

    // Electron 强信号（任一成立即判定）。
    let mut evidence = Vec::new();
    if contents.join("Frameworks/Electron Framework.framework").exists() {
        evidence.push("包内含 Frameworks/Electron Framework.framework");
    }
    if contents.join("Resources/app.asar").exists() {
        evidence.push("包内含 Resources/app.asar");
    }
    if contents.join("Resources/app").is_dir() {
        evidence.push("包内含 Resources/app/ 目录");
    }
    if !evidence.is_empty() {
        return (Framework::Electron, evidence.join("；"));
    }

    // Java 强信号。
    let mut java_evidence: Vec<String> = Vec::new();
    if contents.join("jbr").exists() {
        java_evidence.push("包内含 jbr/ 目录".to_string());
    }
    if let Ok(entries) = std::fs::read_dir(&contents) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.ends_with(".vmoptions") {
                java_evidence.push(format!("包内含 {name}"));
            }
        }
    }
    if !java_evidence.is_empty() {
        return (Framework::Java, java_evidence.join("；"));
    }

    // 以上信号均不成立 → 原生/未知（界面写“推测”）。
    (
        Framework::Native,
        "未命中 Electron/Java 信号，推测为原生应用".to_string(),
    )
}

/// Windows 安装目录布局：`resources/app.asar` 或 `resources/app/` →
/// Electron；`jbr/` 或 `*.vmoptions` → Java；否则推测原生。
/// 纯函数（只看目录内容），macOS/Linux 上也能测。
fn detect_install_dir(dir: &Path) -> (Framework, String) {
    let mut evidence = Vec::new();
    if dir.join("resources/app.asar").exists() {
        evidence.push("目录含 resources/app.asar");
    }
    if dir.join("resources/app").is_dir() {
        evidence.push("目录含 resources/app/ 目录");
    }
    if !evidence.is_empty() {
        return (Framework::Electron, evidence.join("；"));
    }
    let mut java_evidence: Vec<String> = Vec::new();
    if dir.join("jbr").exists() {
        java_evidence.push("目录含 jbr/ 目录".to_string());
    }
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.ends_with(".vmoptions") {
                java_evidence.push(format!("目录含 {name}"));
            }
        }
    }
    if !java_evidence.is_empty() {
        return (Framework::Java, java_evidence.join("；"));
    }
    (
        Framework::Native,
        "未命中 Electron/Java 信号，推测为原生应用".to_string(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    fn make_app(dir: &Path, name: &str) -> std::path::PathBuf {
        let app = dir.join(name);
        fs::create_dir_all(app.join("Contents/MacOS")).unwrap();
        fs::create_dir_all(app.join("Contents/Resources")).unwrap();
        app
    }

    #[test]
    fn electron_via_asar() {
        let dir = TempDir::new().unwrap();
        let app = make_app(dir.path(), "FakeElectron.app");
        fs::write(app.join("Contents/Resources/app.asar"), b"fake").unwrap();
        let (fw, ev) = detect(&app);
        assert_eq!(fw, Framework::Electron);
        assert!(ev.contains("app.asar"), "{ev}");
    }

    #[test]
    fn electron_via_framework() {
        let dir = TempDir::new().unwrap();
        let app = make_app(dir.path(), "FakeElectron2.app");
        fs::create_dir_all(
            app.join("Contents/Frameworks/Electron Framework.framework"),
        )
        .unwrap();
        let (fw, _) = detect(&app);
        assert_eq!(fw, Framework::Electron);
    }

    #[test]
    fn java_via_jbr_and_vmoptions() {
        let dir = TempDir::new().unwrap();
        let app = make_app(dir.path(), "FakeIdea.app");
        fs::create_dir_all(app.join("Contents/jbr")).unwrap();
        fs::write(app.join("Contents/idea.vmoptions"), b"-Xmx1g").unwrap();
        let (fw, ev) = detect(&app);
        assert_eq!(fw, Framework::Java);
        assert!(ev.contains("jbr"), "{ev}");
    }

    #[test]
    fn plain_app_is_native_with_guess_wording() {
        let dir = TempDir::new().unwrap();
        let app = make_app(dir.path(), "FakeNative.app");
        let (fw, ev) = detect(&app);
        assert_eq!(fw, Framework::Native);
        assert!(ev.contains("推测"), "{ev}");
    }

    #[test]
    fn executable_path_is_cli() {
        let dir = TempDir::new().unwrap();
        let exe = dir.path().join("mytool");
        fs::write(&exe, b"#!/bin/sh\n").unwrap();
        let (fw, _) = detect(&exe);
        assert_eq!(fw, Framework::Cli);
    }

    #[test]
    fn windows_install_dir_electron_via_resources_asar() {
        let dir = TempDir::new().unwrap();
        let install = dir.path().join("Cursor");
        fs::create_dir_all(install.join("resources")).unwrap();
        fs::write(install.join("resources/app.asar"), b"fake").unwrap();
        let (fw, ev) = detect(&install);
        assert_eq!(fw, Framework::Electron);
        assert!(ev.contains("resources/app.asar"), "{ev}");
    }

    #[test]
    fn windows_install_dir_java_via_jbr() {
        let dir = TempDir::new().unwrap();
        let install = dir.path().join("Idea");
        fs::create_dir_all(install.join("jbr")).unwrap();
        fs::write(install.join("idea64.vmoptions"), b"-Xmx1g").unwrap();
        let (fw, ev) = detect(&install);
        assert_eq!(fw, Framework::Java);
        assert!(ev.contains("jbr"), "{ev}");
    }

    #[test]
    fn windows_install_dir_plain_is_native_with_guess_wording() {
        let dir = TempDir::new().unwrap();
        let install = dir.path().join("Muse");
        fs::create_dir_all(&install).unwrap();
        let (fw, ev) = detect(&install);
        assert_eq!(fw, Framework::Native);
        assert!(ev.contains("推测"), "{ev}");
    }

}
