//! 密钥存储抽象（设计文档 13.2 节）。
//!
//! 约定：
//! - Service = 启动器自身 bundle id（`com.baize.launcher`），全版本不变。
//! - Account = keychain_ref，取值为 `proxy/<profile_id>`，由系统生成，
//!   用户不可改名。
//! - 写：保存档案且填了密码时。读：组装启动方案与测通阶段 A 时，读出后只驻内存。
//!   删：档案删除或用户清空密码时同步删除。
//! - Keychain 读取失败视为启动失败并明确报错，不降级为无密码重试。
//!
//! 密码永不写入 SQLite 或日志；proxy_profiles 表只存 keychain_ref。

use std::path::{Path, PathBuf};

use thiserror::Error;

/// 启动器 bundle id，即 Keychain service（设计文档 13.2，全版本不变）。
pub const KEYCHAIN_SERVICE: &str = "com.baize.launcher";

/// 由 profile id 生成 keychain_ref（account）：`proxy/<profile_id>`。
pub fn keychain_ref_for(profile_id: &str) -> String {
    format!("proxy/{profile_id}")
}

#[derive(Debug, Error)]
pub enum SecretError {
    #[error("secret store io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("secret store serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("keychain operation failed: {0}")]
    OperationFailed(String),
}

/// 秘密存储接口：set / get / delete。
/// Send + Sync：AppState 要进 Tauri State，必须跨线程共享。
pub trait SecretStore: Send + Sync {
    /// 保存秘密。`account` 即 keychain_ref，如 `proxy/<profile_id>`。
    fn set(&self, account: &str, secret: &str) -> Result<(), SecretError>;
    /// 取出秘密；不存在返回 `Ok(None)`。取出的秘密只驻内存，不得落盘或进日志。
    fn get(&self, account: &str) -> Result<Option<String>, SecretError>;
    /// 删除秘密；不存在也返回 `Ok(false)`（幂等）。
    fn delete(&self, account: &str) -> Result<bool, SecretError>;
}

/// macOS 系统 Keychain 的真实实现：调系统自带的 `/usr/bin/security`
/// 命令行（add/find/delete-generic-password），service =
/// [`KEYCHAIN_SERVICE`]，account = keychain_ref。
///
/// 为什么不用 `security-framework` crate：那套 API 只能在 macOS 上编译，
/// 本机（Linux）测不到；`security` CLI 的行为在本机能用假脚本完整验证
/// （见 `tests/fixtures/fake-security.sh` 与本文件末尾的单测），Mac
/// 真机上就是同一条命令。取舍：密码以命令行参数形式传给 security，
/// 会短暂出现在进程参数表里（`ps` 可见，不进日志）；这是 CLI 方案
/// 的固有代价，换 security-framework 可避免，但代价是失去本机验证。
/// 建条目与读条目都走同一个 `/usr/bin/security` 进程，Keychain ACL
/// 认的是创建它的应用，故读写一般不弹确认框；登录钥匙串未解锁时
/// 首次访问可能弹一次，点“允许”即可。
///
/// `security` 二进制路径可用环境变量 `BAIZE_LAUNCHER_SECURITY` 覆盖
/// （测试用；与 plutil 的 `BAIZE_LAUNCHER_PLUTIL` 同一模式）。
/// security 退出码 44 = 找不到条目（errSecItemNotFound），get/delete
/// 遇上它返回 None/false，不当错误。
#[derive(Debug, Default)]
pub struct MacKeychainStore;

/// `security` 找不到条目时的退出码（errSecItemNotFound）。
const SECURITY_NOT_FOUND_EXIT_CODE: i32 = 44;

fn security_binary() -> String {
    match std::env::var("BAIZE_LAUNCHER_SECURITY") {
        Ok(v) if !v.trim().is_empty() => v,
        _ => "/usr/bin/security".to_string(),
    }
}

fn run_security(args: &[&str]) -> Result<std::process::Output, SecretError> {
    let bin = security_binary();
    std::process::Command::new(&bin)
        .args(args)
        .output()
        .map_err(|e| {
            SecretError::OperationFailed(format!("security 命令不可用（{bin}）：{e}"))
        })
}

fn security_not_found(output: &std::process::Output) -> bool {
    output.status.code() == Some(SECURITY_NOT_FOUND_EXIT_CODE)
        || String::from_utf8_lossy(&output.stderr).contains("could not be found")
}

fn security_error(action: &str, output: &std::process::Output) -> SecretError {
    SecretError::OperationFailed(format!(
        "security {action} 失败：{}",
        String::from_utf8_lossy(&output.stderr).trim()
    ))
}

impl SecretStore for MacKeychainStore {
    fn set(&self, account: &str, secret: &str) -> Result<(), SecretError> {
        // -U：条目已存在时更新，不存在时新增。密码经命令行参数传，
        // 短暂出现在进程参数表里（见本结构体注释），不进日志。
        let output = run_security(&[
            "add-generic-password",
            "-a",
            account,
            "-s",
            KEYCHAIN_SERVICE,
            "-w",
            secret,
            "-U",
        ])?;
        if output.status.success() {
            Ok(())
        } else {
            Err(security_error("add-generic-password", &output))
        }
    }

    fn get(&self, account: &str) -> Result<Option<String>, SecretError> {
        let output = run_security(&[
            "find-generic-password",
            "-a",
            account,
            "-s",
            KEYCHAIN_SERVICE,
            "-w",
        ])?;
        if output.status.success() {
            // -w 只打密码 + 一个换行；只剥一个尾换行，密码本身的空白不动。
            let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
            if text.ends_with('\n') {
                text.pop();
            }
            if text.ends_with('\r') {
                text.pop();
            }
            Ok(Some(text))
        } else if security_not_found(&output) {
            Ok(None)
        } else {
            Err(security_error("find-generic-password", &output))
        }
    }

    fn delete(&self, account: &str) -> Result<bool, SecretError> {
        let output = run_security(&[
            "delete-generic-password",
            "-a",
            account,
            "-s",
            KEYCHAIN_SERVICE,
        ])?;
        if output.status.success() {
            Ok(true)
        } else if security_not_found(&output) {
            Ok(false)
        } else {
            Err(security_error("delete-generic-password", &output))
        }
    }
}

/// Windows 凭据管理器（Credential Manager）的真实实现：直接调 Win32
/// CredWriteW / CredReadW / CredDeleteW（windows-sys），TargetName =
/// `com.baize.launcher/proxy/<profile_id>`，类型为通用凭据
///（CRED_TYPE_GENERIC），持久化到本机（CRED_PERSIST_LOCAL_MACHINE）。
/// 密码以 UTF-16LE 字节存进 CredentialBlob，读出时再解回。
/// 凭据不存在时 CredReadW/CredDeleteW 报 Win32 错误 1168
///（ERROR_NOT_FOUND），get/delete 遇上它返回 None/false。
///
/// 注意：这段代码只在 Windows 目标上编译，本机（Linux）编不到、
/// 测不到；验证靠 Windows 真机构建 + 存取一遍（见 README 的
/// Windows 构建步骤）。写的时候按 Win32 API 的公开签名逐字核对过，
/// 但仍以 Windows 上的实跑为准。
#[cfg(target_os = "windows")]
#[derive(Debug, Default)]
pub struct WindowsCredentialStore;

#[cfg(target_os = "windows")]
fn wide_null_terminated(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(target_os = "windows")]
fn credential_target_name(account: &str) -> String {
    format!("{KEYCHAIN_SERVICE}/{account}")
}

#[cfg(target_os = "windows")]
impl SecretStore for WindowsCredentialStore {
    fn set(&self, account: &str, secret: &str) -> Result<(), SecretError> {
        use windows_sys::Win32::Foundation::GetLastError;
        use windows_sys::Win32::Security::Credentials::{
            CredWriteW, CREDENTIALW, CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC,
        };
        let target = wide_null_terminated(&credential_target_name(account));
        let user = wide_null_terminated(account);
        // 密码存为 UTF-16LE 字节（不带结尾 NUL），与读出时对称。
        let blob: Vec<u8> = secret
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        let cred = CREDENTIALW {
            Flags: 0,
            Type: CRED_TYPE_GENERIC,
            TargetName: target.as_ptr() as *mut u16,
            Comment: std::ptr::null_mut(),
            LastWritten: unsafe { std::mem::zeroed() },
            CredentialBlobSize: blob.len() as u32,
            CredentialBlob: blob.as_ptr() as *mut u8,
            Persist: CRED_PERSIST_LOCAL_MACHINE,
            AttributeCount: 0,
            Attributes: std::ptr::null_mut(),
            TargetAlias: std::ptr::null_mut(),
            UserName: user.as_ptr() as *mut u16,
        };
        let ok = unsafe { CredWriteW(&cred, 0) };
        if ok != 0 {
            Ok(())
        } else {
            Err(SecretError::OperationFailed(format!(
                "CredWriteW 失败（Win32 错误 {}）",
                unsafe { GetLastError() }
            )))
        }
    }

    fn get(&self, account: &str) -> Result<Option<String>, SecretError> {
        use windows_sys::Win32::Foundation::GetLastError;
        use windows_sys::Win32::Security::Credentials::{
            CredFree, CredReadW, CREDENTIALW, CRED_TYPE_GENERIC,
        };
        let target = wide_null_terminated(&credential_target_name(account));
        let mut pcred: *mut CREDENTIALW = std::ptr::null_mut();
        let ok = unsafe { CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut pcred) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err == 1168 {
                // ERROR_NOT_FOUND：凭据不存在。
                return Ok(None);
            }
            return Err(SecretError::OperationFailed(format!(
                "CredReadW 失败（Win32 错误 {err}）"
            )));
        }
        let cred = unsafe { &*pcred };
        let blob_len = cred.CredentialBlobSize as usize;
        let blob =
            unsafe { std::slice::from_raw_parts(cred.CredentialBlob, blob_len) };
        let units: Vec<u16> = blob
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let password = String::from_utf16_lossy(&units);
        unsafe { CredFree(pcred as *const std::ffi::c_void) };
        Ok(Some(password))
    }

    fn delete(&self, account: &str) -> Result<bool, SecretError> {
        use windows_sys::Win32::Foundation::GetLastError;
        use windows_sys::Win32::Security::Credentials::{CredDeleteW, CRED_TYPE_GENERIC};
        let target = wide_null_terminated(&credential_target_name(account));
        let ok = unsafe { CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0) };
        if ok != 0 {
            Ok(true)
        } else {
            let err = unsafe { GetLastError() };
            if err == 1168 {
                // ERROR_NOT_FOUND：本来就不存在，幂等返回 false。
                Ok(false)
            } else {
                Err(SecretError::OperationFailed(format!(
                    "CredDeleteW 失败（Win32 错误 {err}）"
                )))
            }
        }
    }
}

/// 开发期 fallback（DEV-ONLY）：秘密单独存放在与 SQLite 分离的文件。
///
/// - 文件位置：dev 数据目录下的 `keychain-dev.json`，与 `launcher.db` 分离。
/// - 文件权限 0600；文件内含 `_dev_notice` 字段，写明“开发期 fallback，
///   正式发布必须走 macOS Keychain，禁止用于分发”。
/// - 仅在非 macOS 开发期使用；macOS 上一律走 [`MacKeychainStore`]。
/// - 密码仍永不写入 SQLite 或日志——本文件是开发期唯一
///   例外，且只存在于开发机。
#[derive(Debug)]
pub struct DevFileSecretStore {
    path: PathBuf,
}

const DEV_NOTICE: &str = "DEV-ONLY fallback：开发期秘密存放文件。正式发布必须走 macOS Keychain，禁止用于分发。本文件只应存在于开发机，不得随应用分发，不得提交到公开仓库。";

impl DevFileSecretStore {
    pub fn new(path: &Path) -> Self {
        Self {
            path: path.to_path_buf(),
        }
    }

    /// dev 数据目录下的默认路径：`<dev_data_dir>/keychain-dev.json`。
    pub fn default_path(dev_data_dir: &Path) -> PathBuf {
        dev_data_dir.join("keychain-dev.json")
    }

    fn read_all(&self) -> Result<serde_json::Map<String, serde_json::Value>, SecretError> {
        if !self.path.exists() {
            return Ok(serde_json::Map::new());
        }
        let text = std::fs::read_to_string(&self.path)?;
        let value: serde_json::Value = serde_json::from_str(&text)?;
        match value {
            serde_json::Value::Object(map) => Ok(map),
            _ => Err(SecretError::OperationFailed(
                "keychain-dev.json 顶层不是 JSON 对象".to_string(),
            )),
        }
    }

    fn write_all(&self, map: &serde_json::Map<String, serde_json::Value>) -> Result<(), SecretError> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut out = serde_json::Map::new();
        out.insert(
            "_dev_notice".to_string(),
            serde_json::Value::String(DEV_NOTICE.to_string()),
        );
        out.insert(
            "entries".to_string(),
            serde_json::Value::Object(map.clone()),
        );
        let text = serde_json::to_string_pretty(&serde_json::Value::Object(out))?;
        std::fs::write(&self.path, text)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    }
}

impl SecretStore for DevFileSecretStore {
    fn set(&self, account: &str, secret: &str) -> Result<(), SecretError> {
        let mut map = self.read_all()?;
        // read_all 返回的是顶层 map；entries 嵌套在 "entries" 键下。
        let mut entries = match map.remove("entries") {
            Some(serde_json::Value::Object(m)) => m,
            _ => serde_json::Map::new(),
        };
        entries.insert(
            account.to_string(),
            serde_json::Value::String(secret.to_string()),
        );
        self.write_all(&entries)
    }

    fn get(&self, account: &str) -> Result<Option<String>, SecretError> {
        let map = self.read_all()?;
        let entries = match map.get("entries") {
            Some(serde_json::Value::Object(m)) => m,
            _ => return Ok(None),
        };
        Ok(entries
            .get(account)
            .and_then(|v| v.as_str())
            .map(str::to_string))
    }

    fn delete(&self, account: &str) -> Result<bool, SecretError> {
        let mut map = self.read_all()?;
        let mut entries = match map.remove("entries") {
            Some(serde_json::Value::Object(m)) => m,
            _ => return Ok(false),
        };
        let removed = entries.remove(account).is_some();
        if removed {
            self.write_all(&entries)?;
        }
        Ok(removed)
    }
}

/// 按当前平台选秘密存储：macOS 走系统 Keychain（security CLI），
/// Windows 走凭据管理器（Credential Manager），其他平台走明确标注
/// 的 DEV-ONLY 文件 fallback，并打印警告。
pub fn secret_store_for_platform(dev_data_dir: &Path) -> Box<dyn SecretStore> {
    #[cfg(target_os = "macos")]
    {
        let _ = dev_data_dir;
        Box::new(MacKeychainStore)
    }
    #[cfg(target_os = "windows")]
    {
        let _ = dev_data_dir;
        Box::new(WindowsCredentialStore)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        eprintln!(
            "警告：当前平台无系统密钥存储，使用 DEV-ONLY 文件 fallback（{}），正式发布必须走系统密钥存储，禁止用于分发。",
            DevFileSecretStore::default_path(dev_data_dir).display()
        );
        Box::new(DevFileSecretStore::new(&DevFileSecretStore::default_path(
            dev_data_dir,
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn keychain_ref_format() {
        assert_eq!(keychain_ref_for("abc-123"), "proxy/abc-123");
        assert_eq!(KEYCHAIN_SERVICE, "com.baize.launcher");
    }

    // BAIZE_LAUNCHER_SECURITY 与 FAKE_SECURITY_DB 是进程级环境变量，
    // 测 Keychain 分支的用例用同一把锁串行（与 plutil 的做法一致）。
    static SECURITY_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn fake_security() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fake-security.sh")
    }

    /// 在假 security 脚本环境下跑一段闭包：FAKE_SECURITY_DB 指到临时文件。
    fn with_fake_security<T>(dir: &TempDir, f: impl FnOnce() -> T) -> T {
        let _guard = SECURITY_ENV_LOCK.lock().unwrap();
        let db_path = dir.path().join("fake-keychain.json");
        std::env::set_var("BAIZE_LAUNCHER_SECURITY", fake_security());
        std::env::set_var("FAKE_SECURITY_DB", &db_path);
        let r = f();
        std::env::remove_var("BAIZE_LAUNCHER_SECURITY");
        std::env::remove_var("FAKE_SECURITY_DB");
        r
    }

    #[test]
    fn mac_keychain_roundtrip_via_fake_security() {
        let dir = TempDir::new().unwrap();
        with_fake_security(&dir, || {
            let store = MacKeychainStore;
            assert_eq!(store.get("proxy/p1").unwrap(), None);
            store.set("proxy/p1", "s3cret-pw").unwrap();
            assert_eq!(
                store.get("proxy/p1").unwrap().as_deref(),
                Some("s3cret-pw")
            );
            // -U 覆盖写：第二次 set 替换旧密码。
            store.set("proxy/p1", "n3w-pw").unwrap();
            assert_eq!(
                store.get("proxy/p1").unwrap().as_deref(),
                Some("n3w-pw")
            );
            assert!(store.delete("proxy/p1").unwrap());
            assert_eq!(store.get("proxy/p1").unwrap(), None);
            assert!(!store.delete("proxy/p1").unwrap());
        });
    }

    #[test]
    fn mac_keychain_password_with_special_chars_roundtrips() {
        let dir = TempDir::new().unwrap();
        with_fake_security(&dir, || {
            let store = MacKeychainStore;
            // 空格、冒号、斜杠、中文、尾空格都应原样回来。
            let pw = "p@ss w0rd:中文/带空格 ";
            store.set("proxy/p2", pw).unwrap();
            assert_eq!(store.get("proxy/p2").unwrap().as_deref(), Some(pw));
        });
    }

    #[test]
    fn mac_keychain_missing_binary_is_operation_failed_not_panic() {
        let _guard = SECURITY_ENV_LOCK.lock().unwrap();
        std::env::set_var("BAIZE_LAUNCHER_SECURITY", "/nonexistent/security");
        let store = MacKeychainStore;
        assert!(matches!(
            store.get("proxy/x"),
            Err(SecretError::OperationFailed(_))
        ));
        assert!(matches!(
            store.set("proxy/x", "pw"),
            Err(SecretError::OperationFailed(_))
        ));
        std::env::remove_var("BAIZE_LAUNCHER_SECURITY");
    }

    #[test]
    fn dev_fallback_roundtrip_and_permissions() {
        let dir = TempDir::new().unwrap();
        let path = DevFileSecretStore::default_path(dir.path());
        let store = DevFileSecretStore::new(&path);
        assert_eq!(store.get("proxy/p1").unwrap(), None);
        store.set("proxy/p1", "s3cret-value").unwrap();
        assert_eq!(store.get("proxy/p1").unwrap().as_deref(), Some("s3cret-value"));
        assert!(store.delete("proxy/p1").unwrap());
        assert_eq!(store.get("proxy/p1").unwrap(), None);
        assert!(!store.delete("proxy/p1").unwrap());
        // 文件真实落盘、含 DEV-ONLY 声明、权限 0600。
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("DEV-ONLY"), "dev 文件必须含 DEV-ONLY 声明");
        assert!(text.contains("macOS Keychain"), "dev 文件必须声明正式发布走 macOS Keychain");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "dev keychain 文件权限必须为 0600，实际 {mode:o}");
        }
        // 秘密与 SQLite 分离：dev 文件与库文件不是同一个文件。
        assert_ne!(path.extension().and_then(|e| e.to_str()), Some("db"));
    }
}
