//! SQLite 存储（设计文档第 11-12 章 DDL；2026-11-25 用户拍板去掉内置模板
//! 后为五张表：templates 表已从 DDL 删除，旧库里的残留表不做迁移、不再读写）。
//!
//! 约定（第 11 章开头）：主键均为 TEXT 型 UUID（应用层生成）；时间均为
//! UTC ISO 8601 文本；布尔用 INTEGER 0/1；JSON 字段用 TEXT 存。
//! 数据库文件 `launcher.db`，启用 WAL 模式。
//!
//! 迁移是幂等的：`CREATE TABLE IF NOT EXISTS` + `CREATE INDEX IF NOT EXISTS`，
//! 启动时自动建表，可反复执行。

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use chrono::{SecondsFormat, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use thiserror::Error;

/// 建表 / 建索引语句。原文取自设计文档 11.1–11.3、12.1–12.2；
/// 仅把 `CREATE TABLE` 写成 `CREATE TABLE IF NOT EXISTS`（迁移幂等所需），
/// 列名、类型、默认值、CHECK 约束与 UNIQUE 约束与原文一致。
pub const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS proxy_profiles (
  id            TEXT PRIMARY KEY,
  name          TEXT NOT NULL,
  scope         TEXT NOT NULL DEFAULT 'shared'
                CHECK (scope IN ('shared','dedicated')),
  protocol      TEXT NOT NULL
                CHECK (protocol IN ('http','https','socks5')),
  host          TEXT NOT NULL,
  port          INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
  username      TEXT,
  keychain_ref  TEXT,
  dns_via_proxy INTEGER NOT NULL DEFAULT 1,
  no_proxy      TEXT NOT NULL DEFAULT 'localhost,127.0.0.1,::1',
  last_test_status TEXT NOT NULL DEFAULT 'never'
                   CHECK (last_test_status IN ('never','passed','failed')),
  last_test_detail TEXT,
  last_test_at  TEXT,
  created_at    TEXT NOT NULL,
  updated_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS apps (
  id                    TEXT PRIMARY KEY,
  bundle_id             TEXT NOT NULL UNIQUE,
  display_name          TEXT NOT NULL,
  app_path              TEXT NOT NULL,
  executable_path       TEXT NOT NULL,
  version               TEXT,
  icon_cache_path       TEXT,
  detected_framework    TEXT NOT NULL DEFAULT 'unknown'
                        CHECK (detected_framework IN
                          ('electron','java','cli','native','unknown')),
  detection_evidence    TEXT,
  path_valid            INTEGER NOT NULL DEFAULT 1,
  created_at            TEXT NOT NULL,
  updated_at            TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS app_configs (
  app_id               TEXT PRIMARY KEY REFERENCES apps(id) ON DELETE CASCADE,
  proxy_profile_id     TEXT REFERENCES proxy_profiles(id) ON DELETE SET NULL,
  add_proxy_server     INTEGER NOT NULL DEFAULT 1,
  custom_env           TEXT NOT NULL DEFAULT '{}',
  custom_args          TEXT NOT NULL DEFAULT '[]',
  last_probe_status    TEXT NOT NULL DEFAULT 'never'
                       CHECK (last_probe_status IN
                         ('never','passed','proxy_only','failed')),
  last_probe_at        TEXT,
  last_probe_detail    TEXT,
  updated_at           TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS launch_logs (
  id               TEXT PRIMARY KEY,
  app_id           TEXT REFERENCES apps(id) ON DELETE SET NULL,
  proxy_profile_id TEXT REFERENCES proxy_profiles(id) ON DELETE SET NULL,
  action           TEXT NOT NULL CHECK (action IN ('launch','probe','settings_patch')),
  channels_used    TEXT NOT NULL DEFAULT '{}',
  result           TEXT NOT NULL CHECK (result IN ('success','failed','cancelled')),
  error_summary    TEXT,
  duration_ms      INTEGER,
  created_at       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_logs_created ON launch_logs(created_at);

CREATE TABLE IF NOT EXISTS settings (
  key        TEXT PRIMARY KEY,
  value      TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
"#;

/// 要求建成的五张表（2026-11-25 去掉内置模板后，templates 表不再建）。
pub const EXPECTED_TABLES: [&str; 5] = [
    "proxy_profiles",
    "apps",
    "app_configs",
    "launch_logs",
    "settings",
];

#[derive(Debug, Error)]
pub enum DbError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("lock poisoned")]
    LockPoisoned,
}

/// 当前 UTC 时间，ISO 8601 文本（设计文档第 11 章约定）。
pub fn utc_now_iso() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// 新主键：TEXT 型 UUID（应用层生成）。
pub fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// 一行 proxy_profiles（字段与 11.1 一一对应；密码不在此表，只有 keychain_ref）。
#[derive(Debug, Clone, PartialEq)]
pub struct ProxyProfileRow {
    pub id: String,
    pub name: String,
    pub scope: String,
    pub protocol: String,
    pub host: String,
    pub port: i64,
    pub username: Option<String>,
    pub keychain_ref: Option<String>,
    pub dns_via_proxy: bool,
    pub no_proxy: String,
    /// 最近一次代理测试结果：never（从未测过）/ passed / failed，
    /// 由 handle_test_profile 写回，代理行下方展示用。
    pub last_test_status: String,
    pub last_test_detail: Option<String>,
    pub last_test_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

impl ProxyProfileRow {
    /// 测试 / 调用方用的便捷构造：只填业务字段，id 与时间自动生成。
    pub fn new(
        name: &str,
        scope: &str,
        protocol: &str,
        host: &str,
        port: i64,
        username: Option<&str>,
        keychain_ref: Option<&str>,
    ) -> Self {
        let now = utc_now_iso();
        Self {
            id: new_id(),
            name: name.to_string(),
            scope: scope.to_string(),
            protocol: protocol.to_string(),
            host: host.to_string(),
            port,
            username: username.map(str::to_string),
            keychain_ref: keychain_ref.map(str::to_string),
            dns_via_proxy: true,
            no_proxy: "localhost,127.0.0.1,::1".to_string(),
            last_test_status: "never".to_string(),
            last_test_detail: None,
            last_test_at: None,
            created_at: now.clone(),
            updated_at: now,
        }
    }
}

/// 一行 apps（字段与设计文档 11.2 一一对应）。
#[derive(Debug, Clone, PartialEq)]
pub struct AppRow {
    pub id: String,
    pub bundle_id: String,
    pub display_name: String,
    pub app_path: String,
    pub executable_path: String,
    pub version: Option<String>,
    pub icon_cache_path: Option<String>,
    pub detected_framework: String,
    pub detection_evidence: Option<String>,
    pub path_valid: bool,
    pub created_at: String,
    pub updated_at: String,
}

/// 一行 app_configs（2026-11-25 去掉内置模板后只剩：绑哪个代理档案、
/// 是否自动加 --proxy-server（高级里的可选项，默认开）、高级里手填的
/// 自定义 env/args、最近一次测通结果）。
#[derive(Debug, Clone, PartialEq)]
pub struct AppConfigRow {
    pub app_id: String,
    pub proxy_profile_id: Option<String>,
    /// 高级里“添加 --proxy-server 参数”是否勾选（默认开；旧库迁移后缺省为 true）。
    pub add_proxy_server: bool,
    pub custom_env: String,
    pub custom_args: String,
    pub last_probe_status: String,
    pub last_probe_at: Option<String>,
    pub last_probe_detail: Option<String>,
    pub updated_at: String,
}

/// 一行 launch_logs（字段与设计文档 12.2 一一对应；只追加不修改）。
#[derive(Debug, Clone, PartialEq)]
pub struct LaunchLogRow {
    pub id: String,
    pub app_id: Option<String>,
    pub proxy_profile_id: Option<String>,
    pub action: String,
    pub channels_used: String,
    pub result: String,
    pub error_summary: Option<String>,
    pub duration_ms: Option<i64>,
    pub created_at: String,
}

impl LaunchLogRow {
    pub fn new(
        app_id: Option<&str>,
        proxy_profile_id: Option<&str>,
        action: &str,
        channels_used_json: &str,
        result: &str,
        error_summary: Option<String>,
        duration_ms: Option<i64>,
    ) -> Self {
        Self {
            id: new_id(),
            app_id: app_id.map(str::to_string),
            proxy_profile_id: proxy_profile_id.map(str::to_string),
            action: action.to_string(),
            channels_used: channels_used_json.to_string(),
            result: result.to_string(),
            error_summary,
            duration_ms,
            created_at: utc_now_iso(),
        }
    }
}

/// SQLite 主库。Connection 用 Mutex 包起来（rusqlite 的 Connection 是 Send
/// 但不是 Sync；Tauri 的 State 要求 Send + Sync）。
pub struct Db {
    conn: Mutex<Connection>,
    path: PathBuf,
}

impl Db {
    /// 打开（不存在则创建）数据库：建父目录 → 开库 → WAL + 外键 → 跑迁移。
    /// 幂等，可反复调用。
    pub fn open(path: &Path) -> Result<Self, DbError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path)?;
        conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;")?;
        conn.execute_batch(SCHEMA_SQL)?;
        // 轻量迁移（2026-11-25 新增 add_proxy_server 列）：旧库（用户 Mac 上
        // 已有旧包建的库）缺这列时用 ALTER TABLE 补上，DEFAULT 1（默认开），
        // 不删库、不要求用户手动清库；新库按新 DDL 直接建表。
        let has_col: i64 = conn.query_row(
            "SELECT COUNT(*) FROM pragma_table_info('app_configs') WHERE name = 'add_proxy_server'",
            [],
            |r| r.get(0),
        )?;
        if has_col == 0 {
            conn.execute_batch(
                "ALTER TABLE app_configs ADD COLUMN add_proxy_server INTEGER NOT NULL DEFAULT 1;",
            )?;
        }
        // 轻量迁移（2026-11-25 代理行加“上次测试”三列）：同上，旧库缺列就补，
        // 缺省 never；新库按新 DDL 直接建表。
        for (col, ddl) in [
            (
                "last_test_status",
                "ALTER TABLE proxy_profiles ADD COLUMN last_test_status TEXT NOT NULL DEFAULT 'never' CHECK (last_test_status IN ('never','passed','failed'));",
            ),
            (
                "last_test_detail",
                "ALTER TABLE proxy_profiles ADD COLUMN last_test_detail TEXT;",
            ),
            (
                "last_test_at",
                "ALTER TABLE proxy_profiles ADD COLUMN last_test_at TEXT;",
            ),
        ] {
            let has: i64 = conn.query_row(
                "SELECT COUNT(*) FROM pragma_table_info('proxy_profiles') WHERE name = ?1",
                [col],
                |r| r.get(0),
            )?;
            if has == 0 {
                conn.execute_batch(ddl)?;
            }
        }
        Ok(Self {
            conn: Mutex::new(conn),
            path: path.to_path_buf(),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>, DbError> {
        self.conn.lock().map_err(|_| DbError::LockPoisoned)
    }

    /// 当前 journal_mode（期望 `wal`）。
    pub fn journal_mode(&self) -> Result<String, DbError> {
        let conn = self.lock()?;
        Ok(conn.query_row("PRAGMA journal_mode", [], |r| r.get::<_, String>(0))?)
    }

    /// 已建成的用户表名（不含 sqlite_ 内部表），按字母序。
    pub fn table_names(&self) -> Result<Vec<String>, DbError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
    }

    pub fn count_proxy_profiles(&self) -> Result<i64, DbError> {
        let conn = self.lock()?;
        Ok(conn.query_row("SELECT COUNT(*) FROM proxy_profiles", [], |r| r.get(0))?)
    }

    pub fn insert_proxy_profile(&self, row: &ProxyProfileRow) -> Result<(), DbError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO proxy_profiles \
             (id, name, scope, protocol, host, port, username, keychain_ref, dns_via_proxy, no_proxy, last_test_status, last_test_detail, last_test_at, created_at, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            params![
                row.id,
                row.name,
                row.scope,
                row.protocol,
                row.host,
                row.port,
                row.username,
                row.keychain_ref,
                row.dns_via_proxy as i64,
                row.no_proxy,
                row.last_test_status,
                row.last_test_detail,
                row.last_test_at,
                row.created_at,
                row.updated_at,
            ],
        )?;
        Ok(())
    }

    pub fn get_proxy_profile(&self, id: &str) -> Result<Option<ProxyProfileRow>, DbError> {
        let conn = self.lock()?;
        let row = conn
            .query_row(
                "SELECT id, name, scope, protocol, host, port, username, keychain_ref, dns_via_proxy, no_proxy, last_test_status, last_test_detail, last_test_at, created_at, updated_at \
                 FROM proxy_profiles WHERE id = ?1",
                params![id],
                |r| {
                    Ok(ProxyProfileRow {
                        id: r.get(0)?,
                        name: r.get(1)?,
                        scope: r.get(2)?,
                        protocol: r.get(3)?,
                        host: r.get(4)?,
                        port: r.get(5)?,
                        username: r.get(6)?,
                        keychain_ref: r.get(7)?,
                        dns_via_proxy: r.get::<_, i64>(8)? != 0,
                        no_proxy: r.get(9)?,
                        last_test_status: r.get(10)?,
                        last_test_detail: r.get(11)?,
                        last_test_at: r.get(12)?,
                        created_at: r.get(13)?,
                        updated_at: r.get(14)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    // ---------- proxy_profiles 全量 CRUD（Phase 2） ----------

    pub fn list_proxy_profiles(&self) -> Result<Vec<ProxyProfileRow>, DbError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT id, name, scope, protocol, host, port, username, keychain_ref, dns_via_proxy, no_proxy, last_test_status, last_test_detail, last_test_at, created_at, updated_at \
             FROM proxy_profiles ORDER BY created_at, name",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(ProxyProfileRow {
                id: r.get(0)?,
                name: r.get(1)?,
                scope: r.get(2)?,
                protocol: r.get(3)?,
                host: r.get(4)?,
                port: r.get(5)?,
                username: r.get(6)?,
                keychain_ref: r.get(7)?,
                dns_via_proxy: r.get::<_, i64>(8)? != 0,
                no_proxy: r.get(9)?,
                last_test_status: r.get(10)?,
                last_test_detail: r.get(11)?,
                last_test_at: r.get(12)?,
                created_at: r.get(13)?,
                updated_at: r.get(14)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
    }

    pub fn update_proxy_profile(&self, row: &ProxyProfileRow) -> Result<(), DbError> {
        let conn = self.lock()?;
        let n = conn.execute(
            "UPDATE proxy_profiles SET name=?2, scope=?3, protocol=?4, host=?5, port=?6, \
             username=?7, keychain_ref=?8, dns_via_proxy=?9, no_proxy=?10, \
             last_test_status=?11, last_test_detail=?12, last_test_at=?13, updated_at=?14 WHERE id=?1",
            params![
                row.id, row.name, row.scope, row.protocol, row.host, row.port,
                row.username, row.keychain_ref, row.dns_via_proxy as i64, row.no_proxy,
                row.last_test_status, row.last_test_detail, row.last_test_at,
                utc_now_iso(),
            ],
        )?;
        if n == 0 {
            return Err(DbError::Sqlite(rusqlite::Error::QueryReturnedNoRows));
        }
        Ok(())
    }

    /// 写回最近一次代理测试结果（handle_test_profile 调用；只改三列，
    /// 不动档案其他字段）。status 只允许 passed/failed。
    pub fn update_profile_test_status(
        &self,
        id: &str,
        status: &str,
        detail: &str,
    ) -> Result<(), DbError> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE proxy_profiles SET last_test_status=?2, last_test_detail=?3, last_test_at=?4, updated_at=?5 WHERE id=?1",
            params![id, status, detail, utc_now_iso(), utc_now_iso()],
        )?;
        Ok(())
    }

    pub fn delete_proxy_profile(&self, id: &str) -> Result<(), DbError> {
        let conn = self.lock()?;
        conn.execute("DELETE FROM proxy_profiles WHERE id = ?1", params![id])?;
        Ok(())
    }

    /// 多少个 app_configs 引用了这份档案（删除前检查用；>0 必须拒绝删除）。
    pub fn count_profile_references(&self, profile_id: &str) -> Result<i64, DbError> {
        let conn = self.lock()?;
        Ok(conn.query_row(
            "SELECT COUNT(*) FROM app_configs WHERE proxy_profile_id = ?1",
            params![profile_id],
            |r| r.get(0),
        )?)
    }

    // ---------- apps CRUD（Phase 1） ----------

    pub fn insert_app(&self, row: &AppRow) -> Result<(), DbError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO apps \
             (id, bundle_id, display_name, app_path, executable_path, version, icon_cache_path, \
              detected_framework, detection_evidence, path_valid, created_at, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                row.id, row.bundle_id, row.display_name, row.app_path, row.executable_path,
                row.version, row.icon_cache_path, row.detected_framework,
                row.detection_evidence, row.path_valid as i64, row.created_at, row.updated_at,
            ],
        )?;
        Ok(())
    }

    pub fn get_app(&self, id: &str) -> Result<Option<AppRow>, DbError> {
        let conn = self.lock()?;
        let row = conn
            .query_row(
                "SELECT id, bundle_id, display_name, app_path, executable_path, version, icon_cache_path, \
                 detected_framework, detection_evidence, path_valid, created_at, updated_at \
                 FROM apps WHERE id = ?1",
                params![id],
                |r| {
                    Ok(AppRow {
                        id: r.get(0)?,
                        bundle_id: r.get(1)?,
                        display_name: r.get(2)?,
                        app_path: r.get(3)?,
                        executable_path: r.get(4)?,
                        version: r.get(5)?,
                        icon_cache_path: r.get(6)?,
                        detected_framework: r.get(7)?,
                        detection_evidence: r.get(8)?,
                        path_valid: r.get::<_, i64>(9)? != 0,
                        created_at: r.get(10)?,
                        updated_at: r.get(11)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn get_app_by_bundle_id(&self, bundle_id: &str) -> Result<Option<AppRow>, DbError> {
        let conn = self.lock()?;
        let row = conn
            .query_row(
                "SELECT id, bundle_id, display_name, app_path, executable_path, version, icon_cache_path, \
                 detected_framework, detection_evidence, path_valid, created_at, updated_at \
                 FROM apps WHERE bundle_id = ?1",
                params![bundle_id],
                |r| {
                    Ok(AppRow {
                        id: r.get(0)?,
                        bundle_id: r.get(1)?,
                        display_name: r.get(2)?,
                        app_path: r.get(3)?,
                        executable_path: r.get(4)?,
                        version: r.get(5)?,
                        icon_cache_path: r.get(6)?,
                        detected_framework: r.get(7)?,
                        detection_evidence: r.get(8)?,
                        path_valid: r.get::<_, i64>(9)? != 0,
                        created_at: r.get(10)?,
                        updated_at: r.get(11)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn list_apps(&self) -> Result<Vec<AppRow>, DbError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT id, bundle_id, display_name, app_path, executable_path, version, icon_cache_path, \
             detected_framework, detection_evidence, path_valid, created_at, updated_at \
             FROM apps ORDER BY display_name",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(AppRow {
                id: r.get(0)?,
                bundle_id: r.get(1)?,
                display_name: r.get(2)?,
                app_path: r.get(3)?,
                executable_path: r.get(4)?,
                version: r.get(5)?,
                icon_cache_path: r.get(6)?,
                detected_framework: r.get(7)?,
                detection_evidence: r.get(8)?,
                path_valid: r.get::<_, i64>(9)? != 0,
                created_at: r.get(10)?,
                updated_at: r.get(11)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
    }

    pub fn delete_app(&self, id: &str) -> Result<(), DbError> {
        let conn = self.lock()?;
        // app_configs 与 apps 一对一且 ON DELETE CASCADE；先显式删配置再删应用，
        // 避免外键未生效的旧库残留。
        conn.execute("DELETE FROM app_configs WHERE app_id = ?1", params![id])?;
        conn.execute("DELETE FROM apps WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn set_app_path_valid(&self, id: &str, valid: bool) -> Result<(), DbError> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE apps SET path_valid = ?2, updated_at = ?3 WHERE id = ?1",
            params![id, valid as i64, utc_now_iso()],
        )?;
        Ok(())
    }

    // ---------- app_configs CRUD（Phase 3） ----------

    /// 为应用建默认配置行（proxy_profile_id NULL = 尚未绑定代理档案，
    /// 前端会要求先选档案再保存/启动）。
    pub fn insert_default_app_config(&self, app_id: &str) -> Result<(), DbError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT OR IGNORE INTO app_configs \
             (app_id, proxy_profile_id, custom_env, custom_args, last_probe_status, \
              last_probe_at, last_probe_detail, updated_at) \
             VALUES (?1, NULL, '{}', '[]', 'never', NULL, NULL, ?2)",
            params![app_id, utc_now_iso()],
        )?;
        Ok(())
    }

    pub fn get_app_config(&self, app_id: &str) -> Result<Option<AppConfigRow>, DbError> {
        let conn = self.lock()?;
        let row = conn
            .query_row(
                "SELECT app_id, proxy_profile_id, add_proxy_server, custom_env, custom_args, last_probe_status, \
                 last_probe_at, last_probe_detail, updated_at \
                 FROM app_configs WHERE app_id = ?1",
                params![app_id],
                |r| {
                    Ok(AppConfigRow {
                        app_id: r.get(0)?,
                        proxy_profile_id: r.get(1)?,
                        add_proxy_server: r.get::<_, i64>(2)? != 0,
                        custom_env: r.get(3)?,
                        custom_args: r.get(4)?,
                        last_probe_status: r.get(5)?,
                        last_probe_at: r.get(6)?,
                        last_probe_detail: r.get(7)?,
                        updated_at: r.get(8)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn update_app_config(&self, row: &AppConfigRow) -> Result<(), DbError> {
        let conn = self.lock()?;
        let n = conn.execute(
            "UPDATE app_configs SET proxy_profile_id=?2, add_proxy_server=?3, custom_env=?4, custom_args=?5, \
             last_probe_status=?6, last_probe_at=?7, \
             last_probe_detail=?8, updated_at=?9 WHERE app_id=?1",
            params![
                row.app_id,
                row.proxy_profile_id,
                row.add_proxy_server as i64,
                row.custom_env,
                row.custom_args,
                row.last_probe_status,
                row.last_probe_at,
                row.last_probe_detail,
                utc_now_iso(),
            ],
        )?;
        if n == 0 {
            return Err(DbError::Sqlite(rusqlite::Error::QueryReturnedNoRows));
        }
        Ok(())
    }

    pub fn update_probe_status(
        &self,
        app_id: &str,
        status: &str,
        detail: Option<&str>,
    ) -> Result<(), DbError> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE app_configs SET last_probe_status=?2, last_probe_at=?3, last_probe_detail=?4, updated_at=?5 WHERE app_id=?1",
            params![app_id, status, utc_now_iso(), detail, utc_now_iso()],
        )?;
        Ok(())
    }

    // ---------- launch_logs（Phase 4） ----------

    pub fn insert_launch_log(&self, row: &LaunchLogRow) -> Result<(), DbError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO launch_logs \
             (id, app_id, proxy_profile_id, action, channels_used, result, error_summary, duration_ms, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                row.id, row.app_id, row.proxy_profile_id, row.action, row.channels_used,
                row.result, row.error_summary, row.duration_ms, row.created_at,
            ],
        )?;
        Ok(())
    }

    pub fn list_launch_logs(&self, app_id: Option<&str>, limit: i64) -> Result<Vec<LaunchLogRow>, DbError> {
        let conn = self.lock()?;
        let mut out = Vec::new();
        match app_id {
            Some(app) => {
                let mut stmt = conn.prepare(
                    "SELECT id, app_id, proxy_profile_id, action, channels_used, result, error_summary, duration_ms, created_at \
                     FROM launch_logs WHERE app_id = ?1 ORDER BY created_at DESC LIMIT ?2",
                )?;
                let rows = stmt.query_map(params![app, limit], |r| {
                    Ok(LaunchLogRow {
                        id: r.get(0)?,
                        app_id: r.get(1)?,
                        proxy_profile_id: r.get(2)?,
                        action: r.get(3)?,
                        channels_used: r.get(4)?,
                        result: r.get(5)?,
                        error_summary: r.get(6)?,
                        duration_ms: r.get(7)?,
                        created_at: r.get(8)?,
                    })
                })?;
                for row in rows {
                    out.push(row?);
                }
            }
            None => {
                let mut stmt = conn.prepare(
                    "SELECT id, app_id, proxy_profile_id, action, channels_used, result, error_summary, duration_ms, created_at \
                     FROM launch_logs ORDER BY created_at DESC LIMIT ?1",
                )?;
                let rows = stmt.query_map(params![limit], |r| {
                    Ok(LaunchLogRow {
                        id: r.get(0)?,
                        app_id: r.get(1)?,
                        proxy_profile_id: r.get(2)?,
                        action: r.get(3)?,
                        channels_used: r.get(4)?,
                        result: r.get(5)?,
                        error_summary: r.get(6)?,
                        duration_ms: r.get(7)?,
                        created_at: r.get(8)?,
                    })
                })?;
                for row in rows {
                    out.push(row?);
                }
            }
        }
        Ok(out)
    }

    /// 删除早于 `days` 天的日志；返回删除条数。
    pub fn prune_launch_logs(&self, days: i64) -> Result<usize, DbError> {
        let conn = self.lock()?;
        let cutoff = (Utc::now() - chrono::Duration::days(days))
            .to_rfc3339_opts(SecondsFormat::Secs, true);
        let n = conn.execute(
            "DELETE FROM launch_logs WHERE created_at < ?1",
            params![cutoff],
        )?;
        Ok(n)
    }

    // ---------- settings 键值（Phase 4：日志保留天数） ----------

    pub fn get_setting(&self, key: &str) -> Result<Option<String>, DbError> {
        let conn = self.lock()?;
        let row = conn
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![key],
                |r| r.get::<_, String>(0),
            )
            .optional()?;
        Ok(row)
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<(), DbError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO settings (key, value, updated_at) VALUES (?1, ?2, ?3) \
             ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
            params![key, value, utc_now_iso()],
        )?;
        Ok(())
    }

    /// 日志保留天数（settings.log_retention_days，未设默认 90，设计文档 12.4）。
    pub fn log_retention_days(&self) -> i64 {
        match self.get_setting("log_retention_days") {
            Ok(Some(v)) => v.parse::<i64>().unwrap_or(90).max(1),
            _ => 90,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn open_test_db() -> (TempDir, Db) {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("launcher.db");
        let db = Db::open(&db_path).unwrap();
        (dir, db)
    }

    #[test]
    fn all_five_tables_exist_after_open() {
        let (_dir, db) = open_test_db();
        let tables = db.table_names().unwrap();
        for expected in EXPECTED_TABLES {
            assert!(tables.contains(&expected.to_string()), "missing table {expected}");
        }
        assert_eq!(tables.len(), EXPECTED_TABLES.len());
    }

    #[test]
    fn open_is_idempotent_and_wal_is_on() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("launcher.db");
        let db = Db::open(&db_path).unwrap();
        drop(db);
        let db2 = Db::open(&db_path).unwrap();
        assert_eq!(db2.table_names().unwrap().len(), EXPECTED_TABLES.len());
        assert_eq!(db2.journal_mode().unwrap(), "wal");
    }

    #[test]
    fn proxy_profile_insert_and_read_back() {
        let (_dir, db) = open_test_db();
        // keychain_ref 只存引用名，不存密码（设计文档 13.2）。
        let row = ProxyProfileRow::new(
            "本机 Clash",
            "shared",
            "http",
            "127.0.0.1",
            7890,
            Some("user"),
            Some("proxy/some-profile-id"),
        );
        db.insert_proxy_profile(&row).unwrap();
        assert_eq!(db.count_proxy_profiles().unwrap(), 1);
        let back = db.get_proxy_profile(&row.id).unwrap().expect("row must exist");
        assert_eq!(back, row);
    }

    #[test]
    fn check_constraints_reject_bad_values() {
        let (_dir, db) = open_test_db();
        // port 超出 1..65535
        let bad = ProxyProfileRow::new("bad", "shared", "http", "127.0.0.1", 70000, None, None);
        assert!(db.insert_proxy_profile(&bad).is_err());
        // scope 非法
        let bad = ProxyProfileRow::new("bad", "everyone", "http", "127.0.0.1", 7890, None, None);
        assert!(db.insert_proxy_profile(&bad).is_err());
        // protocol 非法
        let bad = ProxyProfileRow::new("bad", "shared", "ftp", "127.0.0.1", 7890, None, None);
        assert!(db.insert_proxy_profile(&bad).is_err());
    }

    #[test]
    fn default_app_config_has_add_proxy_server_on() {
        // 新建默认配置行：add_proxy_server 缺省为 true（默认勾选）。
        // app_configs.app_id 外键引用 apps(id)，先插一个应用行。
        let (_dir, db) = open_test_db();
        let now = utc_now_iso();
        db.insert_app(&AppRow {
            id: "app-1".to_string(),
            bundle_id: "com.example.app1".to_string(),
            display_name: "App1".to_string(),
            app_path: "/Applications/App1.app".to_string(),
            executable_path: "/Applications/App1.app/Contents/MacOS/App1".to_string(),
            version: None,
            icon_cache_path: None,
            detected_framework: "unknown".to_string(),
            detection_evidence: None,
            path_valid: true,
            created_at: now.clone(),
            updated_at: now,
        })
        .unwrap();
        db.insert_default_app_config("app-1").unwrap();
        let cfg = db.get_app_config("app-1").unwrap().expect("row must exist");
        assert!(cfg.add_proxy_server);
        // 存取往返：关掉再读回为 false。
        let mut cfg2 = cfg.clone();
        cfg2.add_proxy_server = false;
        db.update_app_config(&cfg2).unwrap();
        let back = db.get_app_config("app-1").unwrap().expect("row must exist");
        assert!(!back.add_proxy_server);
    }

    #[test]
    fn profile_test_status_round_trips_and_old_db_migrates() {
        // 新库：新建档案缺省 never，写回 passed 后读回一致。
        let (_dir, db) = open_test_db();
        let row = ProxyProfileRow::new("t", "shared", "http", "127.0.0.1", 7890, None, None);
        db.insert_proxy_profile(&row).unwrap();
        let back = db.get_proxy_profile(&row.id).unwrap().expect("row must exist");
        assert_eq!(back.last_test_status, "never");
        assert!(back.last_test_detail.is_none() && back.last_test_at.is_none());
        db.update_profile_test_status(&row.id, "passed", "TCP 可达；CONNECT 通过")
            .unwrap();
        let back = db.get_proxy_profile(&row.id).unwrap().expect("row must exist");
        assert_eq!(back.last_test_status, "passed");
        assert_eq!(back.last_test_detail.as_deref(), Some("TCP 可达；CONNECT 通过"));
        assert!(back.last_test_at.is_some());
        // 旧库：按旧 DDL 建 proxy_profiles（无上次测试三列），Db::open 应
        // 自动补列，旧行读回 last_test_status=never，不删库。
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("launcher.db");
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE proxy_profiles (
                   id TEXT PRIMARY KEY, name TEXT NOT NULL,
                   scope TEXT NOT NULL DEFAULT 'shared',
                   protocol TEXT NOT NULL, host TEXT NOT NULL, port INTEGER NOT NULL,
                   username TEXT, keychain_ref TEXT,
                   dns_via_proxy INTEGER NOT NULL DEFAULT 1,
                   no_proxy TEXT NOT NULL DEFAULT 'localhost,127.0.0.1,::1',
                   created_at TEXT NOT NULL, updated_at TEXT NOT NULL
                 );
                 INSERT INTO proxy_profiles (id, name, protocol, host, port, created_at, updated_at)
                 VALUES ('old-1', '旧档案', 'http', '127.0.0.1', 7890, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');",
            )
            .unwrap();
        }
        let db = Db::open(&db_path).unwrap();
        let back = db.get_proxy_profile("old-1").unwrap().expect("row must exist");
        assert_eq!(back.last_test_status, "never");
        db.update_profile_test_status("old-1", "failed", "TCP 不可达")
            .unwrap();
        let back = db.get_proxy_profile("old-1").unwrap().expect("row must exist");
        assert_eq!(back.last_test_status, "failed");
    }

    #[test]
    fn old_db_without_add_proxy_server_column_gets_migrated() {
        // 模拟用户 Mac 上的旧库：按旧 DDL 建 app_configs（无 add_proxy_server
        // 列），再用 Db::open 打开——应自动补列，旧行读回 add_proxy_server=true，
        // 不删库、不要求手动清库。
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("launcher.db");
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE app_configs (
                   app_id TEXT PRIMARY KEY, proxy_profile_id TEXT,
                   custom_env TEXT NOT NULL DEFAULT '{}',
                   custom_args TEXT NOT NULL DEFAULT '[]',
                   last_probe_status TEXT NOT NULL DEFAULT 'never',
                   last_probe_at TEXT, last_probe_detail TEXT,
                   updated_at TEXT NOT NULL
                 );
                 INSERT INTO app_configs (app_id, updated_at)
                 VALUES ('app-1', '2026-01-01T00:00:00Z');",
            )
            .unwrap();
        }
        let db = Db::open(&db_path).unwrap();
        let cfg = db.get_app_config("app-1").unwrap().expect("row must exist");
        assert!(cfg.add_proxy_server, "旧库迁移后缺省应为 true（默认开）");
        // 迁移幂等：再打开一次仍正常。
        drop(db);
        let db2 = Db::open(&db_path).unwrap();
        assert!(db2.get_app_config("app-1").unwrap().unwrap().add_proxy_server);
    }
}
