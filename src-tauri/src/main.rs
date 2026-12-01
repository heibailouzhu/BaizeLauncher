#![cfg_attr(
    all(not(debug_assertions), target_os = "windows"),
    windows_subsystem = "windows"
)]
//! baize-launcher 二进制入口。
//!
//! - 启用 `tauri-app`（默认）：启动 Tauri v2 桌面应用。
//! - `--no-default-features`：dev CLI——在没有 WebView 的机器上也能验证
//!   全部后端命令（扫描、档案 CRUD、配置预览、启动、测通、日志）。
//!
//! 用法（no-default-features，工作目录须为 baize-launcher/，
//! 库落在 ./.dev-data/launcher.db；BAIZE_LAUNCHER_DB_PATH 可覆盖库路径，
//! BAIZE_LAUNCHER_SCAN_DIRS 可覆盖扫描目录）：
//! ```sh
//! cargo run --no-default-features -- ping
//! cargo run --no-default-features -- status
//! cargo run --no-default-features -- scan
//! cargo run --no-default-features -- add-app /path/to/Foo.app
//! cargo run --no-default-features -- list-apps
//! cargo run --no-default-features -- create-profile --name 本机Clash --protocol http --host 127.0.0.1 --port 7890
//! cargo run --no-default-features -- list-profiles
//! cargo run --no-default-features -- test-profile <profile-id>
//! cargo run --no-default-features -- get-config <app-id>
//! cargo run --no-default-features -- launch <app-id> [--restart]
//! cargo run --no-default-features -- probe <app-id>
//! cargo run --no-default-features -- logs [--app-id <app-id>]
//! cargo run --no-default-features -- quit <app-id>
//! cargo run --no-default-features -- remove-app <app-id>
//! cargo run --no-default-features -- delete-profile <profile-id>
//! ```
//! 注意：`--password` 只在开发期 CLI 里用（会进 shell 历史），正式流程
//! 密码经前端专用 command 直接写 Keychain，不走 CLI。

#[cfg(feature = "tauri-app")]
fn main() -> anyhow::Result<()> {
    baize_launcher::run_tauri()
}

#[cfg(not(feature = "tauri-app"))]
fn main() -> anyhow::Result<()> {
    use baize_launcher::commands::{
        handle_get_db_status, handle_ping, AppState, ConfigInput, ProfileInput,
    };
    use baize_launcher::{dev_db_path, resolve_db_path};

    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(|s| s.as_str()).unwrap_or("status");

    fn opt(args: &[String], name: &str) -> Option<String> {
        args.windows(2)
            .find(|w| w[0] == name)
            .map(|w| w[1].clone())
    }
    fn flag(args: &[String], name: &str) -> bool {
        args.iter().any(|a| a == name)
    }
    fn positional(args: &[String], idx: usize) -> Option<String> {
        args.iter()
            .filter(|a| !a.starts_with("--"))
            .nth(idx)
            .cloned()
    }

    // ping 不需要开库。
    if cmd == "ping" {
        println!("{}", handle_ping());
        return Ok(());
    }

    let db_path = resolve_db_path(dev_db_path());
    let state = AppState::open(&db_path)?;

    match cmd {
        "status" => {
            let status = handle_get_db_status(&state)
                .map_err(|e| anyhow::anyhow!("get_db_status 失败：{e}"))?;
            println!("{}", serde_json::to_string_pretty(&status)?);
            Ok(())
        }
        "scan" => {
            let dirs = opt(&args, "--dirs").map(|d| {
                d.split(':').map(str::to_string).collect::<Vec<_>>()
            });
            let report = baize_launcher::commands::handle_scan_apps(&state, dirs)
                .map_err(|e| anyhow::anyhow!("scan 失败：{e}"))?;
            println!(
                "扫描到 {} 个应用（目录 {} 个，快捷方式 {} 个，解析出目标 {} 个）：",
                report.apps.len(),
                report.dirs.len(),
                report.lnk_found,
                report.lnk_parsed
            );
            for a in &report.apps {
                println!(
                    "- {} [{}] {} v{} | 框架推测：{}（{}）{}",
                    a.display_name,
                    a.bundle_id,
                    a.app_path,
                    a.version.clone().unwrap_or_default(),
                    a.detected_framework,
                    a.detection_evidence,
                    if a.already_added { " [已添加]" } else { "" },
                );
            }
            Ok(())
        }
        "add-app" => {
            let path = positional(&args, 1)
                .ok_or_else(|| anyhow::anyhow!("用法：add-app <app 路径或可执行文件路径>"))?;
            let app = baize_launcher::commands::handle_add_app(&state, &path)
                .map_err(|e| anyhow::anyhow!("添加应用失败：{e}"))?;
            println!("{}", serde_json::to_string_pretty(&app)?);
            Ok(())
        }
        "list-apps" => {
            let apps = baize_launcher::commands::handle_list_apps(&state)
                .map_err(|e| anyhow::anyhow!("list-apps 失败：{e}"))?;
            println!("{}", serde_json::to_string_pretty(&apps)?);
            Ok(())
        }
        "remove-app" => {
            let id = positional(&args, 1)
                .ok_or_else(|| anyhow::anyhow!("用法：remove-app <app-id>"))?;
            baize_launcher::commands::handle_remove_app(&state, &id)
                .map_err(|e| anyhow::anyhow!("remove-app 失败：{e}"))?;
            println!("已移除应用 {id}");
            Ok(())
        }
        "create-profile" => {
            let input = ProfileInput {
                name: opt(&args, "--name")
                    .ok_or_else(|| anyhow::anyhow!("缺少 --name"))?,
                scope: opt(&args, "--scope").unwrap_or_else(|| "shared".to_string()),
                protocol: opt(&args, "--protocol")
                    .ok_or_else(|| anyhow::anyhow!("缺少 --protocol（http/https/socks5）"))?,
                host: opt(&args, "--host").ok_or_else(|| anyhow::anyhow!("缺少 --host"))?,
                port: opt(&args, "--port")
                    .ok_or_else(|| anyhow::anyhow!("缺少 --port"))?
                    .parse()
                    .map_err(|_| anyhow::anyhow!("--port 不是数字"))?,
                username: opt(&args, "--username"),
                password: opt(&args, "--password"),
                dns_via_proxy: !flag(&args, "--no-dns-via-proxy"),
                no_proxy: opt(&args, "--no-proxy")
                    .unwrap_or_else(|| "localhost,127.0.0.1,::1".to_string()),
            };
            let dto = baize_launcher::commands::handle_create_profile(&state, input)
                .map_err(|e| anyhow::anyhow!("创建档案失败：{e}"))?;
            println!("{}", serde_json::to_string_pretty(&dto)?);
            Ok(())
        }
        "list-profiles" => {
            let profiles = baize_launcher::commands::handle_list_profiles(&state)
                .map_err(|e| anyhow::anyhow!("list-profiles 失败：{e}"))?;
            println!("{}", serde_json::to_string_pretty(&profiles)?);
            Ok(())
        }
        "delete-profile" => {
            let id = positional(&args, 1)
                .ok_or_else(|| anyhow::anyhow!("用法：delete-profile <profile-id>"))?;
            baize_launcher::commands::handle_delete_profile(&state, &id)
                .map_err(|e| anyhow::anyhow!("delete-profile 失败：{e}"))?;
            println!("已删除档案 {id}");
            Ok(())
        }
        "test-profile" => {
            let id = positional(&args, 1)
                .ok_or_else(|| anyhow::anyhow!("用法：test-profile <profile-id>"))?;
            let dto = baize_launcher::commands::handle_test_profile(&state, &id)
                .map_err(|e| anyhow::anyhow!("test-profile 失败：{e}"))?;
            println!("{}", serde_json::to_string_pretty(&dto)?);
            Ok(())
        }
        "get-config" => {
            let id = positional(&args, 1)
                .ok_or_else(|| anyhow::anyhow!("用法：get-config <app-id>"))?;
            let dto = baize_launcher::commands::handle_get_config(&state, &id)
                .map_err(|e| anyhow::anyhow!("get-config 失败：{e}"))?;
            println!("{}", serde_json::to_string_pretty(&dto)?);
            Ok(())
        }
        "save-config" => {
            // 最小形态：只改代理绑定（--profile-id <id> 或 --profile-id "" 解绑），
            // 以及 --proxy-server 开关（--proxy-server 开 / --no-proxy-server 关，
            // 都不给则保留库里的值）。
            let id = positional(&args, 1)
                .ok_or_else(|| anyhow::anyhow!("用法：save-config <app-id> --profile-id <id>"))?;
            let current = baize_launcher::commands::handle_get_config(&state, &id)
                .map_err(|e| anyhow::anyhow!("get-config 失败：{e}"))?;
            let profile_id = opt(&args, "--profile-id").map(|v| {
                if v.is_empty() {
                    None
                } else {
                    Some(v)
                }
            });
            let add_proxy_server = if flag(&args, "--no-proxy-server") {
                Some(false)
            } else if flag(&args, "--proxy-server") {
                Some(true)
            } else {
                None
            };
            let input = ConfigInput {
                proxy_profile_id: profile_id.unwrap_or(current.proxy_profile_id),
                add_proxy_server,
                custom_env: Some(current.custom_env.clone()),
                custom_args: Some(current.custom_args.clone()),
            };
            let dto = baize_launcher::commands::handle_save_config(&state, &id, input)
                .map_err(|e| anyhow::anyhow!("save-config 失败：{e}"))?;
            println!("{}", serde_json::to_string_pretty(&dto)?);
            Ok(())
        }
        "launch" => {
            let id = positional(&args, 1)
                .ok_or_else(|| anyhow::anyhow!("用法：launch <app-id> [--restart]"))?;
            let dto = baize_launcher::commands::handle_launch(&state, &id, flag(&args, "--restart"))
                .map_err(|e| anyhow::anyhow!("启动失败：{e}"))?;
            println!("{}", serde_json::to_string_pretty(&dto)?);
            Ok(())
        }
        "quit" => {
            let id = positional(&args, 1)
                .ok_or_else(|| anyhow::anyhow!("用法：quit <app-id>"))?;
            let msg = baize_launcher::commands::handle_quit_app(&state, &id)
                .map_err(|e| anyhow::anyhow!("退出失败：{e}"))?;
            println!("{msg}");
            Ok(())
        }
        "probe" => {
            let id = positional(&args, 1)
                .ok_or_else(|| anyhow::anyhow!("用法：probe <app-id>"))?;
            let dto = baize_launcher::commands::handle_probe(&state, &id)
                .map_err(|e| anyhow::anyhow!("测通失败：{e}"))?;
            println!("{}", serde_json::to_string_pretty(&dto)?);
            Ok(())
        }
        "logs" => {
            let app_id = opt(&args, "--app-id");
            let logs = baize_launcher::commands::handle_list_logs(&state, app_id)
                .map_err(|e| anyhow::anyhow!("logs 失败：{e}"))?;
            println!("{}", serde_json::to_string_pretty(&logs)?);
            Ok(())
        }
        other => {
            eprintln!("未知命令：{other}；可用：ping | status | scan | add-app | list-apps | remove-app | create-profile | list-profiles | delete-profile | test-profile | get-config | save-config | launch | quit | probe | logs");
            std::process::exit(2);
        }
    }
}
