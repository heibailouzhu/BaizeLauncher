//! 代理翻译器（全系统唯一允许出现翻译逻辑的地方）。
//!
//! 输入：一份 ProxyProfile（含从 Keychain 取出的密码，仅驻内存）+ 用户在
//! 高级里手填的自定义 env/args。
//! 输出：env / args（内存对象，不落库）。
//!
//! 规则（2026-11-25 用户拍板的新模型，内置模板已整个去掉；同日又拍板
//! --proxy-server 改成高级里的可选项）：
//! - 默认永远注入 6 个 proxy 环境变量同值：`HTTP_PROXY` / `HTTPS_PROXY` /
//!   `ALL_PROXY` / `http_proxy` / `https_proxy` / `all_proxy`；http/https
//!   档用 `http(s)://...`，socks5 档用 `socks5h://...`（`dns_via_proxy`
//!   关时用 `socks5://...`）。两种协议都写 `NO_PROXY`/`no_proxy`
//!   （与档案 no_proxy 合并，默认 localhost,127.0.0.1,::1）。
//! - `--proxy-server` 由高级里“添加 --proxy-server 参数”开关控制
//!   （`add_proxy_server`，默认开）：勾选时按所选档案自动生成
//!   `--proxy-server=<scheme>://<host>:<port>` 放 args 最前面，自定义
//!   参数追加在后面；不勾选时 args 只有自定义参数。scheme 按档案协议来，
//!   socks5 档一律 `socks5://`——Chromium 的 `--proxy-server` 不认
//!   `socks5h` 方案（env 里仍是 `socks5h://`，两者区别不要混淆）。
//!   Antigravity 的 `--disable-gpu` 不自动带，由用户在高级里手填。
//! - 带认证时 env URL 要百分号编码拼用户名密码；密码原文只进子进程环境，
//!   不落盘不进日志（调用方负责脱敏；本模块另提供 [`redacted_env_preview`]
//!   供界面预览用）。

use crate::db::ProxyProfileRow;

/// 翻译结果（内存对象，不落库）。
#[derive(Debug, Clone, PartialEq)]
pub struct Translation {
    /// 环境变量（键，值），含密码时仅驻内存。
    pub env: Vec<(String, String)>,
    /// 启动参数：开关勾选时先有自动生成的 `--proxy-server=...`，再追加
    /// 用户在高级里手填的自定义参数（原样透传）。
    pub args: Vec<String>,
}

/// 百分号编码（URL userinfo 用）：RFC 3986 unreserved 外一律编码。
/// 只编码 userinfo 段，不碰 host/port。
pub fn percent_encode_userinfo(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        let c = b as char;
        if c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '~') {
            out.push(c);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// 代理 URL（不含 userinfo 的干净形态，供日志/展示用）。
pub fn plain_proxy_url(profile: &ProxyProfileRow) -> String {
    format!("{}://{}:{}", profile.protocol, profile.host, profile.port)
}

/// 带认证的代理 URL（仅驻内存，进子进程 env 用）。
/// `scheme_override` 为 Some 时改写 scheme（如 socks5 env 用 socks5h）。
pub fn authed_proxy_url(
    profile: &ProxyProfileRow,
    password: Option<&str>,
    scheme_override: Option<&str>,
) -> String {
    let scheme = scheme_override.unwrap_or(&profile.protocol);
    match (&profile.username, password) {
        (Some(user), Some(pass)) if !user.is_empty() => format!(
            "{}://{}:{}@{}:{}",
            scheme,
            percent_encode_userinfo(user),
            percent_encode_userinfo(pass),
            profile.host,
            profile.port
        ),
        _ => format!("{}://{}:{}", scheme, profile.host, profile.port),
    }
}

/// 合并后的 NO_PROXY 值：档案 no_proxy + 默认三项，去重、保序。
/// 默认：`localhost,127.0.0.1,::1`。
pub fn merged_no_proxy(profile_no_proxy: &str) -> String {
    const DEFAULTS: [&str; 3] = ["localhost", "127.0.0.1", "::1"];
    let mut out: Vec<String> = Vec::new();
    for part in profile_no_proxy
        .split(',')
        .chain(DEFAULTS.iter().copied())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !out.iter().any(|x| x == part) {
            out.push(part.to_string());
        }
    }
    out.join(",")
}

/// 翻译一份档案。
///
/// - `password`：从 Keychain 取出的密码（仅驻内存）；None = 无密码。
/// - `custom_env` / `custom_args`：用户在配置页高级里追加的（custom_env
///   键名含秘密词时调用方负责脱敏展示；custom_args 原样透传，例如
///   `--disable-gpu`）。
/// - `add_proxy_server`：高级里“添加 --proxy-server 参数”是否勾选
///   （默认开）：勾选时按档案自动生成 `--proxy-server=<scheme>://<host>:<port>`
///   放 args 最前面；socks5 档一律 `socks5://`（Chromium 的 --proxy-server
///   不认 `socks5h` 方案，env 里仍是 `socks5h://`）。
pub fn translate(
    profile: &ProxyProfileRow,
    password: Option<&str>,
    custom_env: &[(String, String)],
    custom_args: &[String],
    add_proxy_server: bool,
) -> Translation {
    let no_proxy = merged_no_proxy(&profile.no_proxy);
    let is_socks = profile.protocol == "socks5";

    // 默认永远注入：六个 proxy 变量同值 + NO_PROXY/no_proxy。
    // socks5 用 socks5h://（dns_via_proxy 关时用 socks5://），
    // http/https 用原协议。
    let url = if is_socks {
        let scheme = if profile.dns_via_proxy { "socks5h" } else { "socks5" };
        authed_proxy_url(profile, password, Some(scheme))
    } else {
        authed_proxy_url(profile, password, None)
    };
    let mut env: Vec<(String, String)> = vec![
        ("http_proxy".to_string(), url.clone()),
        ("HTTP_PROXY".to_string(), url.clone()),
        ("https_proxy".to_string(), url.clone()),
        ("HTTPS_PROXY".to_string(), url.clone()),
        ("all_proxy".to_string(), url.clone()),
        ("ALL_PROXY".to_string(), url),
        ("NO_PROXY".to_string(), no_proxy.clone()),
        ("no_proxy".to_string(), no_proxy),
    ];
    env.extend(custom_env.iter().cloned());

    // args：勾选时先按档案自动生成 --proxy-server（放最前面），再追加
    // 用户手填的自定义参数；不勾选时只有自定义参数。
    // 注意：--proxy-server 里 socks5 档一律 socks5://，不带 userinfo
    //（Chromium 不认 socks5h 方案）；env 里仍是 socks5h://。
    let mut args: Vec<String> = Vec::new();
    if add_proxy_server {
        let arg_scheme = if is_socks { "socks5" } else { profile.protocol.as_str() };
        args.push(format!(
            "--proxy-server={arg_scheme}://{}:{}",
            profile.host, profile.port
        ));
    }
    args.extend(custom_args.iter().cloned());

    Translation { env, args }
}

/// 界面预览用 env：带认证的 URL 脱敏为 `protocol://host:port`；
/// 秘密键名的值替换为 `***`（设计文档 12.4）。
pub fn redacted_env_preview(env: &[(String, String)]) -> Vec<(String, String)> {
    env.iter()
        .map(|(k, v)| {
            if crate::redact::is_secret_key(k) {
                (k.clone(), "***".to_string())
            } else {
                (k.clone(), crate::redact::redact_text(v))
            }
        })
        .collect()
}

/// 界面预览用 args：带认证的 URL 脱敏。
pub fn redacted_args_preview(args: &[String]) -> Vec<String> {
    args.iter().map(|a| crate::redact::redact_text(a)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::ProxyProfileRow;

    fn http_profile() -> ProxyProfileRow {
        ProxyProfileRow::new("本机 Clash", "shared", "http", "127.0.0.1", 7890, None, None)
    }

    fn socks_profile() -> ProxyProfileRow {
        ProxyProfileRow::new("本机 Socks", "shared", "socks5", "127.0.0.1", 1080, None, None)
    }

    fn env_map(t: &Translation) -> Vec<(String, String)> {
        t.env.clone()
    }

    const SIX_VARS: [&str; 6] = [
        "http_proxy",
        "HTTP_PROXY",
        "https_proxy",
        "HTTPS_PROXY",
        "all_proxy",
        "ALL_PROXY",
    ];

    #[test]
    fn http_env_six_vars_and_no_proxy() {
        let t = translate(&http_profile(), None, &[], &[], false);
        let env = env_map(&t);
        let get = |k: &str| env.iter().find(|(key, _)| key == k).map(|(_, v)| v.clone());
        for k in SIX_VARS {
            assert_eq!(get(k).as_deref(), Some("http://127.0.0.1:7890"), "变量 {k} 应为 http://");
        }
        assert_eq!(get("NO_PROXY").as_deref(), Some("localhost,127.0.0.1,::1"));
        assert_eq!(get("no_proxy").as_deref(), Some("localhost,127.0.0.1,::1"));
    }

    #[test]
    fn proxy_server_auto_generated_when_enabled() {
        // 开关默认开：勾选时按档案自动生成 --proxy-server（http / socks5 / https）。
        let t = translate(&http_profile(), None, &[], &[], true);
        assert_eq!(t.args, vec!["--proxy-server=http://127.0.0.1:7890".to_string()]);
        let t = translate(&socks_profile(), None, &[], &[], true);
        assert_eq!(t.args, vec!["--proxy-server=socks5://127.0.0.1:1080".to_string()]);
        let mut p = http_profile();
        p.protocol = "https".to_string();
        p.port = 8443;
        let t = translate(&p, None, &[], &[], true);
        assert_eq!(t.args, vec!["--proxy-server=https://127.0.0.1:8443".to_string()]);
    }

    #[test]
    fn proxy_server_not_generated_when_disabled() {
        // 取消勾选时 args 只有自定义参数（无自定义时为空）。
        let t = translate(&http_profile(), None, &[], &[], false);
        assert!(t.args.is_empty(), "不勾选且无自定义参数时 args 应为空：{:?}", t.args);
        let t = translate(&socks_profile(), None, &[], &["--disable-gpu".to_string()], false);
        assert_eq!(t.args, vec!["--disable-gpu".to_string()]);
    }

    #[test]
    fn generated_proxy_server_precedes_custom_args() {
        // 勾选 + 手填 --disable-gpu：自动生成的 --proxy-server 放最前面，
        // 自定义参数追加在后面。
        let t = translate(&socks_profile(), None, &[], &["--disable-gpu".to_string()], true);
        assert_eq!(
            t.args,
            vec![
                "--proxy-server=socks5://127.0.0.1:1080".to_string(),
                "--disable-gpu".to_string(),
            ]
        );
    }

    #[test]
    fn generated_proxy_server_uses_plain_socks5_not_socks5h() {
        // Chromium 的 --proxy-server 不认 socks5h 方案，一律 socks5://；
        // env 里的六个变量仍是 socks5h://，两者不要混淆。
        let t = translate(&socks_profile(), None, &[], &[], true);
        assert_eq!(t.args, vec!["--proxy-server=socks5://127.0.0.1:1080".to_string()]);
        let env = env_map(&t);
        let get = |k: &str| env.iter().find(|(key, _)| key == k).map(|(_, v)| v.clone());
        assert_eq!(get("all_proxy").as_deref(), Some("socks5h://127.0.0.1:1080"));
    }

    #[test]
    fn custom_proxy_server_arg_passes_through_verbatim() {
        // 用户在高级里手填的 --proxy-server（协议须与档案一致）原样透传。
        let t = translate(
            &socks_profile(),
            None,
            &[],
            &[
                "--proxy-server=socks5://127.0.0.1:1080".to_string(),
                "--disable-gpu".to_string(),
            ],
            false,
        );
        assert_eq!(
            t.args,
            vec![
                "--proxy-server=socks5://127.0.0.1:1080".to_string(),
                "--disable-gpu".to_string(),
            ]
        );
        // env 仍是六个变量全写 socks5h://，不受自定义参数影响。
        let env = env_map(&t);
        let get = |k: &str| env.iter().find(|(key, _)| key == k).map(|(_, v)| v.clone());
        for k in SIX_VARS {
            assert_eq!(get(k).as_deref(), Some("socks5h://127.0.0.1:1080"), "变量 {k} 应为 socks5h://");
        }
    }

    #[test]
    fn https_treated_like_http() {
        let mut p = http_profile();
        p.protocol = "https".to_string();
        p.port = 8443;
        let t = translate(&p, None, &[], &[], false);
        assert!(t.env.iter().any(|(k, v)| k == "http_proxy" && v == "https://127.0.0.1:8443"));
        assert!(t.args.is_empty());
    }

    #[test]
    fn socks5_env_six_vars_socks5h() {
        let t = translate(&socks_profile(), None, &[], &[], false);
        let env = env_map(&t);
        let get = |k: &str| env.iter().find(|(key, _)| key == k).map(|(_, v)| v.clone());
        for k in SIX_VARS {
            assert_eq!(get(k).as_deref(), Some("socks5h://127.0.0.1:1080"), "变量 {k} 应为 socks5h://");
        }
        assert_eq!(get("NO_PROXY").as_deref(), Some("localhost,127.0.0.1,::1"));
        assert_eq!(get("no_proxy").as_deref(), Some("localhost,127.0.0.1,::1"));
    }

    #[test]
    fn socks5_dns_via_proxy_off_uses_plain_socks5_in_env() {
        // dns_via_proxy 关时六个变量全是 socks5://（不是 socks5h://）。
        let mut p = socks_profile();
        p.dns_via_proxy = false;
        let t = translate(&p, None, &[], &[], false);
        for k in SIX_VARS {
            let got = t.env.iter().find(|(key, _)| key == k).map(|(_, v)| v.clone());
            assert_eq!(got.as_deref(), Some("socks5://127.0.0.1:1080"), "变量 {k} 应为 socks5://");
        }
    }

    #[test]
    fn no_proxy_merges_and_dedups() {
        assert_eq!(
            merged_no_proxy("example.com,127.0.0.1"),
            "example.com,127.0.0.1,localhost,::1"
        );
        assert_eq!(merged_no_proxy(""), "localhost,127.0.0.1,::1");
        assert_eq!(
            merged_no_proxy("localhost,127.0.0.1,::1"),
            "localhost,127.0.0.1,::1"
        );
    }

    #[test]
    fn auth_credentials_are_percent_encoded_in_env_url() {
        let mut p = http_profile();
        p.username = Some("bob@example".to_string());
        let t = translate(&p, Some("p@ss:word"), &[], &[], false);
        let env = env_map(&t);
        let http_proxy = env.iter().find(|(k, _)| k == "http_proxy").unwrap().1.clone();
        assert_eq!(
            http_proxy,
            "http://bob%40example:p%40ss%3Aword@127.0.0.1:7890",
            "用户名密码必须百分号编码"
        );
    }

    #[test]
    fn custom_env_appended_after_defaults() {
        let t = translate(
            &http_profile(),
            None,
            &[("MY_FLAG".to_string(), "1".to_string())],
            &["--custom-flag".to_string()],
            false,
        );
        assert_eq!(t.args, vec!["--custom-flag".to_string()]);
        assert!(t.env.iter().any(|(k, v)| k == "MY_FLAG" && v == "1"));
        // 默认的 http_proxy 仍在，不被自定义 env 覆盖（自定义追加在后，
        // 同名键出现两次时子进程以后者为准，与旧行为一致）。
        assert!(t.env.iter().any(|(k, v)| k == "http_proxy" && v == "http://127.0.0.1:7890"));
    }

    #[test]
    fn redacted_preview_never_contains_password() {
        let mut p = http_profile();
        p.username = Some("bob".to_string());
        let t = translate(&p, Some("s3cret-pw"), &[], &["--proxy-server=http://bob:s3cret-pw@127.0.0.1:7890".to_string()], false);
        let preview = redacted_env_preview(&t.env);
        let joined = format!("{preview:?}");
        assert!(!joined.contains("s3cret-pw"), "预览不得含密码明文");
        assert!(joined.contains("http://127.0.0.1:7890"));
        let args_preview = redacted_args_preview(&t.args);
        assert!(!format!("{args_preview:?}").contains("s3cret-pw"));
    }

    #[test]
    fn percent_encode_userinfo_leaves_unreserved_alone() {
        assert_eq!(percent_encode_userinfo("bob-1_2.3~x"), "bob-1_2.3~x");
        assert_eq!(percent_encode_userinfo("a b@c:d/e"), "a%20b%40c%3Ad%2Fe");
    }
}
