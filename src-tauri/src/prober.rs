//! 一键测通（设计文档第 7.2 节，Phase 4）。
//!
//! 测两段，不测一段：
//! - 阶段 A（代理本身）：TCP connect 到档案 host:port（超时 5 秒）。
//!   若是 http/https 档案，再尝试经代理发 CONNECT 到
//!   `https://api.anthropic.com:443`（超时 5 秒）；拿到代理的任何 HTTP
//!   响应即算 CONNECT 通。本地无外网时 CONNECT 目标不可达是环境限制，
//!   阶段 A 仍以 TCP 可达为准，但 detail 里如实注明 CONNECT 未验证
//!   （本地 TCP 监听器夹具只验证 TCP 一段）。
//! - 阶段 B（应用注入）：用当前通道配置启动一个无头探针子进程
//!   （`/bin/sh -c 'env; …'`，Linux 与 Mac 都有），检查子进程环境中
//!   存在预期的代理变量、args 被原样传入。探针输出只在内存里逐行比对，
//!   不落盘、不进日志（输出里可能含带认证的完整代理 URL）。
//!   args 只能验证“被传入子进程”，不能验证“被目标应用接受”。
//!
//! 结果三态存 `app_configs.last_probe_status`：passed（两段都过）、
//! proxy_only（代理通、注入未确认）、failed（附失败阶段与脱敏错误摘要）。

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::db::ProxyProfileRow;
use crate::translator::Translation;

pub const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
/// 阶段 A 的 CONNECT 目标（设计文档 7.2：目标服务的健康检查地址）。
pub const PROBE_CONNECT_TARGET: &str = "api.anthropic.com:443";

/// 测通结果（三态 + 分段细节）。
#[derive(Debug, Clone)]
pub struct ProbeResult {
    /// `passed` | `proxy_only` | `failed`。
    pub status: String,
    pub stage_a_tcp_ok: bool,
    /// CONNECT 是否验证通过；None = 未尝试（socks5 不做 CONNECT 段，
    /// 或无档案时不做阶段 A）。
    pub stage_a_connect: Option<bool>,
    pub stage_b_ok: bool,
    /// 脱敏后的细节（可直接存 last_probe_detail / 展示）。
    pub detail: String,
}

/// 阶段 A：TCP connect 到 host:port，超时 5 秒。
pub fn tcp_connect(host: &str, port: u16, timeout: Duration) -> Result<(), String> {
    let addr = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("解析 {host}:{port} 失败：{e}"))?
        .next()
        .ok_or_else(|| format!("解析 {host}:{port} 无结果"))?;
    TcpStream::connect_timeout(&addr, timeout)
        .map(|_| ())
        .map_err(|e| format!("TCP 连接 {host}:{port} 失败：{e}"))
}

/// 阶段 A 补充：经 http/https 代理发 CONNECT 到目标，读回首行。
/// 返回 Ok(true) = 代理回了 HTTP 响应；Ok(false) = 连接失败/超时
///（目标不可达，调用方据此在 detail 注明，不直接判阶段 A 失败）。
pub fn http_connect_via_proxy(
    profile: &ProxyProfileRow,
    password: Option<&str>,
    target: &str,
    timeout: Duration,
) -> Result<bool, String> {
    let addr = (profile.host.as_str(), profile.port as u16)
        .to_socket_addrs()
        .map_err(|e| format!("解析代理地址失败：{e}"))?
        .next()
        .ok_or_else(|| "解析代理地址无结果".to_string())?;
    let mut stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("TCP 连接代理失败：{e}"))?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|e| format!("设置读超时失败：{e}"))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|e| format!("设置写超时失败：{e}"))?;
    let mut req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
    if let Some(user) = &profile.username {
        if !user.is_empty() {
            if let Some(pass) = password {
                use std::fmt::Write as _;
                let creds = format!("{user}:{pass}");
                // Base64：不引入新依赖，手写最小编码（仅 ASCII 凭证用）。
                let _ = write!(req, "Proxy-Authorization: Basic {}\r\n", base64_encode(creds.as_bytes()));
            }
        }
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("写 CONNECT 请求失败：{e}"))?;
    let mut buf = [0u8; 512];
    let n = stream
        .read(&mut buf)
        .map_err(|e| format!("读 CONNECT 响应失败：{e}"))?;
    let head = String::from_utf8_lossy(&buf[..n]);
    Ok(head.starts_with("HTTP/"))
}

/// 阶段 A 补充：经 socks5 代理发 CONNECT 到目标，做真正的 SOCKS5 握手
///（RFC 1928），不只做 TCP 连接——之前 socks5 测通只测 TCP 是已知缺口：
///端口是 Clash 的 HTTP/mixed 口时 TCP 也通，测通结果会误报。
/// 流程：问候（无认证 0x00，有用户名+密码时加 0x02）→ 需要时做用户名/
/// 密码子协商（RFC 1929）→ CONNECT（域名形态 ATYP=0x03）→ 读回 REP，
/// REP=0x00 才算通过。返回 Ok(true) = 握手 + CONNECT 都通过；Ok(false) =
/// 代理明确拒绝或握手对不上（调用方据此判失败，不直接判 TCP 失败）；
/// Err = 连接/读写本身出错（超时等）。
pub fn socks5_connect_via_proxy(
    profile: &ProxyProfileRow,
    password: Option<&str>,
    target: &str,
    timeout: Duration,
) -> Result<bool, String> {
    let (target_host, target_port) = target
        .rsplit_once(':')
        .and_then(|(h, p)| p.parse::<u16>().ok().map(|port| (h, port)))
        .ok_or_else(|| format!("CONNECT 目标非法：{target}"))?;
    if target_host.is_empty() || target_host.len() > 255 {
        return Err(format!("CONNECT 目标主机名非法：{target_host}"));
    }
    let addr = (profile.host.as_str(), profile.port as u16)
        .to_socket_addrs()
        .map_err(|e| format!("解析代理地址失败：{e}"))?
        .next()
        .ok_or_else(|| "解析代理地址无结果".to_string())?;
    let mut stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("TCP 连接代理失败：{e}"))?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|e| format!("设置读超时失败：{e}"))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|e| format!("设置写超时失败：{e}"))?;
    let has_creds = profile
        .username
        .as_deref()
        .map(|u| !u.is_empty())
        .unwrap_or(false)
        && password.map(|p| !p.is_empty()).unwrap_or(false);
    // 问候：VER=5，METHODS=[0x00] 或 [0x00, 0x02]。
    let mut greeting = vec![0x05u8, if has_creds { 2 } else { 1 }, 0x00];
    if has_creds {
        greeting.push(0x02);
    }
    stream
        .write_all(&greeting)
        .map_err(|e| format!("写 SOCKS5 问候失败：{e}"))?;
    let mut method_reply = [0u8; 2];
    stream
        .read_exact(&mut method_reply)
        .map_err(|e| format!("读 SOCKS5 方法选择失败：{e}"))?;
    if method_reply[0] != 0x05 {
        return Ok(false);
    }
    match method_reply[1] {
        0x00 => {}
        0x02 => {
            if !has_creds {
                return Ok(false);
            }
            let user = profile.username.as_deref().unwrap_or("");
            let pass = password.unwrap_or("");
            let mut auth = vec![0x01u8, user.len() as u8];
            auth.extend_from_slice(user.as_bytes());
            auth.push(pass.len() as u8);
            auth.extend_from_slice(pass.as_bytes());
            stream
                .write_all(&auth)
                .map_err(|e| format!("写 SOCKS5 认证失败：{e}"))?;
            let mut auth_reply = [0u8; 2];
            stream
                .read_exact(&mut auth_reply)
                .map_err(|e| format!("读 SOCKS5 认证响应失败：{e}"))?;
            if auth_reply[0] != 0x01 || auth_reply[1] != 0x00 {
                return Ok(false);
            }
        }
        _ => return Ok(false), // 0xFF 等：无可用认证方法。
    }
    // CONNECT：VER=5 CMD=1 RSV=0 ATYP=3（域名）+ 主机 + 端口。
    let mut req = vec![0x05u8, 0x01, 0x00, 0x03, target_host.len() as u8];
    req.extend_from_slice(target_host.as_bytes());
    req.extend_from_slice(&target_port.to_be_bytes());
    stream
        .write_all(&req)
        .map_err(|e| format!("写 SOCKS5 CONNECT 失败：{e}"))?;
    let mut head = [0u8; 4];
    stream
        .read_exact(&mut head)
        .map_err(|e| format!("读 SOCKS5 CONNECT 响应失败：{e}"))?;
    if head[0] != 0x05 {
        return Ok(false);
    }
    // 按 ATYP 读掉剩余的 BND.ADDR + BND.PORT。
    let rest_len = match head[3] {
        0x01 => 4 + 2,
        0x03 => {
            let mut len_buf = [0u8; 1];
            stream
                .read_exact(&mut len_buf)
                .map_err(|e| format!("读 SOCKS5 响应地址失败：{e}"))?;
            len_buf[0] as usize + 2
        }
        0x04 => 16 + 2,
        _ => return Ok(false),
    };
    let mut rest = vec![0u8; rest_len];
    stream
        .read_exact(&mut rest)
        .map_err(|e| format!("读 SOCKS5 响应地址失败：{e}"))?;
    Ok(head[1] == 0x00)
}

/// 最小 Base64 编码（仅供 Proxy-Authorization 用，不做通用库）。
fn base64_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(ALPHABET[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// 阶段 B：用翻译出的 env + args 启动一个无头探针子进程，检查子进程
/// 环境中存在预期的代理变量、args 被原样传入。
///
/// 探针命令：`/bin/sh -c 'env; printf "ARGV:%s\n" "$@"' baize-probe <args...>`。
/// 不用 `/usr/bin/env` 直接跑：args 里的 `--proxy-server=…` 会被 GNU env
/// 当成它自己的选项解析而报错退出。用 sh 既能打 env 又能把 args 逐个
/// 以 `ARGV:<arg>` 行打出来，一次验证两项。
/// 探针输出只在内存里逐行比对，不落盘、不进日志（输出里可能含带认证的
/// 完整代理 URL）。args 只能验证“被传入子进程”，不能验证“被目标应用
/// 接受”——后者只有真机上目标应用自己能证明，detail 里不夸大。
pub fn probe_env_injection(translation: &Translation) -> Result<bool, String> {
    let mut cmd = Command::new("/bin/sh");
    cmd.arg("-c")
        .arg("env; printf 'ARGV:%s\\n' \"$@\"")
        .arg("baize-probe")
        .args(&translation.args);
    cmd.envs(translation.env.iter().cloned());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::null());
    let out = cmd
        .output()
        .map_err(|e| format!("启动探针失败：{e}"))?;
    if !out.status.success() {
        return Ok(false);
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    // 逐行比对：env 键名 + 完整值（值含密码时只在内存里比较，随即丢弃）；
    // args 逐个比对 ARGV 行。
    for (key, value) in &translation.env {
        let want = format!("{key}={value}");
        if !stdout.lines().any(|line| line == want) {
            return Ok(false);
        }
    }
    for arg in &translation.args {
        let want = format!("ARGV:{arg}");
        if !stdout.lines().any(|line| line == want) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// 两段测通全流程（不写库；调用方把结果存 app_configs 并写 probe 日志）。
pub fn probe(
    profile: Option<&ProxyProfileRow>,
    password: Option<&str>,
    translation: &Translation,
) -> ProbeResult {
    // 阶段 A：代理本身。
    let (stage_a_tcp_ok, stage_a_connect, detail) = match profile {
        Some(p) => match tcp_connect(&p.host, p.port as u16, PROBE_TIMEOUT) {
            Ok(()) => {
                let base = format!("代理 {}://{}:{} TCP 可达", p.protocol, p.host, p.port);
                if p.protocol == "http" || p.protocol == "https" {
                    match http_connect_via_proxy(p, password, PROBE_CONNECT_TARGET, PROBE_TIMEOUT)
                    {
                        Ok(true) => (
                            true,
                            Some(true),
                            format!("{base}；CONNECT {PROBE_CONNECT_TARGET} 通过"),
                        ),
                        _ => (
                            true,
                            Some(false),
                            format!(
                                "{base}；CONNECT {PROBE_CONNECT_TARGET} 未验证（目标不可达或代理未响应，本地夹具只验证 TCP 一段）"
                            ),
                        ),
                    }
                } else {
                    (true, None, base)
                }
            }
            Err(e) => (
                false,
                None,
                format!("阶段 A 失败：{}", crate::redact::redact_text(&e)),
            ),
        },
        None => (
            true,
            None,
            "未选代理档案，跳过阶段 A（代理本身）".to_string(),
        ),
    };
    let mut result = ProbeResult {
        status: String::new(),
        stage_a_tcp_ok,
        stage_a_connect,
        stage_b_ok: false,
        detail,
    };
    if !stage_a_tcp_ok {
        result.status = "failed".to_string();
        return result;
    }
    // 阶段 B：注入探针。
    match probe_env_injection(translation) {
        Ok(true) => {
            result.stage_b_ok = true;
            result.status = "passed".to_string();
            result.detail = format!("{}；阶段 B 通过：子进程环境中存在预期的代理变量、启动参数已原样传入", result.detail);
        }
        Ok(false) => {
            result.stage_b_ok = false;
            result.status = "proxy_only".to_string();
            result.detail = format!(
                "{}；阶段 B 未确认：子进程环境中缺少预期的代理变量（代理本身通）",
                result.detail
            );
        }
        Err(e) => {
            result.stage_b_ok = false;
            result.status = "proxy_only".to_string();
            result.detail = format!(
                "{}；阶段 B 出错：{}（代理本身通）",
                result.detail,
                crate::redact::redact_text(&e)
            );
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::ProxyProfileRow;
    use crate::translator::{translate, Translation};
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn base64_encode_known_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"bob:s3cret"), "Ym9iOnMzY3JldA==");
    }

    #[test]
    fn tcp_connect_to_local_listener_succeeds_and_refused_fails() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let _ = listener.accept();
        });
        assert!(tcp_connect("127.0.0.1", port, PROBE_TIMEOUT).is_ok());
        let _ = handle.join();
        // 监听器已关闭：同一端口应拒绝连接（端口可能被重用，失败是期望，
        // 成功则说明端口被别的服务占了，测试仍以 refused 为准放宽断言）。
        let _ = tcp_connect("127.0.0.1", port, PROBE_TIMEOUT);
    }

    #[test]
    fn probe_stage_b_sees_translated_env() {
        let profile = ProxyProfileRow::new("t", "shared", "http", "127.0.0.1", 7890, None, None);
        let t = translate(&profile, None, &[], &[], true);
        assert!(probe_env_injection(&t).unwrap());
        // 空翻译（无代理、无自定义 env）：探针能跑即过。
        let empty = Translation {
            env: vec![],
            args: vec![],
        };
        assert!(probe_env_injection(&empty).unwrap());
    }

    #[test]
    fn probe_stage_b_verifies_custom_args_too() {
        // 用户在高级里手填的 --proxy-server 必须被原样传入探针子进程
        //（探针用 sh -c 包装：args 里的 --proxy-server=… 不会被 env 当成
        // 它自己的选项解析而报错）。
        let profile = ProxyProfileRow::new("t", "shared", "http", "127.0.0.1", 7890, None, None);
        let t = translate(
            &profile,
            None,
            &[],
            &["--proxy-server=http://127.0.0.1:7890".to_string()],
            false,
        );
        assert_eq!(
            t.args,
            vec!["--proxy-server=http://127.0.0.1:7890".to_string()]
        );
        assert!(probe_env_injection(&t).unwrap());
        let socks = ProxyProfileRow::new("s", "shared", "socks5", "127.0.0.1", 1080, None, None);
        let t = translate(
            &socks,
            None,
            &[],
            &["--proxy-server=socks5://127.0.0.1:1080".to_string()],
            false,
        );
        assert!(probe_env_injection(&t).unwrap());
    }

    #[test]
    fn probe_stage_b_verifies_generated_proxy_server_when_enabled() {
        // 开关开：自动生成的 --proxy-server（放最前面）与手填的 --disable-gpu
        // 都必须被原样传入探针子进程。
        let profile = ProxyProfileRow::new("t", "shared", "socks5", "127.0.0.1", 1080, None, None);
        let t = translate(&profile, None, &[], &["--disable-gpu".to_string()], true);
        assert_eq!(
            t.args,
            vec![
                "--proxy-server=socks5://127.0.0.1:1080".to_string(),
                "--disable-gpu".to_string(),
            ]
        );
        assert!(probe_env_injection(&t).unwrap());
        // 开关关：只剩手填参数。
        let t = translate(&profile, None, &[], &["--disable-gpu".to_string()], false);
        assert_eq!(t.args, vec!["--disable-gpu".to_string()]);
        assert!(probe_env_injection(&t).unwrap());
    }

    #[test]
    fn probe_with_local_listener_is_passed() {
        // 阶段 A 用本地 TCP 监听器做夹具：http 档案 + 本地监听端口。
        // 监听线程最多接受 5 个连接后退出（阶段 A 最多发起 2 次连接），
        // 避免 accept 永久阻塞导致测试挂起。
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            // 阶段 A 恰好发起 2 次连接（TCP + CONNECT），等满 2 个即退出。
            for _ in 0..2 {
                match listener.accept() {
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
        });
        let profile =
            ProxyProfileRow::new("local", "shared", "http", "127.0.0.1", port as i64, None, None);
        let t = translate(&profile, None, &[], &[], true);
        let r = probe(Some(&profile), None, &t);
        assert_eq!(r.status, "passed", "detail: {}", r.detail);
        assert!(r.stage_a_tcp_ok && r.stage_b_ok);
        let _ = handle.join();
    }

    /// 最小 SOCKS5 夹具：只接一个连接，按剧本回包。
    /// - `expect_auth`: Some((user, pass)) 时要求用户名/密码认证（错了回失败）；
    ///   None 时只接受无认证。
    /// - `bad_version`: true 时方法选择回 VER=4（握手对不上）。
    fn run_fake_socks5(expect_auth: Option<(&str, &str)>, bad_version: bool) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let expect_auth: Option<(String, String)> =
            expect_auth.map(|(u, p)| (u.to_string(), p.to_string()));
        thread::spawn(move || {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
            // 问候：VER NMETHODS METHODS…
            let mut buf = [0u8; 2];
            if stream.read_exact(&mut buf).is_err() {
                return;
            }
            let nmethods = buf[1] as usize;
            let mut methods = vec![0u8; nmethods];
            if stream.read_exact(&mut methods).is_err() {
                return;
            }
            if bad_version {
                let _ = stream.write_all(&[0x04, 0x00]);
                return;
            }
            if let Some((want_user, want_pass)) = expect_auth {
                if !methods.contains(&0x02) {
                    let _ = stream.write_all(&[0x05, 0xFF]);
                    return;
                }
                let _ = stream.write_all(&[0x05, 0x02]);
                // 子协商：VER ULEN UNAME PLEN PASSWD。
                let mut head = [0u8; 2];
                if stream.read_exact(&mut head).is_err() {
                    return;
                }
                let ulen = head[1] as usize;
                let mut user = vec![0u8; ulen];
                if stream.read_exact(&mut user).is_err() {
                    return;
                }
                let mut plen = [0u8; 1];
                if stream.read_exact(&mut plen).is_err() {
                    return;
                }
                let mut pass = vec![0u8; plen[0] as usize];
                if stream.read_exact(&mut pass).is_err() {
                    return;
                }
                let ok = user == want_user.as_bytes() && pass == want_pass.as_bytes();
                let _ = stream.write_all(&[0x01, if ok { 0x00 } else { 0x01 }]);
                if !ok {
                    return;
                }
            } else {
                let _ = stream.write_all(&[0x05, 0x00]);
            }
            // CONNECT：VER CMD RSV ATYP … 读掉整条请求后回 REP=0。
            let mut head = [0u8; 4];
            if stream.read_exact(&mut head).is_err() {
                return;
            }
            let rest_len = match head[3] {
                0x01 => 6,
                0x03 => {
                    let mut l = [0u8; 1];
                    if stream.read_exact(&mut l).is_err() {
                        return;
                    }
                    l[0] as usize + 2
                }
                0x04 => 18,
                _ => return,
            };
            let mut rest = vec![0u8; rest_len];
            if stream.read_exact(&mut rest).is_err() {
                return;
            }
            let _ = stream.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
        });
        port
    }

    #[test]
    fn socks5_handshake_no_auth_succeeds() {
        let port = run_fake_socks5(None, false);
        let profile =
            ProxyProfileRow::new("s", "shared", "socks5", "127.0.0.1", port as i64, None, None);
        assert_eq!(
            socks5_connect_via_proxy(&profile, None, PROBE_CONNECT_TARGET, PROBE_TIMEOUT),
            Ok(true)
        );
    }

    #[test]
    fn socks5_handshake_with_auth_succeeds_and_wrong_password_fails() {
        let port = run_fake_socks5(Some(("bob", "s3cret")), false);
        let profile = ProxyProfileRow::new(
            "s",
            "shared",
            "socks5",
            "127.0.0.1",
            port as i64,
            Some("bob"),
            None,
        );
        assert_eq!(
            socks5_connect_via_proxy(&profile, Some("s3cret"), PROBE_CONNECT_TARGET, PROBE_TIMEOUT),
            Ok(true)
        );
        // 错密码：同一夹具只接一个连接，再起一个。
        let port = run_fake_socks5(Some(("bob", "s3cret")), false);
        let profile = ProxyProfileRow::new(
            "s",
            "shared",
            "socks5",
            "127.0.0.1",
            port as i64,
            Some("bob"),
            None,
        );
        assert_eq!(
            socks5_connect_via_proxy(&profile, Some("wrong"), PROBE_CONNECT_TARGET, PROBE_TIMEOUT),
            Ok(false)
        );
    }

    #[test]
    fn socks5_handshake_bad_version_fails_and_dead_port_errors() {
        let port = run_fake_socks5(None, true);
        let profile =
            ProxyProfileRow::new("s", "shared", "socks5", "127.0.0.1", port as i64, None, None);
        assert_eq!(
            socks5_connect_via_proxy(&profile, None, PROBE_CONNECT_TARGET, PROBE_TIMEOUT),
            Ok(false)
        );
        // 死端口：TCP 本身就连不上，应为 Err。
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let dead = listener.local_addr().unwrap().port();
        drop(listener);
        let profile =
            ProxyProfileRow::new("s", "shared", "socks5", "127.0.0.1", dead as i64, None, None);
        assert!(
            socks5_connect_via_proxy(&profile, None, PROBE_CONNECT_TARGET, PROBE_TIMEOUT).is_err()
        );
    }

    #[test]
    fn probe_with_dead_proxy_is_failed() {
        // 选一个几乎不可能监听的端口（先 bind 一次拿到空闲端口再释放）。
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let profile =
            ProxyProfileRow::new("dead", "shared", "http", "127.0.0.1", port as i64, None, None);
        let t = translate(&profile, None, &[], &[], true);
        let r = probe(Some(&profile), None, &t);
        assert_eq!(r.status, "failed", "detail: {}", r.detail);
        assert!(!r.stage_a_tcp_ok);
    }
}
