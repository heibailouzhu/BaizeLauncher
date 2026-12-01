//! 脱敏辅助（设计文档 12.4 节，硬性规则）。
//!
//! - 密码、Token、带认证的完整代理 URL 永不写入任何表与任何日志文件；
//!   需要记录时只记 protocol + host + port。
//! - custom_env 中键名含 KEY / TOKEN / SECRET / PASSWORD 的值，展示与
//!   日志中一律替换为 `***`。

/// 把可能含认证信息的代理 URL 压成 `protocol://host:port` 形态。
///
/// - `http://user:secret@127.0.0.1:7890` → `http://127.0.0.1:7890`
/// - `socks5://127.0.0.1:1080` → `socks5://127.0.0.1:1080`（无认证时原样）
/// - 路径、查询串、fragment 一律去掉。
/// - 不含 `://` 的输入原样返回（不是 URL，不猜）。
pub fn redact_proxy_url(url: &str) -> String {
    let Some(scheme_end) = url.find("://") else {
        return url.to_string();
    };
    let scheme = &url[..scheme_end];
    let rest = &url[scheme_end + 3..];
    // authority = 到第一个 / ? # 或空白为止；authority 里的 userinfo 在最后一个 '@' 之前。
    let auth_end = rest
        .find(|c: char| c == '/' || c == '?' || c == '#' || c.is_whitespace())
        .unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    let host_port = match authority.rfind('@') {
        Some(at) => &authority[at + 1..],
        None => authority,
    };
    if host_port.is_empty() {
        return url.to_string();
    }
    format!("{scheme}://{host_port}")
}

/// 键名是否属于秘密键（设计文档 12.4：含 KEY / TOKEN / SECRET / PASSWORD）。
pub fn is_secret_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    upper.contains("KEY")
        || upper.contains("TOKEN")
        || upper.contains("SECRET")
        || upper.contains("PASSWORD")
}

/// 秘密值在展示 / 日志中的替代形态。
pub fn mask_secret_value(_value: &str) -> &'static str {
    "***"
}

/// 把一段自由文本里出现的带认证代理 URL 全部脱敏。
///
/// 不用正则：按 `://` 定位 URL token（token 边界为空白或引号 / 尖括号），
/// 再对每个 token 用 [`redact_proxy_url`] 处理。
pub fn redact_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    loop {
        let Some(pos) = rest.find("://") else {
            out.push_str(rest);
            break;
        };
        // scheme 起点：往前找最近的分隔符。
        let before = &rest[..pos];
        let scheme_start = before
            .rfind(|c: char| {
                c.is_whitespace()
                    || matches!(c, '"' | '\'' | '<' | '>' | '(' | ')' | '[' | ']' | '{' | '}' | '=')
            })
            .map(|i| i + 1)
            .unwrap_or(0);
        out.push_str(&rest[..scheme_start]);
        let token_start = scheme_start;
        let after_scheme = &rest[token_start..];
        let token_end = after_scheme
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '(' | ')' | '[' | ']')
            })
            .unwrap_or(after_scheme.len());
        let token = &after_scheme[..token_end];
        out.push_str(&redact_proxy_url(token));
        rest = &after_scheme[token_end..];
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_strips_userinfo_and_path() {
        assert_eq!(
            redact_proxy_url("http://user:s3cret@127.0.0.1:7890"),
            "http://127.0.0.1:7890"
        );
        assert_eq!(
            redact_proxy_url("https://admin:p%40ss@proxy.example.com:8080/some/path?x=1#frag"),
            "https://proxy.example.com:8080"
        );
        assert_eq!(
            redact_proxy_url("socks5://bob:hunter2@127.0.0.1:1080"),
            "socks5://127.0.0.1:1080"
        );
    }

    #[test]
    fn redact_leaves_plain_urls_alone() {
        assert_eq!(
            redact_proxy_url("http://127.0.0.1:7890"),
            "http://127.0.0.1:7890"
        );
        assert_eq!(
            redact_proxy_url("socks5h://127.0.0.1:1080"),
            "socks5h://127.0.0.1:1080"
        );
        assert_eq!(redact_proxy_url("not-a-url"), "not-a-url");
        assert_eq!(redact_proxy_url(""), "");
    }

    #[test]
    fn secret_key_detection() {
        assert!(is_secret_key("API_KEY"));
        assert!(is_secret_key("proxy_password"));
        assert!(is_secret_key("authToken"));
        assert!(is_secret_key("MY_SECRET"));
        assert!(!is_secret_key("http_proxy"));
        assert!(!is_secret_key("NO_PROXY"));
        assert_eq!(mask_secret_value("hunter2"), "***");
    }

    #[test]
    fn redact_text_masks_embedded_urls() {
        let input = "launch failed: proxy http://user:s3cret@127.0.0.1:7890 refused, retry direct";
        assert_eq!(
            redact_text(input),
            "launch failed: proxy http://127.0.0.1:7890 refused, retry direct"
        );
        assert!(!redact_text(input).contains("s3cret"));
        let clean = "no proxy here, just http://127.0.0.1:7890 plain";
        assert_eq!(redact_text(clean), clean);
    }
}
