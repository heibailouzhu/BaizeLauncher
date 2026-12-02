# BaizeLauncher

> **English:** Baize Launcher gives each macOS/Windows app its own proxy. Pick an app, pick a proxy profile, launch — the proxy goes only to that app. Other apps and the system proxy are untouched. Built with Tauri v2 (Rust + Vite + TypeScript).

**白泽启动器**：给单个应用注入代理再启动，代理只对该应用及其子进程生效，不改系统代理、不影响其他应用。

适用场景：Antigravity、Cursor、Claude 等应用要走代理才能访问服务，但你不想开全局代理，也不想用 `launchctl setenv` 污染所有应用。

![应用管理](docs/screenshot.png)

*应用管理：Antigravity、ChatGPT、Cursor、OpenCode 各绑一份“本机 clash”代理档案，测通后一键启动。*

## 下载

最新版见 [Releases](https://github.com/heibailouzhu/BaizeLauncher/releases)：

- macOS：`BaizeLauncher_<版本>_aarch64.dmg`（M 系列芯片；Intel 需打 universal 版，见[从源码构建](#从源码构建)）
- Windows：`BaizeLauncher_<版本>_x64-setup.exe`（安装版）或 `BaizeLauncher_<版本>_x64.exe`（免安装便携版，需 WebView2，Win10/11 自带）

未签名：Mac 首次打开需右键 → 打开（或 `xattr -cr /Applications/Baize\ Launcher.app`）；想彻底不弹警告，需 $99/年 Apple Developer 签名 + 公证。

## 使用

1. 先启动你自己的代理（如 Clash），记下协议、主机、端口。
2. **代理管理** → 右上角“添加代理”，新建档案；点行上的“测试”确认真的通（TCP 通不算，要握手通过才算）。Clash 默认 7890 常为 HTTP/mixed 口、不是纯 SOCKS5 口，socks5 测不通时把档案协议改成 http、指向同一端口一般就通了。
3. **应用管理** → “添加应用”，扫描、拖入 `.app`，或手动输入路径。
4. 点应用进配置页，选一个代理档案（必须选一个才能启动，没有“直连启动”），点“保存”。
5. 点“启动”。应用带着代理拉起来，其他应用不受影响。

启动前请先把目标应用完全退出（`Cmd+Q`），否则会弹窗问你要不要退出重起。

## 功能

- **添加应用**：扫描 `/Applications` 与 `~/Applications`（Windows 扫开始菜单 `.lnk`），按名字 / bundle id 搜索；也可拖入 `.app` / `.exe`，或手动输入路径。
- **代理档案**：http / socks5，可被多个应用共用；支持用户名密码、`no_proxy`、socks5 的 `socks5h`（域名走代理端解析）。
- **真握手测试**：http 用 `CONNECT`，socks5 做真正的 SOCKS5 握手（RFC 1928/1929，含认证）；TCP 通但握手不通会明确判失败。
- **启动 / 重启 / 退出**：已在运行的应用点启动会先弹窗确认，确认后正常退出旧进程、清理残留子进程，再拉起。
- **运行日志**：启动与测通记录保留 90 天，按应用过滤。

## 注入了什么

启动时默认注入 6 个同值 proxy 环境变量（`http_proxy` / `HTTP_PROXY` / `https_proxy` / `HTTPS_PROXY` / `all_proxy` / `ALL_PROXY`）和 2 个 noproxy 变量（`NO_PROXY` / `no_proxy`，默认 `localhost,127.0.0.1,::1`）。

- http 档案 → `http(s)://host:port`；socks5 档案 → `socks5h://host:port`（关掉“域名走代理端解析”时为 `socks5://`）。
- 高级设置里的 `--proxy-server` 开关默认勾选：按所选档案自动生成 `--proxy-server=<scheme>://<host>:<port>` 放启动参数最前面（socks5 档写 `socks5://`，因为 Chromium 不接受 `socks5h`）。
- 密码不存数据库、不进日志：macOS 进系统 Keychain，Windows 进凭据管理器，库里只存一个引用名。

## 已知限制

- **只对 Chromium/Electron 类应用和认环境变量的命令行工具有效。** 原生 Mac 应用（AppKit/SwiftUI）的网络走 `NSURLSession`，只认系统代理，不认注入的环境变量，`--proxy-server` 对它们也无效。已核实：Muse（`com.meta.endo`）经启动器能正常拉起，只是连不上服务；开 Clash 系统代理就通，或在 Clash/mihomo 里加进程规则 `PROCESS-NAME,Muse,<代理组名>`（配合 TUN 更可靠）。这不是 bug，是注入式代理的固有边界。
- Windows 真机行为（开始菜单实扫、`taskkill` 退出、凭据存取）与 Mac 带密码档案的 Keychain 流程仍需真机核对；Linux 上只能验证后端逻辑。

## 从源码构建

前置：Rust（stable）、Node.js 24；Windows 另需 NSIS 3.x（`winget install NSIS.NSIS`）。

```bash
git clone https://github.com/heibailouzhu/BaizeLauncher.git
cd BaizeLauncher
bash scripts/build-dmg.sh        # macOS，打 .dmg
powershell -ExecutionPolicy Bypass -File scripts\build-windows.ps1   # Windows，打 NSIS 安装包
```

推 `v` 开头的 tag 会自动发版（见 `.github/workflows/release.yml`；tag 版本须与 `src-tauri/tauri.conf.json` 的 `version` 一致）。

## 许可证

MIT，见 [LICENSE](LICENSE)。
