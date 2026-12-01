# BaizeLauncher

> **English:** Baize Launcher is a macOS app launcher that gives each app its own
> proxy. Pick an app, pick a proxy profile, launch — the proxy environment
> variables go only to that app (and its child processes). Other apps and the
> system proxy are untouched. Built with Tauri v2 (Rust + Vite + plain
> TypeScript/HTML).

**Baize Launcher（白泽启动器）**：一个 macOS 独立代理启动器。给单个应用注入代理再启动，代理只对该应用及其子进程生效，不改系统代理、不影响其他应用。

适用场景：Antigravity、Cursor、Claude 等应用需要走代理才能访问服务，但你不想开全局代理，也不想用 `launchctl setenv` 污染所有应用。

## 功能

- **添加应用**：扫描 `/Applications` 与 `~/Applications`（含一层子目录），按名字 / bundle id 搜索点选；也可以把 `.app` 拖进来，或手动输入路径。支持二进制格式的 `Info.plist`（如 Muse.app）。
- **代理档案**：http / https / socks5，共享或专属；主机、端口、用户名、密码（可选）、no_proxy、socks5 是否用 `socks5h`（域名走代理端解析）。档案可被多个应用共用。
- **按应用绑定代理**：每个应用必须选一个代理档案才能启动（没有“直连启动”选项——这个工具就是为应用选代理的）。
- **启动 / 重启 / 退出**：应用已在运行时点启动会先弹窗确认，确认后先正常退出旧进程、清理残留子进程（语言服务器等），再拉起新进程。
- **代理测试**：档案行上的“测试”按钮做真实握手——http/https 用 `CONNECT`，socks5 做真正的 SOCKS5 握手（RFC 1928/1929，含用户名密码认证），TCP 通但握手不通会明确判失败（Clash 默认 7890 常为 HTTP/mixed 口，不是 SOCKS5 口）。结果写回档案行。
- **配置页“测试代理”**：测两段——① 代理端口是否可达；② 子进程环境里是否真的收到了代理变量、启动参数是否原样传入。
- **运行日志**：启动与测通记录保留 90 天，按应用过滤。
- **框架识别（仅展示）**：扫描列表会标注“推测为 Electron / Java / CLI / 原生”及依据，不驱动任何默认配置。
- **列表 + 弹窗 UI**：应用和代理都以列表展示，新建/编辑走弹窗。

## 代理模型（它到底往应用里注了什么）

每个应用启动时，默认注入：

- **6 个 proxy 环境变量，同值**：`http_proxy` / `HTTP_PROXY` / `https_proxy` / `HTTPS_PROXY` / `all_proxy` / `ALL_PROXY`
- **2 个 noproxy 变量**：`NO_PROXY` / `no_proxy`（默认 `localhost,127.0.0.1,::1`，可按档案改）

取值规则：

| 档案协议 | 环境变量里的值 | `--proxy-server` 参数里的值（勾选时） |
| --- | --- | --- |
| http / https | `http(s)://host:port` | `http://host:port` |
| socks5 | `socks5h://host:port`（dns_via_proxy 关时为 `socks5://`） | `socks5://host:port` |

- **`--proxy-server` 开关**（高级设置，默认勾选）：勾选时按所选档案自动生成 `--proxy-server=<scheme>://<host>:<port>`，放在启动参数最前面，不用手填；取消勾选则只注环境变量。注意：Chromium 的 `--proxy-server` 不接受 `socks5h` 方案，所以参数里 socks5 档一律写 `socks5://`，环境变量里仍是 `socks5h://`。
- **自定义环境变量**（JSON 对象）与**自定义启动参数**（每行一个，如 Antigravity 的 `--disable-gpu`）：在高级设置里手填；生效预览会实时重算脱敏后的环境变量、启动参数与完整启动命令。
- **没有内置模板**：不按 bundle id 预设任何应用行为，所有配置都由你自己选。密码只进子进程环境，不落盘、不进日志。

## 密码怎么存

- 代理密码**不存数据库、不进日志**。SQLite 里只存一个引用名（`keychain_ref`，形如 `proxy/<profile_id>`）。
- macOS 上密码进系统 Keychain：调用系统自带的 `/usr/bin/security`（add/find/delete-generic-password）。Windows 上密码进凭据管理器（Credential Manager），调用 Win32 CredWriteW/CredReadW/CredDeleteW，目标名为 `com.baize.launcher/proxy/<profile_id>`。两种实现都已接通；Mac 真机上的密码流程与 Windows 真机上的凭据存取仍需各自核对（见[已知限制](#已知限制)）。
- Linux 开发构建有一个明确标注的 DEV-ONLY 文件 fallback（`keychain-dev.json`，0600，仅开发机），**禁止用于分发**，且已被 `.gitignore` 排除。

## 构建（macOS）

`.dmg` 只能在 Mac 上打出来，Tauri 不支持从 Linux 交叉编译 macOS 安装包。

前置要求：Xcode Command Line Tools、Rust（stable）、Node.js 24。

```bash
git clone https://github.com/heibailouzhu/BaizeLauncher.git
cd BaizeLauncher
bash scripts/build-dmg.sh
```

脚本会依次做 `npm install`、前端构建、`npx @tauri-apps/cli@2 build`，最后把打出来的 dmg 文件名里的空格去掉。产物在：

```
src-tauri/target/release/bundle/dmg/BaizeLauncher_0.1.0_aarch64.dmg
```

双击打开，把 Baize Launcher 拖进 Applications 即可使用。朋友的 Mac 也是 M 系列芯片就能直接装；Intel 芯片的 Mac 需要打 universal 版：

```bash
npx @tauri-apps/cli@2 build --target universal-apple-darwin
```

### 未签名提示（Gatekeeper）

当前版本没有 Apple Developer 签名与公证，朋友第一次打开会看到“无法验证开发者”。两种解法：

- 右键点应用 → 打开，再点一次“打开”，之后就正常了；
- 或在终端执行：`xattr -cr /Applications/Baize\ Launcher.app`

想彻底不弹警告，需要 $99/年的 Apple Developer 账号做签名 + 公证。

## 构建（Windows）

Windows 版与 macOS 版是同一份代码。Windows 上的差异：扫描开始菜单（公共 + 当前用户）的 `.lnk` 快捷方式找应用，也支持手动添加 `.exe`；进程退出用 `taskkill`（先礼貌退出，残留子进程再 `taskkill /F`）；密码进凭据管理器。

前置要求：Rust（rustup，MSVC 工具链）、Node.js 24、NSIS 3.x（`winget install NSIS.NSIS`）。

```powershell
git clone https://github.com/heibailouzhu/BaizeLauncher.git
cd BaizeLauncher
powershell -ExecutionPolicy Bypass -File scripts\build-windows.ps1
```

脚本会依次做 `npm install`、前端构建、`npx @tauri-apps/cli@2 build`。产物在：

```
src-tauri\target\release\bundle\nsis\Baize Launcher_0.1.0_x64-setup.exe
```

双击安装即可使用。Windows 上的限制与 macOS 同理：原生应用（走 WinHTTP/WinINet 的）不认注入的环境变量，只认系统代理；能推的是 Chromium/Electron 类应用和认环境变量的命令行工具。

## 自动发版（GitHub Actions）

推一个 `v` 开头的 tag，GitHub 就会自动发版，不用在本地两台机器上各打一遍：

```bash
git tag v0.1.0
git push origin v0.1.0
```

流程见 `.github/workflows/release.yml`：Mac 任务在 `macos-latest` 上编 `.dmg`，Windows 任务在 `windows-latest` 上编 NSIS 安装包和一个免安装的便携版 exe（`BaizeLauncher_<版本>_x64.exe`，双击直接运行，需本机有 WebView2，Win10/11 自带 Edge 即有），三个都成功后由 release 任务建 Release、把安装包挂上去（文件名里的空格会先去掉），更新说明按提交记录自动生成。

注意两点：tag 的版本号必须和 `src-tauri/tauri.conf.json` 里的 `version` 一致，不一致会在构建开头报错停掉；打出来的包没有签名与公证，Mac 上首次打开仍需右键 → 打开。

## 使用

1. 先启动你自己的代理（如 Clash），记下协议、主机、端口。
2. 打开 Baize Launcher → **代理管理** → 右上角“添加代理”，新建一份档案；点行上的“测试”确认真的通（只 TCP 通不算，要握手通过才算）。
3. **应用管理** → “添加应用”，扫描或拖入想走代理的应用（如 Antigravity）。
4. 点应用进配置页，选一个代理档案；需要 `--proxy-server` 就保持默认勾选（一般都要勾）；需要额外参数（如 `--disable-gpu`）在高级设置里手填一行；点“保存”。
5. 点“启动”。应用会带着代理环境变量拉起来，其他应用不受影响。
6. 应用已在运行时点“启动”，会弹窗问你要不要退出并重新启动；选取消不会产生新进程。

启动前请先把目标应用完全退出（`Cmd+Q`），否则启动器会认为它已在运行而要求确认。

## 数据存在哪

- 应用数据（SQLite，WAL 模式）在 macOS 的标准应用数据目录下，五张表：`proxy_profiles`、`apps`、`app_configs`、`launch_logs`、`settings`。启动时自动建表/迁移。
- 日志保留 90 天（`settings.log_retention_days`），启动时清理过期日志。

## 开发与测试

```bash
# 前端
npm install
npm run build            # tsc && vite build → dist/

# 后端（Linux 可验全部后端逻辑，不需要系统 WebView）
export CARGO_TARGET_DIR=$HOME/.cache/baize-launcher-target
cargo test --no-default-features     # 72 个测试
cargo build --no-default-features    # 编出 dev 二进制（cargo test 不重编它）

# 端到端（Linux，模拟夹具 + 本地假代理，44 项断言；先 cargo build）
python3 src-tauri/tests/e2e.py
```

说明：

- 默认 feature `tauri-app` 是完整 Tauri 应用（需要系统 WebView）；Linux 上用 `--no-default-features` 验证后端逻辑 + dev CLI，完整应用的编译、运行与打包须在 Mac 上做。
- dev CLI（`--no-default-features` 下的 `cargo run -- ...`）提供 `ping` / `status` / `scan` / `add-app` / `list-apps` / `create-profile` / `list-profiles` / `test-profile` / `get-config` / `save-config` / `launch` / `quit` / `probe` / `logs` / `remove-app` / `delete-profile`，不用开窗口也能端到端验证。dev 模式的库落在 `./.dev-data/launcher.db`，`BAIZE_LAUNCHER_DB_PATH` 与 `BAIZE_LAUNCHER_SCAN_DIRS` 环境变量可覆盖库路径与扫描目录。
- e2e 脚本每次随机生成夹具密码，只进进程内存与开发期密钥文件，不进数据库与日志；跑完会 grep 验证库与日志里没有密码明文。

## 项目结构

```
BaizeLauncher/
├── index.html                  # 前端入口
├── package.json                # 前端依赖（TypeScript + Vite）
├── src/
│   ├── main.ts                 # 前端逻辑：三视图 + 配置页 + 弹窗
│   ├── style.css               # macOS 风格样式（含深色模式）
│   └── assets/baize-icon.png   # 边栏品牌图（白泽形象）
├── src-tauri/
│   ├── tauri.conf.json         # identifier com.baize.launcher，productName Baize Launcher
│   ├── Cargo.toml              # 后端依赖（serde / rusqlite / tauri 2）
│   ├── build.rs                # tauri_build::build()
│   ├── capabilities/default.json
│   ├── icons/                  # 应用图标全套（icon.png 须为 RGBA）
│   ├── src/
│   │   ├── lib.rs              # 20 个 Tauri command 注册
│   │   ├── main.rs             # dev CLI（--no-default-features）
│   │   ├── scanner.rs          # 扫描 /Applications（解析 Info.plist，含二进制 plist）与开始菜单（解析 .lnk）
│   │   ├── detector.rs         # 框架识别（仅展示）
│   │   ├── translator.rs       # 代理 → 环境变量 / 启动参数（全系统唯一翻译逻辑）
│   │   ├── launcher.rs         # 启动、退出、残留进程清理、运行状态
│   │   ├── prober.rs           # 代理测试（真握手）与配置页测通
│   │   ├── db.rs               # SQLite（五张表 + 迁移）
│   │   ├── commands.rs         # 全部 command 实现
│   │   ├── secret_store.rs     # 密钥存储：macOS Keychain（security CLI）/ Windows 凭据管理器 / DEV-ONLY 文件 fallback
│   │   └── redact.rs           # 脱敏（URL 与日志里的密码一律打码）
│   └── tests/
│       ├── e2e.py              # 端到端脚本（44 项断言）
│       └── fixtures/           # 假 .app 夹具 + 二进制 plist 夹具 + 假 plutil / 假 security / 开始菜单 .lnk 夹具
└── scripts/
    ├── build-dmg.sh            # Mac 上一键打 .dmg
    └── build-windows.ps1       # Windows 上一键打 NSIS 安装包
```

## 已知限制

- **只对 Chromium/Electron 类应用和认环境变量的命令行工具有效；原生 Mac 应用不在覆盖范围内。** 启动器的原理是给子进程注入代理环境变量（外加可选的 `--proxy-server` 参数）。原生应用（AppKit/SwiftUI）的网络走 `NSURLSession`，只认 macOS 系统代理，不认注入的环境变量；`--proxy-server` 是 Chromium 专属参数，对它们也无效。
  - 已核实的例子：**Muse**（Meta 的原生 Mac 应用，bundle id `com.meta.endo`）。判断依据：`.app/Contents/Frameworks` 里只有 `Sparkle.framework`，没有 Electron Framework；`Resources` 里是 `Assets.car`、`.lproj`、`AppIcon.icns`，没有 `app.asar`。在真机上证实：经启动器拉起时 Muse 带着 6 个 proxy 环境变量正常启动了（`applicationDidFinishLaunching`、界面都出来了），只是连不上 Meta 服务；改开 Clash 系统代理就能通。
  - 这不是启动器的 bug，是注入式代理的固有边界。原生应用请用系统代理，或在 Clash/mihomo 里加进程规则 `PROCESS-NAME,Muse,<代理组名>`（配合 TUN 更可靠）。
- 密码存储已接通（macOS Keychain / Windows 凭据管理器），但真机流程仍需核对：Mac 上建一个带密码的档案，重启应用后确认密码还在、能正常启动（首次访问钥匙串可能弹一次确认框）；Windows 上凭据管理器里应出现 `com.baize.launcher/proxy/<id>` 条目。
- Windows 版的真实行为（开始菜单实扫、`taskkill` 退出与清残留、凭据存取、NSIS 打包安装）尚未在 Windows 真机上核对过；只做了交叉编译检查（能编过、零警告），纯函数部分（`.lnk` 解析、exe 路径比较、安装目录框架识别）已用夹具测过。
- 完整 Tauri 应用只能在 Mac/Windows 真机上编译运行；Linux 上只能验证后端逻辑与 dev CLI。
- 部分场景只在开发机与模拟夹具上验证过，真机端到端（例如某款具体应用经启动器拉起后其全部子进程都走代理）仍需在各自的 Mac 上核对；配置页的“测试代理”就是为此准备的自检手段。
- 不做：JVM 参数注入、应用配置文件的 settings 补丁、拼音搜索、菜单栏常驻、socket 层拦截、Clash 联动。

## FAQ

**会影响其他应用或系统代理吗？**
不会。代理只以环境变量的形式注入被启动应用的子进程，不改系统代理、不写全局环境。Dock 里直接点的应用还是走原来的路。

**为什么我的 socks5 档案测试失败，但 Clash 明明在跑？**
Clash 默认 7890 常为 HTTP/mixed 口，不是纯 SOCKS5 口。档案协议选 `http`、指向同一端口一般就通了；测试按钮会告诉你是 TCP 不通还是握手不通。

**为什么应用启动后还是直连？**
先看两点：① 档案协议与端口是否真对（用档案行的“测试”验证）；② 有些应用（如 Antigravity 的 Code Assist 后端）不认 `all_proxy`，只认 `http_proxy`/`https_proxy`——本启动器六个变量全写，就是为这种情况。还不行就用配置页的“测试代理”看阶段 B：子进程环境里有没有代理变量。

**原生应用（比如 Muse）经启动器启动后还是连不上，是 bug 吗？**
不是 bug，是已知限制（见[已知限制](#已知限制)）。原生应用的网络走 `NSURLSession`，只认系统代理，注入的环境变量和 `--proxy-server` 对它都无效。已核实的例子是 Muse（`com.meta.endo`）：经启动器能正常拉起、界面都出来了，只是连不上 Meta 服务；开 Clash 系统代理就通。对这类应用请用系统代理，或在 Clash/mihomo 里加进程规则 `PROCESS-NAME,Muse,<代理组名>`（配合 TUN 更可靠）。

**应用已在运行时点了启动会怎样？**
会弹窗确认。取消则什么都不做；确认则先正常退出旧进程（SIGTERM，10 秒超时）、清理该应用路径下的残留子进程（先 SIGTERM 等 2 秒，仍活着再 SIGKILL，只清该应用自己的 `.app` 路径下的进程），再拉起新进程。

**移除应用会删掉 .app 本身吗？**
不会。只删启动器自己的记录（应用 + 配置两行），`.app` 原地不动。

**数据能导出 / 备份吗？**
应用数据就是一个 SQLite 文件，复制走即可；密码不在里面（在系统密钥存储里：macOS Keychain 或 Windows 凭据管理器）。

## 许可证

MIT，见 [LICENSE](LICENSE)。
