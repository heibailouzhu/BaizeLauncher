# 在 Windows 上构建 Baize Launcher 安装包（NSIS .exe 安装包）。
# 前置（只需装一次）：
#   Rust（rustup，MSVC 工具链）：https://rustup.rs/ ，装完重启终端
#   Node.js 24：https://nodejs.org/ 或 winget install OpenJS.NodeJS.LTS
#   NSIS 3.x（打安装包用）：winget install NSIS.NSIS
#   WebView2：Windows 10/11 自带，一般不用另装。
# 用法（在仓库根目录的 PowerShell 里）：
#   powershell -ExecutionPolicy Bypass -File scripts\build-windows.ps1
# 产物：src-tauri\target\release\bundle\nsis\Baize Launcher_0.1.0_x64-setup.exe
# 自测命令（先跑通再打安装包）：
#   cargo test --no-default-features        （在 src-tauri 目录下）
#   python src-tauri\tests\e2e.py           （在仓库根目录下；扫开始菜单须在真机上另测）
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
npm install
npm run build
npx @tauri-apps/cli@2 build
Write-Host "安装包在 src-tauri\target\release\bundle\nsis\"
