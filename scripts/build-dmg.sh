#!/bin/bash
# 在 Mac 上打 Baize Launcher 的安装包（.dmg），给朋友分享用。
# 注意：.dmg 只能在 Mac 上打出来，Linux 上打不了 macOS 的包。
# 用法：在 Mac 上进到 BaizeLauncher/ 目录，执行：bash scripts/build-dmg.sh
# 产物：src-tauri/target/release/bundle/dmg/BaizeLauncher_0.1.0_aarch64.dmg
# （M 系列芯片的 Mac 打出来是 arm64 版，朋友的 Mac 也是 M 系列就能直接装；
#  朋友是 Intel 芯片的话，改跑：npx @tauri-apps/cli@2 build --target universal-apple-darwin）
set -e
cd "$(dirname "$0")/.."
npm install
npx @tauri-apps/cli@2 build
# Tauri 打出来的 dmg 文件名带空格（Baize Launcher_0.1.0_aarch64.dmg），
# 分享时去掉空格，改成 BaizeLauncher_0.1.0_aarch64.dmg（应用名本身不变）。
for f in src-tauri/target/release/bundle/dmg/*.dmg; do
  [ -e "$f" ] || continue
  base=$(basename "$f")
  new=${base// /}
  if [ "$base" != "$new" ]; then
    mv "$f" "src-tauri/target/release/bundle/dmg/$new"
  fi
done
echo
echo "完成。安装包在："
ls -la src-tauri/target/release/bundle/dmg/
