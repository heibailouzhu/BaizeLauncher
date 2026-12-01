#!/usr/bin/env python3
"""baize-launcher MVP 端到端脚本（Linux 夹具）。
跑完后把关键断言结果打印出来；任一断言失败即 exit 1。
测试密码只出现在本脚本进程内存与 keychain-dev.json（DEV-ONLY 文件），
不得出现在 launcher.db 与 logs/ 里——脚本末尾 grep 验证。
"""
import json, os, secrets, shutil, socket, subprocess, sys, threading, time

ROOT = os.path.expanduser("~/workspace/goals/mac-proxy-launcher/baize-launcher/src-tauri")
E2E = os.path.expanduser("~/.cache/baize-launcher-e2e")
# 每遍开局先清库（含 keychain-dev.json 与 logs/），保证每遍都是全新状态
#（旧版第 7 步会沉淀用户模板，模板已整个去掉后这一步只是常规的防脏库）。
shutil.rmtree(E2E, ignore_errors=True)
os.makedirs(E2E, exist_ok=True)
BIN = os.path.expanduser("~/.cache/baize-launcher-target/debug/baize-launcher")
FIX = os.path.join(ROOT, "tests/fixtures/Applications")
# e2e 夹具密码：每次随机生成（或由 BAIZE_E2E_PASSWORD 传入），
# 绝不在仓库里写死字面量；只进 keychain-dev.json（DEV-ONLY，打包排除）
# 与子进程 env（百分号编码形态），不进 launcher.db 与 logs/。
TEST_PW = os.environ.get("BAIZE_E2E_PASSWORD") or ("e2e-" + secrets.token_hex(8))
env = dict(os.environ, BAIZE_LAUNCHER_DB_PATH=os.path.join(E2E, "launcher.db"),
           BAIZE_LAUNCHER_SCAN_DIRS=FIX)

fails = []
def check(name, cond, extra=""):
    print(("PASS " if cond else "FAIL ") + name + (f" :: {extra}" if extra and not cond else ""))
    if not cond:
        fails.append(name)

def run(*a, extra_env=None):
    e = dict(env, **(extra_env or {}))
    r = subprocess.run([BIN, *a], capture_output=True, text=True, env=e, timeout=60)
    return r

def runj(*a, **kw):
    r = run(*a, **kw)
    if r.returncode != 0:
        raise RuntimeError(f"{a} failed rc={r.returncode}: {r.stdout} {r.stderr}")
    return json.loads(r.stdout) if r.stdout.strip().startswith(("{", "[")) else r.stdout

# --- 假代理：一个端口同时会两种协议，按首字节分流 ---
# 首字节 0x05 → SOCKS5（无认证问候回 [5,0]，CONNECT 回 REP=0）；
# 否则按 HTTP CONNECT 处理（读到空行回 200）。TCP 直连进来不发数据
# 时 recv 到 EOF 即关。test-profile（真握手）与 probe 阶段 A 都走它。
listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
listener.bind(("127.0.0.1", 0))
PROXY_PORT = listener.getsockname()[1]
listener.listen(8)
stop = threading.Event()
def handle_conn(c):
    try:
        c.settimeout(2)
        first = c.recv(1)
        if not first:
            return
        if first == b"\x05":
            n = c.recv(1)
            if not n:
                return
            methods = b""
            while len(methods) < n[0]:
                chunk = c.recv(n[0] - len(methods))
                if not chunk:
                    return
                methods += chunk
            c.sendall(b"\x05\x00")
            head = b""
            while len(head) < 4:
                chunk = c.recv(4 - len(head))
                if not chunk:
                    return
                head += chunk
            atyp = head[3]
            if atyp == 1:
                rest = 6
            elif atyp == 3:
                l = c.recv(1)
                if not l:
                    return
                rest = l[0] + 2
            elif atyp == 4:
                rest = 18
            else:
                return
            got = b""
            while len(got) < rest:
                chunk = c.recv(rest - len(got))
                if not chunk:
                    return
                got += chunk
            c.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        else:
            buf = first
            while b"\r\n\r\n" not in buf:
                chunk = c.recv(1024)
                if not chunk:
                    break
                buf += chunk
            c.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
    except OSError:
        pass
    finally:
        try:
            c.close()
        except OSError:
            pass
def serve():
    listener.settimeout(0.5)
    while not stop.is_set():
        try:
            c, _ = listener.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        threading.Thread(target=handle_conn, args=(c,), daemon=True).start()
threading.Thread(target=serve, daemon=True).start()

# 1. 扫描 + 添加 3 个假应用（scan 输出为文本行，按行解析）
r = run("scan")
apps = []
for line in r.stdout.splitlines():
    if line.startswith("- "):
        # "- FakeElectron [com.example.fakeelectron] /path v1.0.0 | 框架推测：electron（…）"
        bid = line.split("[", 1)[1].split("]", 1)[0]
        fw = line.split("框架推测：", 1)[1].split("（", 1)[0]
        apps.append({"bundle_id": bid, "detected_framework": fw})
check("scan 列出 3 个假应用", len(apps) == 3, f"got {len(apps)}: {r.stdout[:300]}")
fw = {a["bundle_id"]: a["detected_framework"] for a in apps}
check("Electron 识别", fw.get("com.example.fakeelectron") == "electron", str(fw))
check("Java 识别", fw.get("com.example.fakejava") == "java", str(fw))
check("原生识别", fw.get("com.example.fakenative") == "native", str(fw))
for name in ["FakeElectron.app", "FakeJava.app", "Utilities/FakeNative.app"]:
    runj("add-app", os.path.join(FIX, name))
listed = runj("list-apps")
check("添加后列表 3 个", len(listed) == 3, f"got {len(listed)}")
by_bid = {a["bundle_id"]: a for a in listed}
electron = by_bid["com.example.fakeelectron"]
native = by_bid["com.example.fakenative"]
java = by_bid["com.example.fakejava"]
# 框架识别只当展示信息用：原生应用的 detection_evidence 里写“推测”。
check("原生 detection_evidence 含“推测”", "推测" in (native.get("detection_evidence") or ""), str(native.get("detection_evidence")))

# 1b. 二进制 Info.plist（如 Muse.app，file 认出 Apple binary property list）：
# 不给 plutil 时加不上（旧行为）；BAIZE_LAUNCHER_PLUTIL 指向测试替身
# 脚本（tests/fixtures/fake-plutil.sh）就能成功入库。
BINAPP = os.path.join(ROOT, "tests/fixtures/BinTest.app")
FAKE_PLUTIL = os.path.join(ROOT, "tests/fixtures/fake-plutil.sh")
r_bin = run("add-app", BINAPP)
check("无 plutil 时二进制 plist 加不上（旧行为）", r_bin.returncode != 0, r_bin.stdout + r_bin.stderr)
bin_app = runj("add-app", BINAPP, extra_env={"BAIZE_LAUNCHER_PLUTIL": FAKE_PLUTIL})
check("假 plutil 下二进制 plist 加成功", bin_app["bundle_id"] == "com.example.bintest", str(bin_app))
check("二进制夹具显示名与版本", bin_app["display_name"] == "BinTest", str(bin_app))

# 2. 建档案：http（带认证）+ socks5
http_p = runj("create-profile", "--name", "本机 Clash", "--protocol", "http",
              "--host", "127.0.0.1", "--port", str(PROXY_PORT),
              "--username", "bob", "--password", TEST_PW)
check("http 档案 has_password", http_p["has_password"] is True)
socks_p = runj("create-profile", "--name", "本机 Socks", "--protocol", "socks5",
               "--host", "127.0.0.1", "--port", "1080")
check("socks5 档案无密码", socks_p["has_password"] is False)

# 2b. 代理测试（test-profile）：http 与 socks5 档都做真握手，不是只测 TCP
http_test = runj("test-profile", http_p["id"])
check("test-profile http 真 CONNECT 通过",
      http_test["reachable"] is True and http_test["connect_verified"] is True, str(http_test))
socks_fake = runj("create-profile", "--name", "本机 Socks 真", "--protocol", "socks5",
                  "--host", "127.0.0.1", "--port", str(PROXY_PORT))
socks_test = runj("test-profile", socks_fake["id"])
check("test-profile socks5 真握手通过",
      socks_test["reachable"] is True and socks_test["connect_verified"] is True, str(socks_test))
listed_p = runj("list-profiles")
by_pid = {p["id"]: p for p in listed_p}
check("上次测试结果写回档案行",
      by_pid[http_p["id"]].get("last_test_status") == "passed"
      and by_pid[socks_fake["id"]].get("last_test_status") == "passed",
      str([(p["id"], p.get("last_test_status")) for p in listed_p]))
dead_listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
dead_listener.bind(("127.0.0.1", 0))
dead_port = dead_listener.getsockname()[1]
dead_listener.close()
dead_p = runj("create-profile", "--name", "死端口", "--protocol", "socks5",
              "--host", "127.0.0.1", "--port", str(dead_port))
dead_test = runj("test-profile", dead_p["id"])
check("test-profile 死端口失败", dead_test["reachable"] is False, str(dead_test))

# 3. 绑定 + 翻译预览
# 3a. socks5 先绑到 Electron 应用上：
runj("save-config", electron["id"], "--profile-id", socks_p["id"])
cfg_s = runj("get-config", electron["id"])
envmap_s = dict(cfg_s["preview_env"])
check("V7 socks5 env all_proxy=socks5h", envmap_s.get("all_proxy") == "socks5h://127.0.0.1:1080", str(envmap_s))
# 2026-11-25 改：socks5 六个变量全写 socks5h://（旧断言“不写 http_proxy”已作废，
# Antigravity 的 Code Assist 后端只认 http_proxy/https_proxy）。
check("V7 socks5 六个变量全写 socks5h",
      all(envmap_s.get(k) == "socks5h://127.0.0.1:1080" for k in ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY")), str(envmap_s))
check("V7 socks5 也写 NO_PROXY",
      envmap_s.get("NO_PROXY") == "localhost,127.0.0.1,::1" and envmap_s.get("no_proxy") == "localhost,127.0.0.1,::1", str(envmap_s))
# 2026-11-25 改：高级里“添加 --proxy-server 参数”默认勾选，按档案自动生成
#（socks5 档一律 socks5://，env 里仍是 socks5h://）。
check("开关默认开", cfg_s["add_proxy_server"] is True, str(cfg_s.get("add_proxy_server")))
check("默认勾选时 args 里有自动生成的 --proxy-server",
      cfg_s["preview_args"] == ["--proxy-server=socks5://127.0.0.1:1080"], str(cfg_s["preview_args"]))
# 开关关掉后 args 为空（只剩自定义参数，此时自定义参数为空）。
runj("save-config", electron["id"], "--profile-id", socks_p["id"], "--no-proxy-server")
cfg_off = runj("get-config", electron["id"])
check("开关关掉后 args 为空",
      cfg_off["preview_args"] == [] and cfg_off["add_proxy_server"] is False, str(cfg_off["preview_args"]))
# 再打开，恢复默认状态。
runj("save-config", electron["id"], "--profile-id", socks_p["id"], "--proxy-server")
cfg_on = runj("get-config", electron["id"])
check("开关再打开后 --proxy-server 回来",
      cfg_on["preview_args"] == ["--proxy-server=socks5://127.0.0.1:1080"], str(cfg_on["preview_args"]))
# 3b. 再绑回 http 档案（带认证），验 http 翻译与脱敏：
runj("save-config", electron["id"], "--profile-id", http_p["id"], "--no-proxy-server")
cfg = runj("get-config", electron["id"])
envmap = dict(cfg["preview_env"])
check("http env http_proxy", envmap.get("http_proxy") == f"http://127.0.0.1:{PROXY_PORT}", str(envmap))
check("http env 大小写两套", envmap.get("HTTP_PROXY") == envmap.get("http_proxy"))
check("预览脱敏无密码", TEST_PW not in json.dumps(cfg), "预览含密码明文！")
# 手填自定义参数原样透传（开关已在上面关掉，否则预览里会多一行自动生成的
# --proxy-server；直接写库模拟用户在高级里手填 --proxy-server 与
# --disable-gpu；协议须与档案一致）。
import sqlite3
want_args = [f"--proxy-server=http://127.0.0.1:{PROXY_PORT}", "--disable-gpu"]
db = sqlite3.connect(os.path.join(E2E, "launcher.db"))
db.execute("UPDATE app_configs SET custom_args=? WHERE app_id=?",
           (json.dumps(want_args), electron["id"]))
db.commit(); db.close()
cfg_args = runj("get-config", electron["id"])
check("手填自定义参数原样透传", cfg_args["preview_args"] == want_args, str(cfg_args["preview_args"]))
# 复位 custom_args 并把开关打开，后面启动/测通用默认配置。
db = sqlite3.connect(os.path.join(E2E, "launcher.db"))
db.execute("UPDATE app_configs SET custom_args='[]' WHERE app_id=?", (electron["id"],))
db.commit(); db.close()
runj("save-config", electron["id"], "--profile-id", http_p["id"], "--proxy-server")

runj("save-config", native["id"], "--profile-id", socks_p["id"])
cfg2 = runj("get-config", native["id"])
envmap2 = dict(cfg2["preview_env"])
check("原生应用 socks5 env 也是 all_proxy", envmap2.get("all_proxy") == "socks5h://127.0.0.1:1080", str(envmap2))

# 4. 直启 env 透传（假可执行文件把 env 写文件）
env_out = os.path.join(E2E, "electron-env.txt")
if os.path.exists(env_out):
    os.remove(env_out)
launch = runj("launch", electron["id"], extra_env={"FAKE_ENV_OUT": env_out})
check("启动 started", launch["status"] == "started", str(launch))
pid1 = launch["pid"]
deadline = time.time() + 5
while not os.path.exists(env_out) and time.time() < deadline:
    time.sleep(0.1)
content = open(env_out).read() if os.path.exists(env_out) else ""
# 随机密码只含 unreserved 字符（e2e- + hex），百分号编码后形态不变。
check("子进程 env 见到 http_proxy（带认证形态）",
      f"http_proxy=http://bob:{TEST_PW}@127.0.0.1:{PROXY_PORT}" in content, content[:200])
check("子进程 env 见到认证", f"http_proxy=http://bob:{TEST_PW}@127.0.0.1:" in content, content[:300])

# 5. 已运行再启动：先 needs_confirm，不产生新进程与成功日志
logs_before = runj("logs", "--app-id", electron["id"])
succ_before = sum(1 for l in logs_before if l["result"] == "success")
again = runj("launch", electron["id"])
check("已运行点启动返回 needs_confirm", again["status"] == "needs_confirm", str(again))
check("needs_confirm 无 pid", again.get("pid") is None)
logs_after = runj("logs", "--app-id", electron["id"])
check("取消不新增成功日志",
      sum(1 for l in logs_after if l["result"] == "success") == succ_before)

# 6. 退出并重新启动：旧 pid 死、新 pid 起
relaunch = runj("launch", electron["id"], "--restart")
check("重启 started", relaunch["status"] == "started", str(relaunch))
check("重启换了 pid", relaunch["pid"] != pid1, f"{pid1} -> {relaunch['pid']}")
time.sleep(0.5)
check("旧 pid 已死", os.path.exists(f"/proc/{pid1}") is False or
      open(f"/proc/{pid1}/stat").read().rsplit(")", 1)[1].split()[0] == "Z")

# 7. 测通（阶段 A 本地监听器 + 阶段 B env 探针）→ 结果写回配置
probe = runj("probe", electron["id"])
check("测通 passed", probe["status"] == "passed", str(probe))
check("阶段 A TCP ok", probe["stage_a_tcp_ok"] is True)
check("阶段 B ok", probe["stage_b_ok"] is True)
cfg3 = runj("get-config", electron["id"])
check("测通结果写回配置", cfg3["last_probe_status"] == "passed" and cfg3["last_probe_detail"] is not None, str(cfg3["last_probe_status"]))
check("测通时开关开，预览 args 里仍有自动生成的 --proxy-server",
      cfg3["preview_args"] == [f"--proxy-server=http://127.0.0.1:{PROXY_PORT}"], str(cfg3["preview_args"]))

# 8. 收尾：退出 electron，删 socks 档案被引用拒绝，解绑后可删
print(run("quit", electron["id"]).stdout.strip())
r = run("delete-profile", socks_p["id"])
check("被引用档案删除被拒", r.returncode != 0 and "先解绑" in (r.stdout + r.stderr), r.stdout + r.stderr)
runj("save-config", native["id"], "--profile-id", "")
runj("delete-profile", socks_p["id"])
check("解绑后删除成功", True)

# 9. 秘密检查：只扫 launcher.db 与 logs/（V6 的范围）。
# 除外：keychain-dev.json（DEV-ONLY 秘密文件，打包排除）与
# electron-env.txt（假应用的 env 探针产物——应用本来就该拿到凭证，
# 它是“凭证进了子进程环境”的证据，不是泄漏）。
leaks = []
for root, _, files in os.walk(E2E):
    for f in files:
        if f in ("keychain-dev.json", "electron-env.txt", "dbg-env.txt"):
            continue
        p = os.path.join(root, f)
        try:
            data = open(p, "rb").read()
        except OSError:
            continue
        if TEST_PW.encode() in data:
            leaks.append(p)
check("DB 与日志无测试密码明文", not leaks, str(leaks))

print()
print("FAILURES:", fails if fails else "无")
sys.exit(1 if fails else 0)
