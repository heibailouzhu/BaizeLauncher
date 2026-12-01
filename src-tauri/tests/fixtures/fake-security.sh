#!/bin/sh
# 测试替身 security：只实现 add/find/delete-generic-password 这一路。
# 状态存在 FAKE_SECURITY_DB 指向的 JSON 文件里（键为 service + 换行 + account）。
# find/delete 找不到条目时按真 security 退出 44 并往 stderr 写 could not be found。
exec python3 - "$@" <<'PYEOF'
import json, os, sys

db_path = os.environ.get("FAKE_SECURITY_DB", "")

def load():
    try:
        with open(db_path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}

def save(db):
    with open(db_path, "w", encoding="utf-8") as f:
        json.dump(db, f)

args = sys.argv[1:]
cmd = args[0] if args else ""
opts = {}
i = 1
while i < len(args):
    if args[i] in ("-a", "-s", "-w") and i + 1 < len(args):
        opts[args[i]] = args[i + 1]
        i += 2
    else:
        i += 1
key = opts.get("-s", "") + "\n" + opts.get("-a", "")
db = load()
if cmd == "add-generic-password":
    db[key] = opts.get("-w", "")
    save(db)
    sys.exit(0)
elif cmd == "find-generic-password":
    if key in db:
        sys.stdout.write(db[key] + "\n")
        sys.exit(0)
    sys.stderr.write("security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain.\n")
    sys.exit(44)
elif cmd == "delete-generic-password":
    if key in db:
        del db[key]
        save(db)
        sys.exit(0)
    sys.stderr.write("security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain.\n")
    sys.exit(44)
else:
    sys.stderr.write("fake-security: unknown command %s\n" % cmd)
    sys.exit(1)
PYEOF
