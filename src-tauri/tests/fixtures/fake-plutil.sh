#!/bin/sh
# 测试替身 plutil：只实现 `plutil -convert xml1 -o - <path>` 这一路。
# 最后一个参数是 plist 路径，用 python3 plistlib 转 XML 打到 stdout。
exec python3 -c "import plistlib,sys; d=plistlib.load(open(sys.argv[-1],'rb')); plistlib.dump(d, sys.stdout.buffer)" "$@"
