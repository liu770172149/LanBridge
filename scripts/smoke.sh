#!/bin/sh
# 冒烟测试：init 出邀请串 → join 到另一份配置 → 比对两边身份是否一致。
#
# 只验证「两台机器能配成一对」这件事，不碰网卡 —— 建 TUN 需要 root，
# CI 里没有，而有管理员权限的那台机器上装完就该直接能用，不需要再跑一遍。
#
# 用法： ./scripts/smoke.sh /path/to/lanbridge-binary

set -eu

BIN=${1:-./lanbridge}
# 只检查文件存在，不用 -x：Windows 上可执行位不由 chmod 体现，
# 在 Git Bash 里用 -x 判断会把一个能正常运行的 .exe 判成不可执行。
if [ ! -f "$BIN" ]; then
    echo "找不到可执行文件：$BIN" >&2
    exit 1
fi

# 不用 mktemp：某些环境（带透明加密/沙箱的 Windows）里 %TEMP% 对进程是拒写的，
# 建在仓库内的临时目录反而稳定，且不受路径长度上限影响。
TMP=${SMOKE_TMP:-$(pwd)/.smoke-tmp}
rm -rf "$TMP"
mkdir -p "$TMP"
trap 'rm -rf "$TMP"' EXIT

echo "── 1. 主控端初始化 ──"
OUT=$("$BIN" init --role hub --routes 192.168.41.0/24 --config "$TMP/hub.json")
echo "$OUT"

TOKEN=$(echo "$OUT" | grep -oE 'lb1_[A-Za-z0-9_-]+' | head -n1)
if [ -z "$TOKEN" ]; then
    echo "失败：输出里没有邀请串" >&2
    exit 1
fi
echo "邀请串长度：${#TOKEN}"

echo "── 2. 接入端 join ──"
"$BIN" join "$TOKEN" --config "$TMP/spoke.json"

echo "── 3. 比对两侧身份 ──"
"$BIN" status --config "$TMP/hub.json"   > "$TMP/a.json"
"$BIN" status --config "$TMP/spoke.json" > "$TMP/b.json"

# 找一个真能跑的 Python。Windows 上 `python3` 常是应用商店的占位程序：
# 它在 PATH 里、能执行、但只会弹商店并返回非零，用它做断言会静默失败。
PY=
for cand in python3 python; do
    if command -v "$cand" >/dev/null 2>&1 && "$cand" -c 'import sys' >/dev/null 2>&1; then
        PY=$cand
        break
    fi
done

if [ -z "$PY" ]; then
    echo "跳过断言：没找到可用的 Python（CI 上一定有，本地测试可忽略）" >&2
else
    "$PY" - "$TMP/a.json" "$TMP/b.json" <<'PY'
import json, sys

a = json.load(open(sys.argv[1], encoding='utf-8'))
b = json.load(open(sys.argv[2], encoding='utf-8'))

assert a['role'] == 'hub', a['role']
assert b['role'] == 'spoke', b['role']
assert a['secret'] == b['secret'], '密钥不一致'
assert a['session'] == b['session'], '会话标识不一致'
assert a['listen_port'] == b['listen_port'], '信令端口不一致'
assert a['vif_addr'] == '10.66.0.1/24', a['vif_addr']
assert b['vif_addr'] == '10.66.0.2/24', b['vif_addr']
assert b['route_cidrs'] == ['192.168.41.0/24'], b['route_cidrs']
assert b['hub_url'].startswith('http://'), b['hub_url']

print('主控端 %s / 接入端 %s' % (a['vif_addr'], b['vif_addr']))
print('桥接网段 %s' % ', '.join(b['route_cidrs']))
print('邀请串往返一致')
PY
fi

echo "── 4. status 拒绝不存在的配置 ──"
if "$BIN" status --config "$TMP/nope.json" >/dev/null 2>&1; then
    echo "失败：不存在的配置应当报错" >&2
    exit 1
fi

echo '冒烟测试通过'
