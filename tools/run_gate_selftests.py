#!/usr/bin/env python3
"""run_gate_selftests.py — T12-3 A：串行跑 tools/gate/*_selftest.py（每模块超时预算）。

用法：python3 tools/run_gate_selftests.py [--timeout SEC] [--only NAME...]
汇总：SUMMARY selftests total=N pass=P fail=F unverified=U timeout=T elapsed=SEC
退出码：1=有 fail 或 timeout；2=无 fail 但有 unverified（无 key 时 name-key）；0=全 pass。
无 key 语义（T12-3 B）：模块 rc!=0 且未设 GATE_NAME_ALIAS_KEY、输出含 name-key/GATE_NAME_ALIAS_KEY
→ 记 unverified(name-key)（不掩盖其它失败：有 fail 仍 rc=1）。
"""
import argparse
import glob
import os
import re
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_TIMEOUT = 300   # 本机实测 t2/t4c1/t4dfix4a >150s；300s/模块预算
# 结构化标记：整行以独立 UNVERIFIED(name-key) 开头（可跟冒号/空白/行尾）；不从自由文本任意位置猜
_RE_KEY_MARKER = re.compile(r"^UNVERIFIED\(name-key\)(?:[:：\s]|$)")
# 真实失败行：行首 FAIL（FAIL / FAIL: / FAIL| / FAIL 空格 等）；任何一条都不得归 unverified
_RE_FAIL_LINE = re.compile(r"^FAIL(?:[:\s|]|$)")


def _mods(only=None):
    paths = sorted(glob.glob(os.path.join(ROOT, "tools", "gate", "*_selftest.py")))
    names = [os.path.basename(p)[:-3] for p in paths]
    if only:
        names = [n for n in names if n in set(only)]
    return names


def _lines(out):
    return [line.strip() for line in (out or "").splitlines()]


def _has_explicit_key_marker(out):
    """仅认行首独立 UNVERIFIED(name-key) 结构化标记行。"""
    return any(_RE_KEY_MARKER.match(line) for line in _lines(out))


def _has_fail_marker(out):
    """任何行首 FAIL 行 = 真实失败信号。"""
    return any(_RE_FAIL_LINE.match(line) for line in _lines(out))


def _classify(rc, out, key_set):
    # 真实 FAIL 行/非零退出/timeout/异常永远 fail；rc=1 无论输出什么都不算 unverified
    if _has_fail_marker(out):
        return "fail"
    if rc == 0:
        return "pass"
    if rc == 1:
        return "fail"
    if not key_set and _has_explicit_key_marker(out):
        return "unverified(name-key)"
    return "fail"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help="每模块超时秒（默认 %d）" % DEFAULT_TIMEOUT)
    ap.add_argument("--only", nargs="*", default=None)
    args = ap.parse_args(argv)
    key_set = bool(os.environ.get("GATE_NAME_ALIAS_KEY", ""))
    t0 = time.time()
    counts = {"pass": 0, "fail": 0, "unverified": 0, "timeout": 0}
    bad = []
    for m in _mods(args.only):
        try:
            p = subprocess.run([sys.executable, "-B", "-m", "tools.gate." + m], cwd=ROOT,
                               capture_output=True, text=True, timeout=args.timeout)
            st = _classify(p.returncode, (p.stdout or "") + (p.stderr or ""), key_set)
            tail = (p.stdout or p.stderr or "").strip().splitlines()[-1:] or [""]
        except subprocess.TimeoutExpired:
            st, tail = "timeout", ["timeout>%ds" % args.timeout]
        except Exception as exc:
            st, tail = "fail", ["exception: %r" % (exc,)]
        counts["unverified" if st.startswith("unverified") else st] += 1
        print("%-28s %s rc=%s %s" % (m, st, "?" if st == "timeout" else "", tail[0][-160:]))
        if st in ("fail", "timeout"):
            bad.append(m)
    el = time.time() - t0
    print("SUMMARY selftests total=%d pass=%d fail=%d unverified=%d timeout=%d elapsed=%.1fs key=%s"
          % (sum(counts.values()), counts["pass"], counts["fail"], counts["unverified"],
             counts["timeout"], el, "set" if key_set else "unset"))
    if bad:
        return 1
    return 2 if counts["unverified"] else 0


if __name__ == "__main__":
    sys.exit(main())
