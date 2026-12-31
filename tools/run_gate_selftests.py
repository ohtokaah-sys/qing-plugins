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
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_TOOLS_DIR = os.path.join(ROOT, "tools")
if _TOOLS_DIR not in sys.path:
    sys.path.append(_TOOLS_DIR)
from gate.proc import run_with_group_kill  # noqa: E402  # reason: sys.path 在 ROOT 确定后才追加 tools/
from gate.timeouts import GATE_SELFTEST_MODULE_TIMEOUT_S  # noqa: E402  # reason: 预算单源（timeouts.py）
DEFAULT_TIMEOUT = GATE_SELFTEST_MODULE_TIMEOUT_S   # R15-B6：每模块预算来自 timeouts.py 单源（原独立字面量 300）
# 结构化标记：整行以独立 UNVERIFIED(name-key) 开头（可跟冒号/空白/行尾）；不从自由文本任意位置猜
_RE_KEY_MARKER = re.compile(r"^UNVERIFIED\(name-key\)(?:[:：\s]|$)")
# R15-B11：仓库级夹具缺失（第三方仓库无 .github/workflows 等）→ 结构化 unverified，不装红不装绿
_RE_FIXTURE_MARKER = re.compile(r"^UNVERIFIED\(fixture-missing\)(?:[:：\s]|$)")
# 真实失败行：行首 FAIL（FAIL / FAIL: / FAIL| / FAIL 空格 等）；任何一条都不得归 unverified
_RE_FAIL_LINE = re.compile(r"^FAIL(?:[:\s|]|$)")


def _mods(only=None):
    paths = sorted(glob.glob(os.path.join(ROOT, "tools", "gate", "*_selftest.py")))
    names = [os.path.basename(p)[:-3] for p in paths]
    # R14-B1 2-F-05：聚合入口 selftest.py 不匹配 *_selftest.py 命名 → 显式纳入（total 50→51）
    agg = os.path.join(ROOT, "tools", "gate", "selftest.py")
    if os.path.isfile(agg) and "selftest" not in names:
        names.append("selftest")
        names.sort()
    # 迭代16-S2：--only 传了（含空列表）就严格过滤；空选择由 main 显式报错，不得假绿
    if only is not None:
        names = [n for n in names if n in set(only)]
    return names


def _lines(out):
    return [line.strip() for line in (out or "").splitlines()]


def _has_explicit_key_marker(out):
    """仅认行首独立 UNVERIFIED(name-key) 结构化标记行。"""
    return any(_RE_KEY_MARKER.match(line) for line in _lines(out))


def _has_fixture_marker(out):
    """行首独立 UNVERIFIED(fixture-missing) 结构化标记行。"""
    return any(_RE_FIXTURE_MARKER.match(line) for line in _lines(out))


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
    if _has_fixture_marker(out):
        return "unverified(fixture-missing)"
    if not key_set and _has_explicit_key_marker(out):
        return "unverified(name-key)"
    return "fail"


# 迭代16-B3：ci_entry --profile 注入的 GATE_POLICY_OVERRIDE 经 gate_selftests runner 下传后，
# 会污染「自己造 fixture 仓 + cwd=fixture」的 selftest（override 只对 cwd==repo_root 的默认
# policy 生效，夹具仓恰命中）：t13b3_yaml_only_selftest 的 YAML-only/坏 YAML/缺 policy 断言
# 全被换成主仓合并 policy（18/27 fail）。runner 默认给每个 selftest 子进程清掉该 env；
# 确需 ambient override 的模块在 PROFILE_OVERRIDE_OPT_IN 显式登记（模块名，无 .py）。
_PROFILE_OVERRIDE_ENV = "GATE_POLICY_OVERRIDE"
PROFILE_OVERRIDE_OPT_IN = ()


def _child_env(mod_name):
    env = dict(os.environ)
    if mod_name not in PROFILE_OVERRIDE_OPT_IN:
        env.pop(_PROFILE_OVERRIDE_ENV, None)
    return env


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help="每模块超时秒（默认 %d）" % DEFAULT_TIMEOUT)
    ap.add_argument("--only", nargs="*", default=None)
    args = ap.parse_args(argv)
    key_set = bool(os.environ.get("GATE_NAME_ALIAS_KEY", ""))
    mods = _mods(args.only)
    if args.only is not None and not mods:
        # 迭代16-S2：空选择不是 0 模块全绿——显式 error（rc=2 三态里属「无法核」）
        print("ERROR --only 未命中任何 selftest 模块：%r" % (args.only,))
        return 2
    t0 = time.time()
    counts = {"pass": 0, "fail": 0, "unverified": 0, "timeout": 0,
              "unverified_name_key": 0, "unverified_fixture_missing": 0}
    bad = []
    for m in mods:
        # R14-B1 2-F-06/7-N02：统一进程组回收（超时/失败/正常退出都不留 PPID=1 孙进程），并记录真实 rc
        try:
            res = run_with_group_kill([sys.executable, "-B", "-m", "tools.gate." + m], ROOT,
                                      _child_env(m), args.timeout)
            if res["timed_out"]:
                st, rc_s, tail = "timeout", "timeout", ["timeout>%ds" % args.timeout]
            elif res["spawn_error"]:
                st, rc_s, tail = "fail", "none", ["spawn error: %s" % res["spawn_error"]]
            else:
                rc = res["rc"]
                out = (res["out"] or "") + (res["err"] or "")
                st = _classify(rc, out, key_set)
                rc_s = str(rc)
                tail = out.strip().splitlines()[-1:] or [""]
        except Exception as exc:
            st, rc_s, tail = "fail", "none", ["exception: %r" % (exc,)]
        counts["unverified" if st.startswith("unverified") else st] += 1
        if st == "unverified(name-key)":
            counts["unverified_name_key"] += 1
        elif st == "unverified(fixture-missing)":
            counts["unverified_fixture_missing"] += 1
        print("%-28s %s rc=%s %s" % (m, st, rc_s, tail[0][-160:]))
        if st in ("fail", "timeout"):
            bad.append(m)
    el = time.time() - t0
    total = counts["pass"] + counts["fail"] + counts["unverified"] + counts["timeout"]
    # 迭代16-S2：原字段位置不动，末尾追加结构化分类计数（fixture-missing 不得再被 name-key 吞并）
    print("SUMMARY selftests total=%d pass=%d fail=%d unverified=%d timeout=%d elapsed=%.1fs key=%s"
          " unverified_name_key=%d unverified_fixture_missing=%d"
          % (total, counts["pass"], counts["fail"], counts["unverified"],
             counts["timeout"], el, "set" if key_set else "unset",
             counts["unverified_name_key"], counts["unverified_fixture_missing"]))
    if bad:
        return 1
    return 2 if counts["unverified"] else 0


if __name__ == "__main__":
    sys.exit(main())
