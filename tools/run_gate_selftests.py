#!/usr/bin/env python3
"""run_gate_selftests.py — T12-3 A：串行跑 tools/gate/*_selftest.py（每模块超时预算）。

用法：python3 tools/run_gate_selftests.py [--timeout SEC] [--only NAME...]
汇总：SUMMARY selftests total=N pass=P fail=F unverified=U timeout=T elapsed=SEC
退出码：1=有 fail 或 timeout；2=无 fail 但有 unverified；0=全 pass。
无 key 语义（T12-3 B）：模块 rc=2 且未设 GATE_NAME_ALIAS_KEY、输出含行首
UNVERIFIED(name-key) → 记 unverified(name-key)（有 fail 仍 rc=1）。

迭代19-R19-B3 / F18-01：权威结果契约（不再只看子进程 rc==0）
- 每个模块经 tools/gate/_selftest_entry.py 子进程跑，必须输出结构化结果行：
  GATE_SELFTEST_RESULT {schema,module,source_sha256,total,pass,fail,unverified,status,reason,rc,complete,digest}
  该行由入口按模块真实判定行统计并签名（digest 可复算）。
  rc==0 但零输出 / 无结果行 / 缺字段 / cases=0 / digest 不符 / 计数不自洽 → fail，不得 PASS。
- 模块集合与源码身份由 tools/gate/selftest_identity.json 绑定；该文件 sha256 写死在
  本文件 _IDENTITY_FILE_SHA256（runner 自身摘要由 expected_ci_snapshot 的 ci_plan 绑定——
  改 selftest 源码或改身份清单 = 控制面动作，候选只自报结果行不足以放行）。
- 单元夹具模式（ROOT 被 monkeypatch 成临时目录，!= 本 runner 所在仓库根）不做身份清单绑定，
  但仍要求结构化结果。
"""
import argparse
import glob
import hashlib
import json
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
from gate.step_result import emit_step_result  # noqa: E402

DEFAULT_TIMEOUT = GATE_SELFTEST_MODULE_TIMEOUT_S   # R15-B6：每模块预算来自 timeouts.py 单源（原独立字面量 300）

_RE_KEY_MARKER = re.compile(r"^UNVERIFIED\(name-key\)(?:[:：\s]|$)")
_RE_FIXTURE_MARKER = re.compile(r"^UNVERIFIED\(fixture-missing\)(?:[:：\s]|$)")

_RE_FAIL_LINE = re.compile(r"^FAIL(?:[:\s|]|$)")

# 权威结果契约（迭代19-R19-B3）
_RESULT_PREFIX = "GATE_SELFTEST_RESULT "
_RESULT_SCHEMA = "gate-selftest-result-1"
_RESULT_FIELDS = ("schema", "module", "source_sha256", "total", "pass", "fail",
                  "unverified", "status", "reason", "rc", "complete", "digest")
_IDENTITY_REL = os.path.join("tools", "gate", "selftest_identity.json")
# 基控制面绑定：identity 清单文件（54 个 selftest 模块名 → 源码 sha256）的 sha256 写死在这里。
# 改清单必须同时改本常量（runner 摘要由 expected_ci_snapshot ci_plan 绑定，须过 base ledger）。
_IDENTITY_FILE_SHA256 = "118c4e823b870e011338ccf936ff9e22b5b88408fdbd8c8107f39081b2a25cef"
_ENTRY_SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "gate", "_selftest_entry.py")
# 结果契约入口与步骤结果发射器的源码摘要同样写死（防候选改入口/发射器伪造结果行）
_ENTRY_SCRIPT_SHA256 = "0718432ac4a849e48ee8d8efe02dccbc577ed7480fddceeba98fde1660b47910"
_STEP_RESULT_SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "gate", "step_result.py")
_STEP_RESULT_SHA256 = "ead833d7dc616e48aec7d81615625f3b09f3181923d0d9a1540cd558c93ccf74"


def _mods(only=None, identity=None):
    if identity is not None:
        # 基控制面绑定集合：名单来自 identity 清单（缺文件/多文件都不算通过）
        names = sorted(identity.keys())
    else:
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
    """旧分类器（兼容单元测试直接引用）；main 走 _verdict_from_result。"""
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


def _identity_enforced():
    """真实仓库根运行 → 启用基控制面身份绑定；单元夹具（ROOT 被换到 tmp）→ 不启用。"""
    return os.path.abspath(ROOT) == os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _load_identity():
    path = os.path.join(ROOT, _IDENTITY_REL)
    if not os.path.isfile(path):
        return None, "identity manifest missing: %s" % _IDENTITY_REL
    with open(path, "rb") as f:
        raw = f.read()
    got = hashlib.sha256(raw).hexdigest()
    if got != _IDENTITY_FILE_SHA256:
        return None, ("identity manifest sha256 mismatch (expect %s..., got %s...)"
                      % (_IDENTITY_FILE_SHA256[:12], got[:12]))
    try:
        doc = json.loads(raw.decode("utf-8"))
    except ValueError as exc:
        return None, "identity manifest unparsable: %r" % (exc,)
    mods = doc.get("modules") if isinstance(doc, dict) else None
    if not isinstance(mods, dict) or not mods:
        return None, "identity manifest has empty/invalid modules"
    clean = {}
    for name, digest in mods.items():
        if isinstance(name, str) and isinstance(digest, str) and len(digest) == 64:
            clean[name] = digest
    if len(clean) != len(mods):
        return None, "identity manifest contains malformed entries"
    return clean, ""


def _file_sha256(path):
    if not os.path.isfile(path):
        return ""
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def _parse_result(out):
    lines = [ln.strip() for ln in (out or "").splitlines()
             if ln.strip().startswith(_RESULT_PREFIX)]
    if not lines:
        return None, "no-structured-result"
    if len(lines) > 1:
        return None, "duplicate-structured-result(%d)" % len(lines)
    try:
        payload = json.loads(lines[0][len(_RESULT_PREFIX):])
    except ValueError as exc:
        return None, "unparsable-structured-result:%r" % (exc,)
    if not isinstance(payload, dict):
        return None, "structured-result-not-object"
    missing = [k for k in _RESULT_FIELDS if k not in payload]
    if missing:
        return None, "structured-result-missing-fields:%s" % ",".join(missing)
    if payload.get("schema") != _RESULT_SCHEMA:
        return None, "structured-result-schema-mismatch"
    if payload.get("complete") is not True:
        return None, "structured-result-not-complete"
    for k in ("total", "pass", "fail", "unverified", "rc"):
        v = payload.get(k)
        if isinstance(v, bool) or not isinstance(v, int) or v < 0:
            return None, "structured-result-bad-int:%s" % k
    if payload["pass"] + payload["fail"] + payload["unverified"] != payload["total"]:
        return None, "structured-result-count-mismatch"
    body = {k: v for k, v in payload.items() if k != "digest"}
    want = hashlib.sha256(json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest()
    if payload.get("digest") != want:
        return None, "structured-result-digest-mismatch"
    return payload, ""


def _verdict_from_result(m, rc, out, key_set, identity):
    """按机读结果契约判定单模块；返回 (st, why)。任何契约缺口 → fail（不判 pass）。"""
    payload, err = _parse_result(out)
    if payload is None:
        return "fail", err
    if payload.get("module") != m:
        return "fail", "structured-result-module-mismatch"
    if payload.get("rc") != rc:
        return "fail", "structured-result-rc-mismatch"
    if identity is not None:
        expected = identity.get(m)
        if expected is None:
            return "fail", "unregistered-module"
        current = _file_sha256(os.path.join(ROOT, "tools", "gate", m + ".py"))
        if current != expected:
            return "fail", "identity-mismatch"
        if payload.get("source_sha256") != expected:
            return "fail", "result-identity-mismatch"
    status = payload.get("status")
    reason = payload.get("reason") or ""
    if status == "unverified":
        if rc != 2:
            return "fail", "unverified-status-with-rc-%d" % rc
        if _has_fail_marker(out) or payload["fail"] > 0:
            return "fail", "fail-marker-with-unverified"
        if reason == "fixture-missing":
            if not _has_fixture_marker(out):
                return "fail", "fixture-missing-claim-without-marker"
            return "unverified(fixture-missing)", ""
        if reason == "name-key":
            if not _has_explicit_key_marker(out):
                return "fail", "name-key-claim-without-marker"
            if key_set:
                return "fail", "name-key-with-key-set"
            return "unverified(name-key)", ""
        return "fail", "unknown-unverified-reason"
    if status == "pass":
        if rc != 0:
            return "fail", "pass-status-with-nonzero-rc"
        if payload["fail"] != 0:
            return "fail", "pass-status-with-fail-count"
        if payload["total"] <= 0:
            return "fail", "cases=0"
        if _has_fail_marker(out):
            return "fail", "fail-marker-with-pass"
        return "pass", ""
    if status == "fail":
        return "fail", "module-reported-fail"
    return "fail", "unknown-status"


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
    identity = None
    if _identity_enforced():
        identity, ident_err = _load_identity()
        if identity is None:
            print("ERROR 权威 selftest 身份清单不可用：%s" % ident_err)
            return 1
        if _file_sha256(_ENTRY_SCRIPT) != _ENTRY_SCRIPT_SHA256:
            print("ERROR selftest 结果契约入口摘要不符（候选改入口=控制面动作）")
            return 1
        if _file_sha256(_STEP_RESULT_SCRIPT) != _STEP_RESULT_SHA256:
            print("ERROR step_result.py 摘要不符（候选改发射器=控制面动作）")
            return 1
    if not os.path.isfile(_ENTRY_SCRIPT):
        print("ERROR 缺 selftest 结果契约入口：%s" % _ENTRY_SCRIPT)
        return 1
    mods = _mods(args.only, identity=identity)
    if args.only is not None and not mods:
        # 迭代16-S2：空选择不是 0 模块全绿——显式 error（rc=2 三态里属「无法核」）
        print("ERROR --only 未命中任何 selftest 模块：%r" % (args.only,))
        return 2
    t0 = time.time()
    counts = {"pass": 0, "fail": 0, "unverified": 0, "timeout": 0,
              "unverified_name_key": 0, "unverified_fixture_missing": 0}
    case_counts = {"total": 0, "pass": 0, "fail": 0, "unverified": 0}
    bad = []
    for m in mods:
        payload = None
        why = ""
        try:
            # R14-B1 2-F-06/7-N02：统一进程组回收（超时/失败/正常退出都不留 PPID=1 孙进程），并记录真实 rc
            res = run_with_group_kill([sys.executable, "-B", _ENTRY_SCRIPT, "--root", str(ROOT), m],
                                      ROOT, _child_env(m), args.timeout)
            if res["timed_out"]:
                st, rc_s, tail = "timeout", "timeout", ["timeout>%ds" % args.timeout]
            elif res["spawn_error"]:
                st, rc_s, tail = "fail", "none", ["spawn error: %s" % res["spawn_error"]]
            else:
                rc = res["rc"]
                out = (res["out"] or "") + (res["err"] or "")
                payload, _perr = _parse_result(out)
                st, why = _verdict_from_result(m, rc, out, key_set, identity)
                rc_s = str(rc)
                tail = [ln.strip() for ln in (res["out"] or "").splitlines()
                        if ln.strip() and not ln.strip().startswith(_RESULT_PREFIX)][-1:] or [""]
        except Exception as exc:
            st, rc_s, tail = "fail", "none", ["exception: %r" % (exc,)]
        if payload is not None and st != "fail":
            case_counts["total"] += payload.get("total", 0)
            case_counts["pass"] += payload.get("pass", 0)
            case_counts["fail"] += payload.get("fail", 0)
            case_counts["unverified"] += payload.get("unverified", 0)
        counts["unverified" if st.startswith("unverified") else st] += 1
        if st == "unverified(name-key)":
            counts["unverified_name_key"] += 1
        elif st == "unverified(fixture-missing)":
            counts["unverified_fixture_missing"] += 1
        shown = tail[0][-160:]
        if st == "fail" and why and why not in shown:
            shown = ("%s | %s" % (why, shown))[-160:]
        print("%-28s %s rc=%s %s" % (m, st, rc_s, shown))
        if st in ("fail", "timeout"):
            bad.append(m)
    el = time.time() - t0
    total = counts["pass"] + counts["fail"] + counts["unverified"] + counts["timeout"]
    # 迭代16-S2：原字段位置不动，末尾追加结构化分类计数（fixture-missing 不得再被 name-key 吞并）
    # 迭代19-R19-B3：再追加 cases_* 聚合（来自各模块结构化结果的实际用例计数）
    print("SUMMARY selftests total=%d pass=%d fail=%d unverified=%d timeout=%d elapsed=%.1fs key=%s"
          " unverified_name_key=%d unverified_fixture_missing=%d"
          " cases_total=%d cases_pass=%d cases_fail=%d cases_unverified=%d"
          % (total, counts["pass"], counts["fail"], counts["unverified"],
             counts["timeout"], el, "set" if key_set else "unset",
             counts["unverified_name_key"], counts["unverified_fixture_missing"],
             case_counts["total"], case_counts["pass"], case_counts["fail"], case_counts["unverified"]))
    if bad:
        rc_out = 1
    else:
        rc_out = 2 if counts["unverified"] else 0
    emit_step_result("gate_selftests", total=total,
                     passed=counts["pass"],
                     failed=counts["fail"] + counts["timeout"],
                     unverified=counts["unverified"],
                     rc=rc_out,
                     reason=("timeout=%d" % counts["timeout"]) if counts["timeout"] else "")
    return rc_out


if __name__ == "__main__":
    sys.exit(main())
