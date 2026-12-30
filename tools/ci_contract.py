#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""T12-5：候选 CI 无 key 三态契约守卫（仅标准库）。

背景：`ci.yml` 在 pull_request 下 checkout 的是候选树，候选可改 Makefile/tools；
因此候选 job 不得注入 `GATE_NAME_ALIAS_KEY`。无 key 时 `ci_entry` / `evidence`
按 T12-3 三态契约返回 rc=2（fail=0, unverified>0）。本入口在候选 job 中执行对应
检查器并显式校验该契约：
  - rc=0 且 fail=0/unverified=0 → 通过；
  - 无 key 且 rc=2、fail=0、unverified>0，且未核实项全部属于声明的 keyed 项
    （ci: name_hygiene/declarations/gate_selftests；evidence: make-ci）→ 打印
    `CI-CONTRACT UNVERIFIED ...` 并让 required job 保持绿（不是把 UNVERIFIED 装成
    PASS；keyed 检查由基控制面 `gate.yml:gate-keyed` 承担）；
  - 其余（rc=1/fail>0/未声明 unverified/缺摘要/非法 status）→ rc=1，阻断。
有 key 时只接受 rc=0 且 0 unverified（keyed 路径必须全绿，不拿无 key 契约兜底）。

用法（工作流）：
  python3 tools/ci_entry.py             ← 由本入口调用 --json 等价链
  python3 tools/ci_contract.py ci
  python3 tools/ci_contract.py evidence
"""
import importlib.util
import json
import os
import subprocess
import sys
from collections import Counter

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = sys.executable or "python3"
DECLARED_CI_UNVERIFIED = ("name_hygiene", "declarations", "gate_selftests")
DECLARED_EVIDENCE_UNVERIFIED = ("make-ci",)
LEGAL = ("pass", "fail", "skip", "unverified")
OPTIONAL_CI_NAMES = ("anchor",)


def _load_repo_tool(relname):
    """按文件路径载入仓库内工具模块（不污染 sys.path，取权威常量）。"""
    path = os.path.join(ROOT, "tools", relname + ".py")
    spec = importlib.util.spec_from_file_location("_ci_contract_" + relname.replace("/", "_"), path)
    if spec is None or spec.loader is None:
        raise ImportError("cannot load tools/%s.py" % relname)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def expected_ci_names():
    """权威期望名多重集：由 ci_entry.STEPS 生成（jsonable 步骤展开其 CHECKS 子检查名）。

    非 jsonable：step 名；jsonable：模块定义 CHECKS → 各子检查名，否则用 step 名。
    不硬编码步骤/子检查名单，避免上游新增步骤时漂移（元测试见 tests/ci/test_t12_5_ci_boundary.py）。
    """
    entry = _load_repo_tool("ci_entry")
    names = []
    for step in entry.STEPS:
        name = step[0]
        jsonable = bool(step[2]) if len(step) > 2 else False
        if jsonable:
            mod = _load_repo_tool(name)
            checks = getattr(mod, "CHECKS", None)
            if checks:
                for c in checks:
                    names.append(c[0] if isinstance(c, (tuple, list)) else getattr(c, "name", str(c)))
                continue
        names.append(name)
    return tuple(names)


def expected_evidence_names():
    """权威期望名：evidence.ITEM_TABLE。"""
    ev = _load_repo_tool("evidence")
    return tuple(str(n) for n in ev.ITEM_TABLE)


def _closure_problem(got_names, expected, optional=()):
    """闭合校验：期望多重集必须精确命中；optional 名字可缺可多（至多 1 次）。"""
    got = Counter(got_names)
    exp = Counter(expected)
    missing = []
    for name, count in exp.items():
        have = got.get(name, 0)
        if have < count:
            missing.extend([name] * (count - have))
    extra = []
    for name, count in got.items():
        if name in exp:
            if count > exp[name]:
                extra.extend([name] * (count - exp[name]))
        elif name in optional:
            limit = sum(1 for o in optional if o == name)
            if count > limit:
                extra.extend([name] * (count - limit))
        else:
            extra.extend([name] * count)
    if missing or extra:
        parts = []
        if missing:
            parts.append("缺少 %d 项 %r" % (len(missing), sorted(set(missing))[:8]))
        if extra:
            parts.append("多余/重复 %d 项 %r" % (len(extra), sorted(set(extra))[:8]))
        return "期望集合不闭合：" + "；".join(parts)
    return ""


def _last_json_line(text):
    """取输出里最后一个可解析 JSON 对象行（--json 模式 stdout 末尾）。"""
    for line in reversed((text or "").splitlines()):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if isinstance(obj, dict):
            return obj
    raise ValueError("输出中没有可解析的 JSON 对象行")


def _status_counts(checks):
    if any(not isinstance(c, dict) for c in checks):
        return None, "checks 含非对象条目"
    statuses = [c.get("status") for c in checks]
    illegal = [s for s in statuses if s not in LEGAL]
    if illegal:
        return None, "非法 status：%r" % (sorted(set(illegal)),)
    counts = {k: statuses.count(k) for k in LEGAL}
    return counts, ""


def _check_ci_envelope(doc, proc_rc):
    checks = doc.get("checks")
    summary = doc.get("summary")
    if not isinstance(checks, list) or not checks:
        return False, "ci 报告 checks 空/缺失"
    if not isinstance(summary, dict):
        return False, "ci 报告缺 summary"
    counts, why = _status_counts(checks)
    if counts is None:
        return False, why
    for k in LEGAL:
        if summary.get(k) != counts[k]:
            return False, "summary.%s=%r != checks 计数 %d" % (k, summary.get(k), counts[k])
    if summary.get("total") != len(checks):
        return False, "summary.total=%r != len(checks)=%d" % (summary.get("total"), len(checks))
    if doc.get("rc") != proc_rc:
        return False, "JSON rc=%r 与进程 rc=%d 不一致" % (doc.get("rc"), proc_rc)
    if doc.get("partial") is True:
        return False, "ci 报告 partial=true（必须跑全量默认链，不接受 --only 部分执行）"
    return True, ""


def _unverified_names(checks):
    return [c.get("name") for c in checks if isinstance(c, dict) and c.get("status") == "unverified"]


def validate_ci(doc, proc_rc, key_set):
    """校验 ci_entry --json 报告 → (ok, detail)。ok=该 job 可继续（含声明式 UNVERIFIED）。"""
    ok, why = _check_ci_envelope(doc, proc_rc)
    if not ok:
        return False, why
    try:
        expected = expected_ci_names()
    except Exception as exc:
        return False, "期望集合推导失败（fail-closed）：%r" % (exc,)
    if not expected:
        return False, "期望集合为空（fail-closed）"
    closure = _closure_problem([str(c.get("name")) for c in doc["checks"]], expected, OPTIONAL_CI_NAMES)
    if closure:
        return False, closure
    s = doc["summary"]
    if s["fail"]:
        bad = [c.get("name") for c in doc["checks"] if c.get("status") == "fail"]
        return False, "存在真实 FAIL：%r" % (bad[:8],)
    if s.get("skip"):
        # 迭代14-B4（7-N01）：SKIP 不是 required 通过——报告里出现 SKIP 就不得判 OK。
        bad = [c.get("name") for c in doc["checks"] if c.get("status") == "skip"]
        return False, "存在 SKIP：%r（SKIP 不得算 required 通过）" % (bad[:8],)
    names = _unverified_names(doc["checks"])
    if key_set:
        if proc_rc != 0 or s["unverified"]:
            return False, "key 已设置但仍有 unverified=%d rc=%d（keyed 路径必须全绿）" % (s["unverified"], proc_rc)
        return True, "KEYED-PASS rc=0"
    if proc_rc == 0:
        if s["unverified"]:
            return False, "rc=0 但 summary.unverified=%d（三态不一致）" % s["unverified"]
        return True, "PASS rc=0"
    if proc_rc != 2 or s["unverified"] <= 0:
        return False, "非无 key 契约：rc=%d unverified=%d fail=%d" % (proc_rc, s["unverified"], s["fail"])
    unknown = [n for n in names if n not in DECLARED_CI_UNVERIFIED]
    if unknown:
        return False, "未声明的 unverified 步骤：%r" % (unknown[:8],)
    return True, "UNVERIFIED rc=2 fail=0 unverified=%d declared=%r" % (s["unverified"], names)


def _check_evidence_items(items):
    if not isinstance(items, list) or not items:
        return None, "evidence 报告 items 空/缺失"
    statuses = []
    for it in items:
        if not isinstance(it, dict):
            return None, "evidence item 非 dict"
        st = it.get("status")
        if st not in LEGAL:
            return None, "evidence item 非法 status：%r" % (st,)
        statuses.append((str(it.get("name")), st))
    counts = {k: sum(1 for _n, st in statuses if st == k) for k in LEGAL}
    return counts, statuses


def validate_evidence(doc, proc_rc, key_set):
    """校验 evidence.py --json 报告 → (ok, detail)。"""
    if doc.get("rc") != proc_rc:
        return False, "JSON rc=%r 与进程 rc=%d 不一致" % (doc.get("rc"), proc_rc)
    summary = doc.get("summary")
    items = doc.get("items")
    if not isinstance(summary, dict):
        return False, "evidence 报告缺 summary"
    counts, statuses = _check_evidence_items(items)
    if counts is None:
        return False, statuses
    try:
        expected = expected_evidence_names()
    except Exception as exc:
        return False, "期望集合推导失败（fail-closed）：%r" % (exc,)
    if not expected:
        return False, "期望集合为空（fail-closed）"
    closure = _closure_problem([n for n, _st in statuses], expected)
    if closure:
        return False, closure
    if summary.get("fail") != counts["fail"] or summary.get("pass") != counts["pass"]:
        return False, "summary 计数与 items 不一致"
    if summary.get("unverified") != counts["unverified"]:
        return False, "summary.unverified=%r != items 计数 %d" % (summary.get("unverified"), counts["unverified"])
    # 迭代14-B4（2-F-11）：summary 闭合口径——total/items/skip/min_items/ok 必须与 items 自洽。
    if summary.get("total") != len(items) or summary.get("items") != len(items):
        return False, ("summary total/items 与 items 长度不一致：total=%r items=%r len=%d"
                       % (summary.get("total"), summary.get("items"), len(items)))
    if summary.get("skip") != counts["skip"]:
        return False, "summary.skip=%r != items 计数 %d" % (summary.get("skip"), counts["skip"])
    if summary.get("min_items") != len(expected) or len(items) < len(expected):
        return False, ("summary.min_items=%r 与期望项数 %d 不一致（items=%d）"
                       % (summary.get("min_items"), len(expected), len(items)))
    expected_ok = (counts["fail"] == 0 and counts["unverified"] == 0 and counts["skip"] == 0)
    if summary.get("ok") is not expected_ok:
        return False, "summary.ok=%r 与实际状态不一致（应为 %r）" % (summary.get("ok"), expected_ok)
    if counts["fail"]:
        bad = [n for n, st in statuses if st == "fail"]
        return False, "存在真实 FAIL：%r" % (bad[:8],)
    if counts["skip"]:
        # 迭代14-B4（7-N01）：SKIP 不得算 required 通过。
        bad = [n for n, st in statuses if st == "skip"]
        return False, "存在 SKIP：%r（SKIP 不得算 required 通过）" % (bad[:8],)
    unv = [n for n, st in statuses if st == "unverified"]
    if key_set:
        if proc_rc != 0 or unv:
            return False, "key 已设置但仍有 unverified=%r rc=%d" % (unv, proc_rc)
        return True, "KEYED-PASS rc=0"
    if proc_rc == 0:
        if unv:
            return False, "rc=0 但存在 unverified=%r" % (unv,)
        return True, "PASS rc=0"
    if proc_rc != 2 or not unv:
        return False, "非无 key 契约：rc=%d unverified=%r" % (proc_rc, unv)
    unknown = [n for n in unv if n not in DECLARED_EVIDENCE_UNVERIFIED]
    if unknown:
        return False, "未声明的 unverified 项：%r" % (unknown[:8],)
    return True, "UNVERIFIED rc=2 fail=0 unverified=%r declared keyed" % (unv,)


def _run_cmd(kind):
    if kind == "ci":
        return [PY, os.path.join(ROOT, "tools", "ci_entry.py"), "--json"]
    return [PY, os.path.join(ROOT, "tools", "evidence.py"), "--json"]


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) != 1 or argv[0] not in ("ci", "evidence"):
        print("usage: ci_contract.py {ci|evidence}", file=sys.stderr)
        return 2
    kind = argv[0]
    p = subprocess.run(_run_cmd(kind), cwd=ROOT, capture_output=True, text=True)
    out = (p.stdout or "")
    if p.stderr:
        sys.stderr.write(p.stderr)
    if out:
        print(out.rstrip())
    try:
        doc = _last_json_line(out)
    except ValueError as exc:
        print("CI-CONTRACT FAIL %s: %s (rc=%d)" % (kind, exc, p.returncode))
        return 1
    key_set = bool((os.environ.get("GATE_NAME_ALIAS_KEY") or "").strip())
    if kind == "ci":
        ok, detail = validate_ci(doc, p.returncode, key_set)
    else:
        ok, detail = validate_evidence(doc, p.returncode, key_set)
    if not ok:
        print("CI-CONTRACT FAIL %s: %s (proc_rc=%d)" % (kind, detail, p.returncode))
        return 1
    print("CI-CONTRACT OK %s: %s (proc_rc=%d key=%s)" % (kind, detail, p.returncode, "set" if key_set else "unset"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
