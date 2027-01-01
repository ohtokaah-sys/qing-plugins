#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""单一机读 release 事实生成器（仅标准库）—— release-facts.json 的唯一来源。

所有数字都从仓库现算（不手抄死数）：tracked 文件数（git ls-files，无 git 回退目录遍历）、
gate selftest 模块数、聚合 runner 总数、expected_ci_snapshot.json 的 schema/sha256
（现算 payload 摘要并与文件内 sha256 比对自洽）、gate-manifest.json 的 items/errors
（只读已有产物，不重算 manifest）、tools/quality_baseline.json 的 debt_totals（若存在）、
gate-policy.json 的 schema/version（能读才写，读不到不猜）。

用法：
    python3 tools/release_facts.py --json            # 打印当前树现算的 JSON（默认行为）
    python3 tools/release_facts.py --write PATH      # 写出 PATH（相对路径按仓库根解析）
    python3 tools/release_facts.py --check           # 重算并与仓库根 release-facts.json 比对
    --root DIR                                       # 指定仓库根（默认本脚本所在仓库）

退出码：0 = 一致/成功；1 = 缺失/不一致/坏 JSON/输入坏；2 = 用法错误。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

SCHEMA = "release-facts-1"
VERSION = 1
FACTS_REL = "release-facts.json"
SNAPSHOT_REL = "tools/gate/expected_ci_snapshot.json"
SNAPSHOT_SCHEMA_V2 = "expected-ci-snapshot-2"
MANIFEST_REL = "gate-manifest.json"
QUALITY_BASELINE_REL = "tools/quality_baseline.json"
POLICY_REL = "gate-policy.json"
GATE_DIR_REL = "tools/gate"
SELFTEST_SUFFIX = "_selftest.py"
RUNNER_REL = "tools/gate/selftest.py"
RC_OK = 0
RC_FAIL = 1
RC_USAGE = 2
_UNREADABLE = object()   # 可选输入读不到时的哨兵（区别于合法的 JSON null）


class FactsError(Exception):
    """输入缺失或损坏（fail-closed，不写文件）。"""


def _dump(obj) -> str:
    return json.dumps(obj, ensure_ascii=False, indent=1, sort_keys=True) + "\n"


def _read_json(path: Path):
    try:
        raw = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise FactsError("缺少文件：%s" % path)
    except OSError as exc:
        raise FactsError("读不了 %s：%s" % (path, exc))
    try:
        return json.loads(raw)
    except ValueError as exc:
        raise FactsError("坏 JSON：%s：%s" % (path, exc))


def _read_optional_json(path: Path):
    """可选输入：文件不存在或读不了 → 哨兵（调用方省略该字段，不猜）。"""
    if not path.is_file():
        return _UNREADABLE
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return _UNREADABLE


def _canon(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def tracked_files(root: Path) -> int:
    """tracked 文件数：git ls-files；无 git/非仓库（rc!=0）回退目录遍历（跳过 .git/__pycache__/*.pyc）。"""
    git = shutil.which("git")
    proc = None
    if git:
        try:
            proc = subprocess.run([git, "ls-files", "-z"], cwd=str(root),
                                  capture_output=True, timeout=120)
        except (OSError, subprocess.SubprocessError):
            proc = None
    if proc is not None and proc.returncode == 0:
        names = [n for n in proc.stdout.decode("utf-8", "surrogateescape").split("\0") if n]
        return len(names)
    count = 0
    for dirpath, dirnames, filenames in os.walk(str(root)):
        dirnames[:] = sorted(d for d in dirnames if d not in (".git", "__pycache__"))
        count += sum(1 for f in filenames if not f.endswith(".pyc"))
    return count


def selftest_counts(root: Path) -> tuple:
    """(selftest_modules, runner_total)：gate 目录下 *_selftest.py 的个数 + 聚合入口 1。"""
    gate_dir = root / GATE_DIR_REL
    if not gate_dir.is_dir():
        raise FactsError("缺少目录：%s" % gate_dir)
    modules = sum(1 for p in gate_dir.iterdir()
                  if p.is_file() and p.name.endswith(SELFTEST_SUFFIX))
    runner_total = modules + (1 if (root / RUNNER_REL).is_file() else 0)
    return modules, runner_total


def snapshot_facts(root: Path) -> tuple:
    """(schema, sha256)：现算 payload 摘要（与 ci_contract._snapshot_payload_digest 同口径）
    并与文件声明的 sha256 比对——不自洽即 fail-closed。"""
    path = root / SNAPSHOT_REL
    doc = _read_json(path)
    if not isinstance(doc, dict):
        raise FactsError("%s 顶层不是对象" % SNAPSHOT_REL)
    schema = doc.get("schema")
    if not isinstance(schema, str) or not schema:
        raise FactsError("%s 缺 schema 字符串" % SNAPSHOT_REL)
    base = {"schema": schema, "ci_names": doc.get("ci_names"),
            "evidence_names": doc.get("evidence_names")}
    if schema == SNAPSHOT_SCHEMA_V2:
        base["ci_plan"] = doc.get("ci_plan")
    recomputed = hashlib.sha256(_canon(base).encode("utf-8")).hexdigest()
    declared = doc.get("sha256")
    if declared != recomputed:
        raise FactsError("%s sha256 不自洽：文件=%r 现算=%r"
                         % (SNAPSHOT_REL, declared, recomputed))
    return schema, declared


def manifest_facts(root: Path) -> tuple:
    """(manifest_items, manifest_errors)：只读已有 gate-manifest.json，不重算。"""
    doc = _read_json(root / MANIFEST_REL)
    if not isinstance(doc, dict):
        raise FactsError("%s 顶层不是对象" % MANIFEST_REL)
    items = doc.get("items")
    if not isinstance(items, list):
        raise FactsError("%s 缺 items 列表" % MANIFEST_REL)
    errors = doc.get("errors")
    if errors is None:
        errors = []
    if not isinstance(errors, list):
        raise FactsError("%s 的 errors 不是列表" % MANIFEST_REL)
    return len(items), len(errors)


def optional_facts(root: Path) -> dict:
    """可选事实：quality_baseline 的 debt_totals、gate-policy 的 schema/version（读不到就省略，不猜）。"""
    out: dict = {}
    qb = _read_optional_json(root / QUALITY_BASELINE_REL)
    if isinstance(qb, dict) and isinstance(qb.get("debt_totals"), dict):
        out["quality_baseline_debt"] = qb["debt_totals"]
    pol = _read_optional_json(root / POLICY_REL)
    if isinstance(pol, dict):
        if isinstance(pol.get("schema"), str) and pol.get("schema"):
            out["policy_schema"] = pol["schema"]
        if pol.get("version") is not None:
            out["policy_version"] = pol["version"]
    return out


def collect(root: Path) -> dict:
    modules, runner_total = selftest_counts(root)
    snap_schema, snap_sha = snapshot_facts(root)
    items, errors = manifest_facts(root)
    facts = {
        "schema": SCHEMA,
        "version": VERSION,
        "tracked_files": tracked_files(root),
        "selftest_modules": modules,
        "runner_total": runner_total,
        "snapshot_schema": snap_schema,
        "snapshot_sha256": snap_sha,
        "manifest_items": items,
        "manifest_errors": errors,
    }
    facts.update(optional_facts(root))
    return facts


def diff_summary(expected: dict, actual: dict) -> str:
    lines = []
    for key in sorted(set(expected) | set(actual)):
        want, got = expected.get(key, "<缺>"), actual.get(key, "<缺>")
        if want != got:
            lines.append("  %s: file=%s 现算=%s"
                         % (key, json.dumps(want, ensure_ascii=False),
                            json.dumps(got, ensure_ascii=False)))
    return "\n".join(lines) if lines else "  (无字段差异)"


def cmd_check(root: Path) -> int:
    facts_path = root / FACTS_REL
    if not facts_path.is_file():
        print("RELEASE-FACTS FAIL: 缺少 %s（用 --write 生成）" % FACTS_REL, file=sys.stderr)
        return RC_FAIL
    try:
        actual = collect(root)
    except FactsError as exc:
        print("RELEASE-FACTS FAIL: %s" % exc, file=sys.stderr)
        return RC_FAIL
    try:
        committed = json.loads(facts_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print("RELEASE-FACTS FAIL: %s 不是合法 JSON：%s" % (FACTS_REL, exc), file=sys.stderr)
        return RC_FAIL
    if not isinstance(committed, dict):
        print("RELEASE-FACTS FAIL: %s 顶层不是对象" % FACTS_REL, file=sys.stderr)
        return RC_FAIL
    if committed != actual:
        print("RELEASE-FACTS FAIL: %s 与现算不一致：" % FACTS_REL)
        print(diff_summary(committed, actual))
        return RC_FAIL
    print("RELEASE-FACTS OK")
    return RC_OK


def cmd_write(root: Path, out_arg: str) -> int:
    try:
        actual = collect(root)
    except FactsError as exc:
        print("RELEASE-FACTS FAIL: %s" % exc, file=sys.stderr)
        return RC_FAIL
    out = Path(out_arg)
    if not out.is_absolute():
        out = root / out
    text = _dump(actual)
    out.write_text(text, encoding="utf-8")
    print("RELEASE-FACTS WRITTEN %s (sha256:%s)"
          % (out, hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]))
    return RC_OK


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="单一机读 release-facts 生成器（--json / --write PATH / --check）")
    parser.add_argument("--root", default=None, help="仓库根（默认本脚本所在仓库）")
    parser.add_argument("--json", action="store_true", help="打印当前树现算的 JSON")
    parser.add_argument("--write", metavar="PATH", help="写出事实文件（相对路径按仓库根解析）")
    parser.add_argument("--check", action="store_true", help="重算并与仓库根 release-facts.json 比对")
    args = parser.parse_args(argv)

    root = Path(args.root).resolve() if args.root else Path(__file__).resolve().parent.parent
    if not root.is_dir():
        print("RELEASE-FACTS FAIL: --root 不存在：%s" % root, file=sys.stderr)
        return RC_USAGE
    modes = int(bool(args.json)) + int(bool(args.write)) + int(bool(args.check))
    if modes > 1:
        print("用法错误：--json / --write / --check 只能选一个", file=sys.stderr)
        return RC_USAGE
    if args.check:
        return cmd_check(root)
    if args.write:
        return cmd_write(root, args.write)
    try:
        facts = collect(root)
    except FactsError as exc:
        print("RELEASE-FACTS FAIL: %s" % exc, file=sys.stderr)
        return RC_FAIL
    sys.stdout.write(_dump(facts))
    return RC_OK


if __name__ == "__main__":
    sys.exit(main())
