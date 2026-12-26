#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""攻击面枚举表完整性与棘轮检查（迭代9-R3c，根因 E8 建议的「先枚举再修」最小可执行版）。

检查四件事（`--check`，任一不过 → rc=1；缺文件/读不到 → rc=2 UNVERIFIED）：
  ① **env 覆盖**：scope.env_sources 里代码实际读的 env（os.environ/os.getenv 字面）必须全部出现在
     rows[].env（代码加了新 env 但表没列 → 红）。表里 env 不来自代码也不在 env_extra_with_reason → 红。
  ② **fixture 存在**：status=tested 的行，fixture 形如 `<path>::<needle>`：path 必须存在、needle 必须在该文件
     文本里找得到（删夹具/写错路径 → 红）。
  ③ **棘轮**：untested 行数 ≤ ratchet.untested_max（只许降）。
  ④ **人读件一致**：docs/ATTACK_SURFACE.md 必须逐字等于 render(json)（手改 md → 红；--generate 重写）。

用法：
  python3 tools/attack_surface_check.py --check       # 默认
  python3 tools/attack_surface_check.py --generate    # 重写 docs/ATTACK_SURFACE.md
  python3 tools/attack_surface_check.py --selftest    # 夹具（临时目录）
rc: 0=绿 / 1=红 / 2=UNVERIFIED
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
TABLE = os.path.join(HERE, "attack_surface.json")
DOC = os.path.join(ROOT, "docs", "ATTACK_SURFACE.md")
EXPECTED_STATES = ("PASS", "FAIL", "UNVERIFIED", "break")
_ENV_RX = re.compile(r"""(?:os\.environ(?:\.get)?\s*\(\s*|os\.environ\s*\[\s*|os\.getenv\s*\(\s*)["']([A-Z][A-Z0-9_]+)["']""")


def envs_in_code(root: str, files: list) -> dict:
    """→ {env: [相对路径,...]}；读不到的 scope 文件 → 抛 OSError（调用方判 UNVERIFIED）。"""
    out: dict = {}
    for rel in files:
        p = os.path.join(root, rel)
        with open(p, encoding="utf-8") as fh:
            text = fh.read()
        for m in _ENV_RX.finditer(text):
            out.setdefault(m.group(1), []).append(rel)
    return out


def render_md(table: dict) -> str:
    lines = [
        "# 攻击面枚举表（GENERATED — 勿手改）",
        "",
        "> 由 `python3 tools/attack_surface_check.py --generate` 从 tools/attack_surface.json 生成；",
        "> `--check` 会逐字比对（手改本文件 → 红）。",
        "",
        "棘轮：untested ≤ **%s**（%s）" % (table["ratchet"]["untested_max"], table["ratchet"].get("note", "")),
        "",
        "| id | env | input | decision_point | shape | path_form | expected | fixture | status |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for r in table["rows"]:
        lines.append("| %s | %s | %s | %s | %s | %s | %s | %s | %s |" % (
            r.get("id", ""), r.get("env", ""), r.get("input", ""), r.get("decision_point", ""),
            r.get("shape", ""), r.get("path_form", ""), r.get("expected", ""),
            (r.get("fixture", "") or "—"), r.get("status", "")))
    lines.append("")
    lines.append("env_sources（env 覆盖来源）：" + "、".join(table["scope"]["env_sources"]))
    lines.append("")
    return "\n".join(lines)


def check(root: str = None, table_path: str = None, doc_path: str = None):
    """→ (rc, lines)。不依赖 git；只读文件。"""
    root = root or ROOT
    table_path = table_path or os.path.join(root, "tools", "attack_surface.json")
    doc_path = doc_path or os.path.join(root, "docs", "ATTACK_SURFACE.md")
    try:
        with open(table_path, encoding="utf-8") as fh:
            table = json.load(fh)
    except (OSError, ValueError) as e:
        return 2, ["UNVERIFIED(table-unreadable)：%s" % e]
    probs: list[str] = []
    rows = table.get("rows") or []
    if not isinstance(rows, list) or not rows:
        return 1, ["table.rows 为空或不是列表"]
    ids = [r.get("id") for r in rows]
    if len(set(ids)) != len(ids):
        probs.append("rows[].id 重复")
    # ① env 覆盖
    try:
        code_envs = envs_in_code(root, table["scope"]["env_sources"])
    except (OSError, KeyError, TypeError) as e:
        return 2, ["UNVERIFIED(scope-unreadable)：%s" % e]
    table_envs = {r.get("env") for r in rows}
    extra = table.get("scope", {}).get("env_extra_with_reason") or {}
    missing = sorted(set(code_envs) - table_envs)
    if missing:
        probs.append("代码读了但表没列的 env（缺行）：%s" % missing)
    unknown = sorted(e for e in table_envs if e not in code_envs and e not in extra and e != "(none)")
    if unknown:
        probs.append("表里的 env 不在代码 scope 也不在 env_extra_with_reason：%s" % unknown)
    # ② fixture 存在
    for r in rows:
        st = r.get("status")
        if st not in ("tested", "untested"):
            probs.append("%s status 非法: %r" % (r.get("id"), st))
        if r.get("expected") not in EXPECTED_STATES:
            probs.append("%s expected 非法: %r" % (r.get("id"), r.get("expected")))
        if st == "tested":
            fx = r.get("fixture") or ""
            if "::" not in fx:
                probs.append("%s tested 但 fixture 不是 path::needle: %r" % (r.get("id"), fx))
                continue
            fpath, needle = fx.split("::", 1)
            full = os.path.join(root, fpath)
            if not os.path.isfile(full):
                probs.append("%s fixture 文件不存在: %s" % (r.get("id"), fpath))
                continue
            try:
                with open(full, encoding="utf-8") as fh:
                    body = fh.read()
            except OSError:
                probs.append("%s fixture 文件不可读: %s" % (r.get("id"), fpath))
                continue
            if needle not in body:
                probs.append("%s fixture 断言找不到: %s :: %s" % (r.get("id"), os.path.basename(fpath), needle[:60]))
    # ③ 棘轮
    untested = sum(1 for r in rows if r.get("status") == "untested")
    cap = int(table.get("ratchet", {}).get("untested_max", 0))
    if untested > cap:
        probs.append("棘轮超限：untested=%d > untested_max=%d" % (untested, cap))
    # ④ md 一致
    try:
        with open(doc_path, encoding="utf-8") as fh:
            md = fh.read()
    except OSError:
        probs.append("docs/ATTACK_SURFACE.md 缺失（跑 --generate）")
        md = None
    if md is not None and md != render_md(table):
        probs.append("docs/ATTACK_SURFACE.md ≠ 由 JSON 生成（手改过或没 --generate）")
    if probs:
        return 1, ["FAIL attack-surface %d 处：" % len(probs)] + ["  - " + p for p in probs]
    return 0, ["OK attack-surface rows=%d tested=%d untested=%d(≤%d) envs=%d fixtures_ok=%d md=一致"
               % (len(rows), len(rows) - untested, untested, cap, len(code_envs), len(rows) - untested)]


def generate(root: str = None) -> int:
    root = root or ROOT
    table_path = os.path.join(root, "tools", "attack_surface.json")
    doc_path = os.path.join(root, "docs", "ATTACK_SURFACE.md")
    with open(table_path, encoding="utf-8") as fh:
        table = json.load(fh)
    os.makedirs(os.path.dirname(doc_path), exist_ok=True)
    with open(doc_path, "w", encoding="utf-8") as fh:
        fh.write(render_md(table))
    print("OK attack-surface --generate：写出 docs/ATTACK_SURFACE.md（%d 行）" % len(table.get("rows") or []))
    return 0


def selftest() -> int:
    """夹具：基线绿 / 加 untested 行超棘轮→红 / 删 fixture→红 / 代码加 env→红 / 手改 md→红 / --generate 恢复→绿。"""
    ok = True
    tmp = tempfile.mkdtemp(prefix="attack-surface-selftest-")
    try:
        os.makedirs(os.path.join(tmp, "tools"))
        os.makedirs(os.path.join(tmp, "docs"))
        with open(os.path.join(tmp, "code.py"), "w", encoding="utf-8") as fh:
            fh.write('import os\nX = os.environ.get("DEMO_ENV")\n')
        with open(os.path.join(tmp, "t.py"), "w", encoding="utf-8") as fh:
            fh.write('assert "DEMO 夹具标签" in "DEMO 夹具标签"\n')

        def _write_table(n_rows=None, cap=0, env="DEMO_ENV"):
            rows = [{"id": "D-01", "env": env, "input": "x", "decision_point": "d", "shape": "s",
                     "path_form": "p", "expected": "FAIL", "fixture": "t.py::DEMO 夹具标签", "status": "tested"}]
            if n_rows == 2:
                rows.append({"id": "D-02", "env": "DEMO_ENV", "input": "y", "decision_point": "d",
                             "shape": "s", "path_form": "p", "expected": "PASS",
                             "fixture": "", "status": "untested"})
            t = {"version": 1, "scope": {"env_sources": ["code.py"], "env_extra_with_reason": {}},
                 "ratchet": {"untested_max": cap}, "rows": rows}
            with open(os.path.join(tmp, "tools", "attack_surface.json"), "w", encoding="utf-8") as fh:
                json.dump(t, fh, ensure_ascii=False)

        def _gen():
            generate(tmp)

        def _sub(kind, name, want):
            nonlocal ok
            rc, lines = check(tmp)
            print(("PASS " if rc == want else "FAIL ") + name + " rc=%d" % rc)
            ok = ok and rc == want

        _write_table()
        _gen()
        _sub("base", "selftest 基线→rc=0", 0)
        _write_table(n_rows=2, cap=0)
        _gen()
        _sub("", "selftest 加 untested 行超棘轮→rc=1", 1)
        _write_table()
        _gen()
        with open(os.path.join(tmp, "t.py"), "w", encoding="utf-8") as fh:   # 删 fixture 断言
            fh.write("pass\n")
        _sub("", "selftest 删 fixture→rc=1", 1)
        with open(os.path.join(tmp, "t.py"), "w", encoding="utf-8") as fh:
            fh.write('assert "DEMO 夹具标签"\n')
        with open(os.path.join(tmp, "code.py"), "a", encoding="utf-8") as fh:  # 代码加 env 但表不列
            fh.write('Y = os.getenv("NEW_ENV")\n')
        _sub("", "selftest 代码加 env 未入表→rc=1", 1)
        with open(os.path.join(tmp, "code.py"), "w", encoding="utf-8") as fh:
            fh.write('import os\nX = os.environ.get("DEMO_ENV")\n')
        with open(os.path.join(tmp, "docs", "ATTACK_SURFACE.md"), "a", encoding="utf-8") as fh:
            fh.write("\n手改一行\n")
        _sub("", "selftest 手改 md→rc=1", 1)
        _gen()
        _sub("", "selftest --generate 恢复→rc=0", 0)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("SELFTEST attack-surface " + ("ALL PASS" if ok else "FAILED"))
    return 0 if ok else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--generate", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--root", default=None)
    args = ap.parse_args(argv)
    if args.selftest:
        return selftest()
    if args.generate:
        return generate(args.root)
    rc, lines = check(args.root)
    for ln in lines:
        print(ln)
    return rc


if __name__ == "__main__":
    sys.exit(main())
