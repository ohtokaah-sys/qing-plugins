#!/usr/bin/env python3
"""切片验收：编译 + golden diff=0 + 三条质量闸（行数/函数长/模块数）。

质量闸与 `tools/quality_baseline.json` 比**新增**违规（旧账只降不升）：
- 账本里没有的包：全量判定（新包必须一开始就达标）；
- 账本里有的包：只红「超出账本的新违规」，最后一个切片用 `--strict` 要求旧账清零。

用法：python3 tools/verify_slice.py <package> [--record] [--strict]
"""
import argparse
import ast
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASELINE = os.path.join(ROOT, "tools", "slice_debt.json")
MAX_FILE_LINES = 600
MAX_FUNC_LINES = 80
MIN_MODULES = 3
SKIP_DIRS = ("legacy", "tests", "__pycache__", ".git")


def iter_py(pkg_dir):
    for base, dirs, files in os.walk(pkg_dir):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not d.startswith(".")]
        for f in sorted(files):
            if f.endswith(".py"):
                yield os.path.join(base, f)


def scan(pkg):
    pkg_dir = os.path.join(ROOT, "packages", pkg)
    cur = {"files": {}, "funcs": [], "modules": 0}
    errs = []
    for path in iter_py(pkg_dir):
        cur["modules"] += 1
        rel = os.path.relpath(path, ROOT)
        text = open(path, encoding="utf-8").read()
        n = len(text.splitlines())
        if n > MAX_FILE_LINES:
            cur["files"][rel] = n
        try:
            tree = ast.parse(text)
        except SyntaxError as exc:
            errs.append("语法错误 %s: %s" % (rel, exc))
            continue
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                ln = (node.end_lineno or node.lineno) - node.lineno + 1
                if ln > MAX_FUNC_LINES:
                    cur["funcs"].append([rel, node.name, ln])
    return cur, errs


def load_debt(pkg):
    if not os.path.exists(BASELINE):
        return None
    return json.load(open(BASELINE, encoding="utf-8")).get(pkg)


def _new_without_debt(cur):
    new = []
    new += ["文件行数 %s: %d > %d" % (k, v, MAX_FILE_LINES) for k, v in cur["files"].items()]
    new += ["函数行数 %s:%s %d > %d" % (f[0], f[1], f[2], MAX_FUNC_LINES) for f in cur["funcs"]]
    if cur["modules"] < MIN_MODULES:
        new.append("模块数 %d < %d" % (cur["modules"], MIN_MODULES))
    return new


def _new_with_debt(cur, debt, strict):
    new = []
    for k, v in cur["files"].items():
        if k not in debt["files"] or v > debt["files"][k]:
            new.append("文件行数新增/恶化 %s: %d（账本 %s）" % (k, v, debt["files"].get(k)))
    dmap = {f[1]: f[2] for f in debt["funcs"]}  # 按函数名记账：搬文件不算新增
    for rel, name, ln in cur["funcs"]:
        if dmap.get(name, 0) < ln:
            new.append("函数行数新增/恶化 %s:%s %d（账本 %s）" % (rel, name, ln, dmap.get(name)))
    if debt["modules"] >= MIN_MODULES and cur["modules"] < MIN_MODULES:
        new.append("模块数下降 %d < %d" % (cur["modules"], MIN_MODULES))
    if strict and (cur["files"] or cur["funcs"] or cur["modules"] < MIN_MODULES):
        new.append("STRICT: 旧账未清零（files=%d funcs=%d modules=%d）"
                   % (len(cur["files"]), len(cur["funcs"]), cur["modules"]))
    return new


def gate(pkg, strict):
    cur, errs = scan(pkg)
    debt = load_debt(pkg)
    new = _new_without_debt(cur) if debt is None else _new_with_debt(cur, debt, strict)
    print("[quality] 模块数=%d 文件超限=%d 函数超限=%d 新增违规=%d"
          % (cur["modules"], len(cur["files"]), len(cur["funcs"]), len(new)))
    for e in new + errs:
        print("  - " + e)
    return (1 if (new or errs) else 0)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("package")
    ap.add_argument("--record", action="store_true", help="重录 golden 基线（等于改判据，须单独评审）")
    ap.add_argument("--strict", action="store_true", help="要求旧账清零（最后一个切片用）")
    args = ap.parse_args()
    rc = 0
    cmd = [sys.executable, "-m", "compileall", "-q", os.path.join("packages", args.package)]
    r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    print("[compile] rc=%d %s" % (r.returncode, (r.stdout + r.stderr).strip()[:300]))
    rc |= (r.returncode != 0)
    cmd = [sys.executable, os.path.join("tests", "golden", "run_matrix.py"), args.package]
    if args.record:
        cmd.append("--record")
    r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    print("[golden] " + (r.stdout.strip().splitlines() or ["<no output>"])[-1])
    rc |= (r.returncode != 0)
    rc |= gate(args.package, args.strict)
    print("SLICE-" + ("OK" if rc == 0 else "FAIL") + " " + args.package)
    return rc


if __name__ == "__main__":
    sys.exit(main())
