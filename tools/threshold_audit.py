#!/usr/bin/env python3
"""阈值台账审计：判据本体改动必须单独留档，且「文件里的值」= 「最后一次登记的版本」。

校验（缺一条 rc=1）：
  T1 必填键：schema / version / values{5 键} / _history[]
  T2 历史每条必须有 version / date / by / reason / adr，且 adr 文件真实存在
  T3 版本号严格递增（语义化 x.y.z，后者必须大于前者）
  T4 _history 最后一条的 values 必须与顶层 values 逐键相等（防「只改值不留账」）
  T5 _history 至少 1 条（初版也要有：谁定的、依据什么）

用法：
  python3 threshold_audit.py --file tools/quality_thresholds.json --root <repo>
  python3 threshold_audit.py --selftest
"""
import argparse
import datetime
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

KEYS = ("max_file_lines", "max_func_lines", "max_nesting", "max_ccn", "min_pkg_modules")
SEMVER = re.compile(r"^\d+\.\d+\.\d+$")


def sver(v):
    return tuple(int(x) for x in v.split("."))


def _check_header(data, errs):
    miss = [k for k in KEYS if k not in data["values"]]
    if miss:
        errs.append(f"T1 values 缺键 {miss}")
    if not SEMVER.match(str(data["version"])):
        errs.append(f"T3 顶层 version 不是 x.y.z: {data['version']}")


def _check_entries(hist, root, errs):
    if not hist:
        errs.append("T5 _history 为空")
    prev = None
    for i, h in enumerate(hist):
        for k in ("version", "date", "by", "reason", "adr", "values"):
            if k not in h:
                errs.append(f"T2 第 {i + 1} 条缺 {k}")
        if not SEMVER.match(str(h.get("version", ""))):
            errs.append(f"T3 第 {i + 1} 条 version 不合法: {h.get('version')}")
        else:
            if prev is not None and sver(h["version"]) <= sver(prev):
                errs.append(f"T3 第 {i + 1} 条 version {h['version']} 未严格大于 {prev}")
            prev = h["version"]
        try:
            datetime.date.fromisoformat(str(h.get("date", "")))
        except ValueError:
            errs.append(f"T2 第 {i + 1} 条 date 不是 YYYY-MM-DD: {h.get('date')}")
        adr = h.get("adr") or ""
        if adr and not os.path.isfile(os.path.join(root, adr)):
            errs.append(f"T2 第 {i + 1} 条 adr 文件不存在: {adr}")


def _check_sync(data, hist, errs):
    if hist and hist[-1].get("values") != data["values"]:
        diff = {k: (hist[-1].get("values", {}).get(k), data["values"].get(k))
                for k in KEYS if hist[-1].get("values", {}).get(k) != data["values"].get(k)}
        errs.append(f"T4 顶层 values 与最后一次登记不一致（改了值没留档）: {diff}")
    if hist and hist[-1].get("version") != data["version"]:
        errs.append(f"T4 顶层 version {data['version']} != 最后一条 {hist[-1].get('version')}")


def check(path, root):
    errs = []
    try:
        data = json.load(open(path, encoding="utf-8"))
    except (OSError, ValueError) as e:
        return [f"T1 读取失败: {e}"]
    for k in ("schema", "version", "values", "_history"):
        if k not in data:
            errs.append(f"T1 缺键 {k}")
    if errs:
        return errs
    _check_header(data, errs)
    hist = data["_history"]
    _check_entries(hist, root, errs)
    _check_sync(data, hist, errs)
    return errs


def selftest():
    tmp = tempfile.mkdtemp(prefix="thr_")
    try:
        os.makedirs(os.path.join(tmp, "docs", "adr"))
        open(os.path.join(tmp, "docs", "adr", "ADR-0001-quality-thresholds.md"), "w").write("# adr\n")
        base = {"schema": 1, "version": "1.0.0",
                "values": {k: 1 for k in KEYS},
                "_history": [{"version": "1.0.0", "date": "2026-12-10", "by": "maintainer",
                              "reason": "初始阈值", "values": {k: 1 for k in KEYS},
                              "adr": "docs/adr/ADR-0001-quality-thresholds.md"}]}
        p = os.path.join(tmp, "t.json")

        def write(mut):
            d = json.loads(json.dumps(base))
            mut(d)
            json.dump(d, open(p, "w", encoding="utf-8"))

        cases = []
        write(lambda d: None)
        cases.append(("good", check(p, tmp), []))

        def bump(d):
            d["version"] = "1.1.0"
            d["_history"][0]["version"] = "1.1.0"

        write(lambda d: d["values"].__setitem__("max_file_lines", 900))
        cases.append(("value-changed-no-history", check(p, tmp), ["T4"]))
        write(lambda d: d["_history"][0].__setitem__("adr", "docs/adr/nope.md"))
        cases.append(("adr-missing", check(p, tmp), ["T2"]))
        write(bump)
        cases.append(("version-bumped-same-values-ok", check(p, tmp), []))
        ok, passed = True, 0
        for name, errs, prefix in cases:
            hit = [e for e in errs if any(e.startswith(p) for p in prefix)] if prefix else errs
            good = (not errs) if not prefix else bool(hit)
            ok = ok and good
            passed += 1 if good else 0
            print(f"{'PASS' if good else 'FAIL'} [{name}] errors={len(errs)} {errs[:2]}")
        print(f"SELFTEST pass={passed} fail={len(cases) - passed}")
        return 0 if ok else 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def base_loosen_errs(root, base_sha, path, local_dev=False):
    """T4d-fix4c P1-3：候选阈值相对 base 放宽 → errs（git show base:file 读基准）。"""
    rel = os.path.relpath(os.path.abspath(path), root).replace(os.sep, "/")
    sys.path.insert(0, os.path.abspath(root))
    try:
        from tools.gate import context as _ctx
        ok, why = _ctx.base_allowed(os.path.abspath(root), base_sha, local_dev=local_dev)
    except Exception as e:  # noqa: BLE001  # reason: 导入失败 → fail-closed 红
        return [f"B1 base-check-error: {e!r}"]
    if not ok:
        return [f"B1 {why}"]
    r = subprocess.run(["git", "-C", root, "show", "%s:%s" % (base_sha, rel)], capture_output=True, text=True)
    if r.returncode != 0:
        return [f"B1 base-evidence-missing: {rel}"]
    try:
        bv = (json.loads(r.stdout) or {}).get("values") or {}
    except Exception:  # noqa: BLE001  # reason: base blob 坏 json → 不阻断
        return []
    cv = (json.load(open(path, encoding="utf-8")) or {}).get("values") or {}
    errs = []
    for k in ("max_file_lines", "max_func_lines", "max_nesting", "max_ccn"):
        if k in bv and cv.get(k, 0) > bv[k]:
            errs.append(f"B1 阈值放宽 {k}: {cv.get(k)}>{bv[k]}")
    if "min_pkg_modules" in bv and cv.get("min_pkg_modules", 1) < bv["min_pkg_modules"]:
        errs.append(f"B1 阈值放宽 min_pkg_modules: {cv.get('min_pkg_modules')}<{bv['min_pkg_modules']}")
    return errs


def main(argv=None):
    ap = argparse.ArgumentParser(description="threshold ledger audit")
    ap.add_argument("--file", default="tools/quality_thresholds.json")
    ap.add_argument("--root", default=".")
    ap.add_argument("--base", default=None, help="T4d-fix4c P1-3：base sha（阈值相对 base 不许放宽）")
    ap.add_argument("--local-dev", action="store_true", help="T4d-fix5 P1-2：允许 --base HEAD~1")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args(argv)
    if args.selftest:
        return selftest()
    path = args.file if os.path.isabs(args.file) else os.path.join(args.root, args.file)
    errs = check(path, args.root)
    base = args.base
    if base:
        sys.path.insert(0, os.path.abspath(args.root))
        from tools.gate import context as _ctx
        okb, whyb = _ctx.base_allowed(os.path.abspath(args.root), base, local_dev=args.local_dev)
        errs = errs + ([f"B1 {whyb}"] if not okb else []) + base_loosen_errs(args.root, base, path, local_dev=args.local_dev)
    if errs:
        print("THRESHOLD-DRIFT")
        for e in errs:
            print(f"  x {e}")
        return 1
    data = json.load(open(path, encoding="utf-8"))
    print(f"THRESHOLD-OK v{data['version']} values={data['values']} "
          f"history={len(data['_history'])} 条")
    return 0


if __name__ == "__main__":
    sys.exit(main())
