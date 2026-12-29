"""t4b3e_selftest.py — 质量闸范围夹具（MF-6 关闭验证；不污染真实扫描树）。

临时树：只放 tools/quality_checks.py + tools/quality_thresholds.json + tools/gate 拷贝（无 packages）。
  - 干净 gate → rc=0 且 SUMMARY files == gate py 数（gate 不被当插件包）
  - 加超限函数 / 无 reason 宽 except / 高 CCN → rc!=0（硬红）
真实仓：--baseline + --thresholds --assert-debt → rc=0、files 含 gate、DEBT <= 7、baseline 无 tools/gate 条目。
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(HERE))


def _tmp_tree():
    td = tempfile.mkdtemp(prefix="gate_t4b3e_")
    os.makedirs(os.path.join(td, "tools"), exist_ok=True)
    shutil.copy2(os.path.join(REPO_ROOT, "tools", "quality_checks.py"), os.path.join(td, "tools", "quality_checks.py"))
    shutil.copy2(os.path.join(REPO_ROOT, "tools", "quality_thresholds.json"),
                 os.path.join(td, "tools", "quality_thresholds.json"))
    shutil.copytree(os.path.join(HERE), os.path.join(td, "tools", "gate"),
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    return td


def _run_qc(root, extra=()):
    return subprocess.run([sys.executable, os.path.join(root, "tools", "quality_checks.py"), "--root", root,
                           "--thresholds", os.path.join(root, "tools", "quality_thresholds.json"),
                           "--no-baseline"] + list(extra),
                          capture_output=True, text=True, timeout=180)


def _gate_py_count(root):
    n = 0
    for dp, dn, fn in os.walk(os.path.join(root, "tools", "gate")):
        dn[:] = [d for d in dn if d != "__pycache__"]
        n += sum(1 for f in fn if f.endswith(".py"))
    return n


def _write(root, rel, src):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        f.write(src)


LONG_FUNC = "def big():\n" + "".join("    x%d = %d\n" % (i, i) for i in range(90)) + "    return x0\n"
WIDE_EXCEPT = "def f():\n    try:\n        return 1\n    except Exception:\n        return 0\n"
HIGH_CCN = "def c(v):\n" + "".join("    if v == %d:\n        return %d\n" % (i, i) for i in range(20)) + "    return -1\n"


def _tmp_clean_case(rec):
    td = _tmp_tree()
    try:
        r0 = _run_qc(td)
        m = re.search(r"files=(\d+)", r0.stdout)
        nfiles = int(m.group(1)) if m else -1
        rec("clean_gate_tree_rc0", r0.returncode == 0 and nfiles == _gate_py_count(td) and nfiles >= 31,
            (r0.returncode, nfiles, _gate_py_count(td)))
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _tmp_negative_case(rec, name, rel, src):
    td2 = _tmp_tree()
    try:
        _write(td2, rel, src)
        r = _run_qc(td2)
        last = r.stdout.strip().splitlines()[-1] if r.stdout.strip() else r.stderr[-80:]
        rec(name, r.returncode != 0 and "FAIL" in r.stdout, (r.returncode, last))
    finally:
        shutil.rmtree(td2, ignore_errors=True)


def _real_repo_cases(rec):
    p = subprocess.run([sys.executable, os.path.join(REPO_ROOT, "tools", "quality_checks.py"), "--root", REPO_ROOT,
                        "--baseline", os.path.join(REPO_ROOT, "tools", "quality_baseline.json"),
                        "--thresholds", os.path.join(REPO_ROOT, "tools", "quality_thresholds.json"),
                        "--assert-debt"], capture_output=True, text=True, timeout=300)
    mf = re.search(r"files=(\d+)", p.stdout)
    md = re.search(r"DEBT now=(\d+) baseline=(\d+)", p.stdout)
    gate_n = _gate_py_count(REPO_ROOT)
    rec("real_repo_quality_rc0_includes_gate",
        p.returncode == 0 and mf is not None and int(mf.group(1)) >= gate_n and md is not None
        and int(md.group(1)) <= 7,
        (p.returncode, mf.group(1) if mf else None, md.group(0) if md else None))
    bl = json.load(open(os.path.join(REPO_ROOT, "tools", "quality_baseline.json"), encoding="utf-8"))
    rec("baseline_no_gate_entries", not any(k.startswith("tools/gate") for k in (bl.get("files") or {})),
        [k for k in (bl.get("files") or {}) if k.startswith("tools/gate")])


def main():
    cases = []

    def rec(name, ok, detail=""):
        cases.append((name, bool(ok), str(detail)[:200]))

    _tmp_clean_case(rec)
    _tmp_negative_case(rec, "long_function_red", "tools/gate/zz_bad_long.py", LONG_FUNC)
    _tmp_negative_case(rec, "wide_except_no_reason_red", "tools/gate/zz_bad_exc.py", WIDE_EXCEPT)
    _tmp_negative_case(rec, "high_ccn_red", "tools/gate/zz_bad_ccn.py", HIGH_CCN)
    _real_repo_cases(rec)

    failed = [c for c in cases if not c[1]]
    for name, ok, detail in cases:
        print("CASE %-42s %s  %s" % (name, "PASS" if ok else "FAIL", detail))
    print("T4B3E_SELFTEST total=%d pass=%d fail=%d" % (len(cases), len(cases) - len(failed), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
