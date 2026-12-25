#!/usr/bin/env python3
"""quality_checks.py 的自测：好样本必须绿、坏样本必须红、旧账棘轮必须拦「变差」。

跑法：python3 selftest.py --gate ./quality_checks.py
退出码 0 = 全部用例符合预期。
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile

GOOD_MOD = '"""ok module."""\n\n\ndef add(a, b):\n    return a + b\n'
LONG_FUNC = '"""long."""\n\n\ndef too_long():\n' + "".join(
    f"    x{i} = {i}\n" for i in range(90)) + "    return x0\n"
WIDE_OK = ('"""wide but documented."""\n\n\ndef f():\n    try:\n        return 1\n'
           '    except Exception:  # reason: 上层统一兜底，调用方已判 None\n        return None\n')
WIDE_BAD = '"""wide, no reason."""\n\n\ndef g():\n    try:\n        return 1\n    except Exception:\n        return None\n'
BARE_BAD = 'def h():\n    try:\n        pass\n    except:\n        pass\n'


def build(root, files, with_tests=True):
    pkg = os.path.join(root, "packages", "demo-pkg")
    os.makedirs(pkg, exist_ok=True)
    open(os.path.join(pkg, "plugin.yaml"), "w").write("name: demo\n")
    open(os.path.join(pkg, "README.md"), "w").write("# demo\n")
    open(os.path.join(pkg, "__init__.py"), "w").write(GOOD_MOD)
    for name, body in files.items():
        open(os.path.join(pkg, name), "w").write(body)
    if with_tests:
        os.makedirs(os.path.join(pkg, "tests"), exist_ok=True)
        open(os.path.join(pkg, "tests", "test_smoke.py"), "w").write("assert True\n")


def run(gate, root, *extra, quiet=True):
    cmd = [sys.executable, gate, "--root", root] + (["--quiet"] if quiet else []) + list(extra)
    r = subprocess.run(cmd, capture_output=True, text=True)
    return r.returncode, (r.stdout or "") + (r.stderr or "")


def case(gate, name, files, expect_rc, extra=(), baseline=None, with_tests=True, expect_sub=None):
    tmp = tempfile.mkdtemp(prefix="qc_")
    try:
        build(tmp, files, with_tests)
        args = list(extra)
        if baseline:
            bp = os.path.join(tmp, "baseline.json")
            json.dump(baseline, open(bp, "w"))
            args += ["--baseline", bp]
        rc, out = run(gate, tmp, *args, quiet=(expect_sub is None))
        ok = rc == expect_rc and (expect_sub is None or expect_sub in out)
        hit = [l for l in out.splitlines() if l.startswith(("FAIL", "SUMMARY", "WARN(lenient)"))]
        print(f"{'PASS' if ok else 'FAIL'} [{name}] rc={rc} expect={expect_rc} | "
              f"{' ; '.join(hit)[:260]}")
        return ok
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def split_body(stmts=84, extra_funcs=4):
    """KL-12 夹具用：一个 86 行大函数（func_max=86>80 仍违规）+ 若干小函数撑 file_lines。"""
    s = '"""split."""\n\n\ndef big():\n' + "".join(
        f"    x{i} = {i}\n" for i in range(stmts)) + "    return x0\n"
    for j in range(extra_funcs):
        s += f"\n\ndef f{j}():\n    return {j}\n"
    return s


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--gate", default=os.path.join(os.path.dirname(__file__), "quality_checks.py"))
    args = ap.parse_args()
    g = os.path.abspath(args.gate)
    bl_same = {"files": {"packages/demo-pkg/c.py": {"file_lines": 200, "func_max": 92,
                                                   "wide_except": 0}},
               "fixtures_exempt": {}}
    bl_worse = {"files": {"packages/demo-pkg/c.py": {"file_lines": 10, "func_max": 80,
                                                     "wide_except": 0}},
                "fixtures_exempt": {}}
    results = [
        # 1 合规新包：3 模块 + 短函数 + 带 reason 的宽 except + 夹具 → 绿
        case(g, "clean-new-package", {"a.py": GOOD_MOD, "b.py": GOOD_MOD, "c.py": WIDE_OK}, 0),
        # 2 新包出现 90 行函数 → 红
        case(g, "new-90line-func", {"a.py": GOOD_MOD, "b.py": GOOD_MOD, "c.py": LONG_FUNC}, 1),
        # 3 新包出现无 reason 的宽 except → 红
        case(g, "new-wide-except-no-reason",
             {"a.py": GOOD_MOD, "b.py": WIDE_BAD, "c.py": GOOD_MOD}, 1),
        # 4 裸 except → 红
        case(g, "new-bare-except", {"a.py": GOOD_MOD, "b.py": BARE_BAD, "c.py": GOOD_MOD}, 1),
        # 5 单文件包（<3 模块）→ 红
        case(g, "single-module-pkg", {"a.py": GOOD_MOD}, 1),
        # 6 旧账已登记且未变差 → 绿
        case(g, "grandfathered-same", {"a.py": GOOD_MOD, "b.py": GOOD_MOD, "c.py": LONG_FUNC},
             0, baseline=bl_same),
        # 7 旧账登记但文件变差（函数更长）→ 红
        case(g, "grandfathered-worse",
             {"a.py": GOOD_MOD, "b.py": GOOD_MOD,
              "c.py": LONG_FUNC + "\ndef tail():\n    return 1\n"}, 1, baseline=bl_worse),
        # 8 无夹具且未登记 → 红
        case(g, "fixture-missing-unlisted",
             {"a.py": GOOD_MOD, "b.py": GOOD_MOD, "c.py": GOOD_MOD}, 1, with_tests=False),
    ]
    # KL-12 窄修 4 个双向夹具（负责人 2026-12-24 22:52 授权）
    split = split_body(84, 4)
    _L = len(split.splitlines())  # 当前 file_lines；func_max=86（>80 仍违规）
    _fm = 86
    _base = lambda fl, fm, debt: {
        "files": {"packages/demo-pkg/c.py": {"file_lines": fl, "func_max": fm, "wide_except": 0}},
        "fixtures_exempt": {}, "debt_totals": {"violations": debt}}
    files_split = {"a.py": GOOD_MOD, "b.py": GOOD_MOD, "c.py": split}
    results += [
        # ① 阴性绿：func_max 下降(95→86) + file_lines 小升 + wide_except 不升 + 全仓 debt 不升 → 绿 + WARN(lenient)
        case(g, "kl12-split-func-down-file-up-ok", files_split, 0,
             baseline=_base(_L - 5, 95, 1), expect_sub="WARN(lenient)"),
        # ② 阳性红：只有 file_lines↑（func_max 不变）→ 红 WORSE file_lines
        case(g, "kl12-only-file-lines-up-red", files_split, 1,
             baseline=_base(_L - 5, _fm, 1), expect_sub="WORSE file_lines="),
        # ③ 阳性红：全仓 debt_totals 上升（0→1）→ 红 debt-increased（且 file_lines 升不再豁免）
        case(g, "kl12-debt-totals-up-red", files_split, 1,
             baseline=_base(_L - 5, 95, 0), expect_sub="debt-increased"),
        # ④ 阳性红：func_max 上升（80→86）→ 红 WORSE func_max
        case(g, "kl12-func-max-up-red", files_split, 1,
             baseline=_base(_L, 80, 1), expect_sub="WORSE func_max="),
    ]
    bad = [i for i, ok in enumerate(results) if not ok]
    print(f"SELFTEST pass={len(results) - len(bad)} fail={len(bad)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
