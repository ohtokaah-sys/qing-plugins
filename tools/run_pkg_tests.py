#!/usr/bin/env python3
"""跑 packages/*/tests/test_*.py 全部包级合成测试（stdlib-only，逐个 subprocess）。

退出码：任一包失败 → 1。输出每个包一行 + 汇总，便于 CI 判红定位。
"""

import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
TESTS = sorted((ROOT / "packages").glob("*/tests/test_*.py"))
SUMMARY = re.compile(r"SUMMARY pass=(\d+) fail=(\d+)")


def main():
    if not TESTS:
        print("FAIL 没有找到任何 packages/*/tests/test_*.py")
        return 1
    total_pass = total_fail = 0
    failed_pkgs = []
    for t in TESTS:
        pkg = t.parts[-3]
        r = subprocess.run([sys.executable, str(t)], capture_output=True, text=True)
        m = SUMMARY.search(r.stdout or "")
        p, f = (int(m.group(1)), int(m.group(2))) if m else (0, 0)
        total_pass += p
        total_fail += f
        ok = r.returncode == 0
        if not ok:
            failed_pkgs.append(pkg)
        print(f"{'PASS' if ok else 'FAIL'} {pkg:26s} checks pass={p} fail={f} rc={r.returncode}")
        if not ok:
            for line in (r.stdout or "").splitlines():
                if line.startswith("FAIL "):
                    print("     ", line)
    print(f"SUMMARY pkg_tests pass={total_pass} fail={total_fail} of {len(TESTS)} packages")
    return 0 if not failed_pkgs else 1


if __name__ == "__main__":
    sys.exit(main())
