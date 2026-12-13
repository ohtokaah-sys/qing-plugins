#!/usr/bin/env python3
"""跑全部包的 golden 矩阵（单入口，供 make golden 与 make ci 共用）。

为什么单列：`make ci` 必须覆盖 golden，否则「ci 绿」会被读成「全部绿」——这正是外部评审
B-新-2 指出的「有目标、无执法」。把循环收进一个脚本，Makefile 和 ci_checks 都调它。
"""

import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
RUNNER = ROOT / "tests" / "golden" / "run_matrix.py"
GDIR = ROOT / "tools" / "golden"


def main():
    pkgs = sorted(p.name for p in GDIR.iterdir()
                  if p.is_dir() and (p / "manifest.json").exists())
    if not pkgs:
        print("FAIL 没有找到任何 golden manifest")
        return 1
    bad = []
    for pkg in pkgs:
        r = subprocess.run([sys.executable, str(RUNNER), pkg], capture_output=True, text=True)
        line = ((r.stdout or "") + (r.stderr or "")).strip().splitlines()
        tail = line[-1][:80] if line else ""
        print(f"{pkg:26s} {'OK ' if r.returncode == 0 else 'FAIL'} {tail}")
        if r.returncode != 0:
            bad.append(pkg)
    print(f"SUMMARY golden packages={len(pkgs)} fail={len(bad)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
