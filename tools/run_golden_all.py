#!/usr/bin/env python3
"""跑全部包的 golden 矩阵（单入口，供 make golden 与 make ci 共用）。

为什么单列：`make ci` 必须覆盖 golden，否则「ci 绿」会被读成「全部绿」——这正是外部评审
B-新-2 指出的「有目标、无执法」。把循环收进一个脚本，Makefile 和 ci_checks 都调它。
"""

import json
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
    bad, skipped = [], []
    for pkg in pkgs:
        man = json.loads((GDIR / pkg / "manifest.json").read_text(encoding="utf-8"))
        if man.get("env_restricted"):
            # 显式 SKIP：用例依赖私有配置/本机门禁，公开环境不可复现。不算通过、不算失败，但必须可见。
            print(f"{pkg:26s} SKIP(env) {man.get('env_reason', '')[:70]}")
            skipped.append(pkg)
            continue
        r = subprocess.run([sys.executable, str(RUNNER), pkg], capture_output=True, text=True)
        line = ((r.stdout or "") + (r.stderr or "")).strip().splitlines()
        tail = line[-1][:80] if line else ""
        print(f"{pkg:26s} {'OK ' if r.returncode == 0 else 'FAIL'} {tail}")
        if r.returncode != 0:
            for line in line[-6:]:
                print("    |", line[:160])
        if r.returncode != 0:
            bad.append(pkg)
    print(f"SUMMARY golden packages={len(pkgs)} ran={len(pkgs)-len(skipped)} "
          f"skip_env={len(skipped)} fail={len(bad)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
