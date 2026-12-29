#!/usr/bin/env python3
"""跑全部包的 golden 矩阵（单入口，供 make golden 与 make ci 共用）。

为什么单列：`make ci` 必须覆盖 golden，否则「ci 绿」会被读成「全部绿」——这正是外部评审
B-新-2 指出的「有目标、无执法」。把循环收进一个脚本，Makefile 和 ci_checks 都调它。

## 退化输入保护（2026-12-13 外部评审 Kimi B2）

原实现 `return 1 if bad else 0`：9 个包全部 SKIP 时 rc=0 —— 等于「一条用例都没跑」也报绿，
是纸门。现在四条独立判据，任一命中即非 0：

| 退化形态 | 判据 | rc |
|:--|:--|:--|
| 空集合：一个 manifest 都没有 | `pkgs` 为空 | 1 |
| 清单被清空/改名（包在、manifest 不在） | `packages/*/plugin.yaml` 与 manifest 集合不相等 | 1 |
| 全部 SKIP / 一条用例没跑 | `ran == 0` 或 `skip_env == len(pkgs)` | 3 |
| 包在跑但 manifest 里 0 条 case | 逐包 `len(cases) == 0` | 1 |
| 有包真跑但红了 | `bad` 非空 | 1 |

`GOLDEN_FORCE_SKIP=1` 是演练开关：把每个包都当 SKIP，用来验收「全 SKIP 必须红」这条判据
本身没坏（只在手动退化演练里用，CI 不设）。
"""

import json
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
RUNNER = ROOT / "tests" / "golden" / "run_matrix.py"
GDIR = ROOT / "tools" / "golden"
PDIR = ROOT / "packages"

RC_FAIL = 1
RC_DEGENERATE = 3     # 退化输入：没有一条用例真的跑过
FORCE_SKIP = os.environ.get("GOLDEN_FORCE_SKIP", "").strip().lower() in ("1", "all", "true", "yes")


def _plugin_packages():
    """仓里真实存在的包（以 plugin.yaml 为准），用于发现「manifest 被删」这种清单退化。"""
    return sorted(p.name for p in PDIR.iterdir() if (p / "plugin.yaml").is_file())


def _check_pkg(pkg, bad, skipped):
    """跑一个包，命中 SKIP / 空清单 / 失败时把包名记进 skipped/bad。

    返回「真正执行过的 case 数」——SKIP 的包返回 0。原实现把 SKIP 包的 n_cases 也计进
    cases，于是 `GOLDEN_FORCE_SKIP=1` 全 SKIP 时 SUMMARY 仍是 `cases=77`，跟「cases=已执行
    用例数」这个口径自相矛盾（77 条一条都没跑）。SKIP 的用例数改由 skip_env 的包数体现，
    cases 只算真跑了的分母：全 SKIP 时 cases=0，让本文件下面的退化判据直接生效。
    """
    man = json.loads((GDIR / pkg / "manifest.json").read_text(encoding="utf-8"))
    n_cases = len(man.get("cases") or [])
    if FORCE_SKIP or man.get("env_restricted"):
        # 显式 SKIP：用例依赖私有配置/本机门禁，公开环境不可复现。不算通过、不算失败，但必须可见。
        why = man.get("env_reason", "")[:60] if not FORCE_SKIP else "GOLDEN_FORCE_SKIP 演练"
        print(f"{pkg:26s} SKIP(env) {why}")
        skipped.append(pkg)
        return 0
    if n_cases == 0:
        # 空清单：包在跑，但 manifest 里一条 case 都没有 ⇒ 同样是「没跑」
        print(f"{pkg:26s} FAIL manifest 里 0 条 case（空集合不能算通过）")
        bad.append(pkg)
        return n_cases
    r = subprocess.run([sys.executable, str(RUNNER), pkg], capture_output=True, text=True)
    line = ((r.stdout or "") + (r.stderr or "")).strip().splitlines()
    tail = line[-1][:80] if line else ""
    print(f"{pkg:26s} {'OK ' if r.returncode == 0 else 'FAIL'} {tail}")
    if r.returncode != 0:
        for ln in line[-6:]:
            print("    |", ln[:160])
        bad.append(pkg)
    return n_cases


def main():
    pkgs = sorted(p.name for p in GDIR.iterdir()
                  if p.is_dir() and (p / "manifest.json").exists())
    if not pkgs:
        print("FAIL 没有找到任何 golden manifest —— 一条用例都没跑，不能算通过")
        return RC_FAIL
    orphans = [p for p in _plugin_packages() if p not in pkgs]
    if orphans:
        print(f"FAIL 包存在但没有 golden manifest：{orphans} —— 清单被删/改名，用例静默减少")
        return RC_FAIL

    bad, skipped, cases_total = [], [], 0
    for pkg in pkgs:
        cases_total += _check_pkg(pkg, bad, skipped)

    ran = len(pkgs) - len(skipped)
    print(f"SUMMARY golden packages={len(pkgs)} ran={ran} skip_env={len(skipped)} "
          f"cases={cases_total} fail={len(bad)}")
    if bad:
        print(f"FAIL {len(bad)} 个包 golden 不过或为空清单：{bad}")
        return RC_FAIL
    if ran == 0 or len(skipped) == len(pkgs):
        print("FAIL 退化输入：全部包被 SKIP（ran==0 / skip_env==packages）—— "
              "等价于零用例执行，必须红；确认 env_restricted 是否被误标")
        return RC_DEGENERATE
    if cases_total == 0:
        print("FAIL 退化输入：所有 manifest 的 case 合计为 0 —— 一条用例都没跑，必须红")
        return RC_DEGENERATE
    return 0


if __name__ == "__main__":
    sys.exit(main())
