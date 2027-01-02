#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""`make test` 的四段回归 —— 本文件是唯一实现（Makefile 的 `test` 目标与 `ci_entry.py --only test`
都转发到这里，谁都不许另写一套）。

为什么有它：这四段原来写在 Makefile 的 recipe 里（shell 拼 rc），于是「跑回归」这件事硬依赖 make。
Windows 上没装 make 时 `tools/gen_baseline.py` 直接 `FileNotFoundError: 'make'`（Windows 无 make 环境实测）。
把四段收进纯标准库 Python 后，基线生成不再需要 make；判据（哪四段、什么顺序、怎么汇总 rc）
也只在这里写一次，Makefile 只是转发，不会各写一套。

四段各自执行：前一段红不阻断后面的段（「四段均已执行，未被前一段短路」），最后按汇总 rc 退出。
末段两行 `SUMMARY make-test …` 的格式与旧 Makefile recipe 逐字相同 ——
`docs/TEST_BASELINE.md` 的「原始 SUMMARY」块直接引用它们，改字会让基线重录出无谓 diff。
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PY = sys.executable or "python3"

# (序号, 汇总标签, 人读标题, 命令)。改这里 = 改判据：必须同步重录 docs/TEST_BASELINE.md。
SEGMENTS = (
    (1, "legacy", "legacy 脚本回归", ["tools/run_tests.py"]),
    (2, "contracts", "9 包合成夹具契约", ["tests/pkg/test_package_contracts.py"]),
    (3, "pkg_tests", "包级冒烟", ["tools/run_pkg_tests.py"]),
    (4, "privacy", "隐私规则正负矩阵", ["tools/privacy_scan.py", "--selftest"]),
)


def main() -> int:
    rcs = []
    for idx, _tag, title, cmd in SEGMENTS:
        print("== [%d/%d] %s：python3 %s ==" % (idx, len(SEGMENTS), title, " ".join(cmd)),
              flush=True)
        rcs.append(subprocess.run([PY] + cmd, cwd=str(ROOT)).returncode)
    print("== 跑过什么：[1]legacy 回归 [2]9 包契约 [3]包级冒烟 [4]隐私规则自检"
          "（四段均已执行，未被前一段短路）", flush=True)
    print("SUMMARY make-test segments=%d %s"
          % (len(SEGMENTS), " ".join("rc%d_%s=%d" % (s[0], s[1], rc)
                                     for s, rc in zip(SEGMENTS, rcs))), flush=True)
    if any(rc != 0 for rc in rcs):
        print("SUMMARY make-test FAIL（按汇总 RC 退出；未通过的段看上面 rc）", flush=True)
        return 1
    print("SUMMARY make-test PASS（四段全部 rc=0）", flush=True)
    return 0


if __name__ == "__main__":
    import pathlib as _pl
    _d = _pl.Path(__file__).resolve().parent
    while not (_d / "tools" / "gate" / "step_result.py").exists() and _d != _d.parent:
        _d = _d.parent
    _tp = str(_d / "tools")
    if _tp not in sys.path:
        sys.path.append(_tp)
    from gate.step_result import emit_step_from_rc
    sys.exit(emit_step_from_rc("test", main(), total=1))
