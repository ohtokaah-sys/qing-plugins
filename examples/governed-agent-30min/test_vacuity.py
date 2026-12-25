#!/usr/bin/env python3
"""VACUITY 断言下限夹具（迭代6-Q S2）。

钉住两条「空集合就算过」的假绿：

  1. metrics.compare(actual, expect={}) —— 旧实现 `tuple()` ⇒ checks 0/0 判通过。
     现在必须红（返回一条 expect_keys 失败 Check）；要空表得显式 allow_empty="理由"。
  2. path_audit.classify([], ...) —— 旧实现 0 条记录 ⇒ missing=[] ⇒ PATHS OK。
     现在必须红（records=0 ⇒ ok=False）；且 expected 必须 ⊆ 实际观测到的读取，
     文件在盘上但没读也算 missing（不再用 Path.is_file() 顶账）。

正例（正常输入全绿）同跑，证明不是「一律红」的纸老虎。

用法：python3 examples/governed-agent-30min/test_vacuity.py   （0=绿 / 1=红）
"""
from __future__ import annotations

import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.append(str(HERE))

import metrics  # noqa: E402
import path_audit  # noqa: E402


def _check(name: str, cond: bool, detail: str, failures: list[str]) -> None:
    if cond:
        print(f"PASS {name} | {detail}")
    else:
        failures.append(f"{name}: {detail}")
        print(f"FAIL-DETAIL {name} | {detail}")


def main() -> int:
    failures: list[str] = []
    total = 0

    # 1a) 负例：expect 空 dict 必须红
    checks = metrics.compare({"x": 1}, {})
    total += 1
    _check("metrics.empty-expect-red",
           len(checks) == 1 and not checks[0].ok and checks[0].name == "expect_keys",
           f"checks={[(c.name, c.ok) for c in checks]}", failures)

    # 1b) 负例：只剩注释键（_note）也算空
    checks = metrics.compare({"x": 1}, {"_note": "说明", "note": "说明"})
    total += 1
    _check("metrics.comment-only-red", len(checks) == 1 and not checks[0].ok,
           f"checks={[(c.name, c.ok) for c in checks]}", failures)

    # 1c) 正例：有可比对键且值一致 → 全绿
    checks = metrics.compare({"x": 1, "y": "a"}, {"x": 1, "y": "a"})
    total += 1
    _check("metrics.normal-green", len(checks) == 2 and all(c.ok for c in checks),
           f"checks={[(c.name, c.ok) for c in checks]}", failures)

    # 1d) 显式 allow_empty 带理由才允许空表（豁免必须有字面理由）
    checks = metrics.compare({"x": 1}, {}, allow_empty="本节刻意不设期望值（理由示例）")
    total += 1
    _check("metrics.allow-empty-with-reason", checks == (),
           f"checks={checks}", failures)
    checks = metrics.compare({"x": 1}, {}, allow_empty="   ")
    total += 1
    _check("metrics.blank-reason-not-enough", len(checks) == 1 and not checks[0].ok,
           f"checks={[(c.name, c.ok) for c in checks]}", failures)

    # 2) path_audit：临时假仓（本机 gettempdir 的兄弟都行，只要不是解释器目录）
    repo = Path(tempfile.mkdtemp(prefix="vacuity-repo-"))
    target = repo / "expected.txt"
    target.write_text("x", encoding="utf-8")

    # 2a) 负例：0 条记录必须红（哪怕 expected 空）
    report = path_audit.classify([], repo, [])
    total += 1
    _check("paths.zero-records-red", report.records == 0 and not report.ok,
           f"records={report.records} ok={report.ok}", failures)

    # 2b) 负例：文件在盘上但没被读到 ⇒ expected_missing 非空、红
    report = path_audit.classify([], repo, [target])
    total += 1
    _check("paths.expected-unobserved-red",
           report.records == 0 and str(target) in report.expected_missing and not report.ok,
           f"missing={report.expected_missing} ok={report.ok}", failures)

    # 2c) 负例：读了别的文件、期望的那个没读 ⇒ 仍红
    other = repo / "other.txt"
    other.write_text("y", encoding="utf-8")
    report = path_audit.classify([str(other)], repo, [target])
    total += 1
    _check("paths.expected-subset-red",
           report.records == 1 and str(target) in report.expected_missing and not report.ok,
           f"missing={report.expected_missing} ok={report.ok}", failures)

    # 2d) 正例：期望路径 ⊆ 实际读取、无仓外 ⇒ 绿
    report = path_audit.classify([str(target), str(other)], repo, [target])
    total += 1
    _check("paths.normal-green",
           report.records == 2 and report.ok and not report.expected_missing,
           f"records={report.records} ok={report.ok} outside={report.outside}", failures)

    n_fail = 1 if failures else 0
    print(f"CASES pass={total - len([f for f in failures])} fail={len(failures)} skip=0 of {total}")
    if failures:
        print("FATAL " + "; ".join(failures))
    return n_fail


if __name__ == "__main__":
    sys.exit(main())
