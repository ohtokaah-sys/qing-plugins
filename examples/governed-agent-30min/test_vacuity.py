#!/usr/bin/env python3
"""VACUITY 断言下限夹具（迭代6-Q S2）。

钉住两条「空集合就算过」的假绿：

  1. metrics.compare(actual, expect={}) —— 旧实现 `tuple()` ⇒ checks 0/0 判通过。
     现在必须红（返回一条 expect_keys 失败 Check）；`allow_empty` 口已移除（传即 TypeError），
     `min_checks=0` 也按地板 1 处理。未知键与 null 断言（`{"unknown": null}` / `{"x": null}`）
     必须红（迭代7-Q：旧实现 actual.get(...) == None 让 1/1 假绿）。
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


def _schema(*keys: str) -> dict:
    """迭代8-R3：metrics.compare 的 schema 已必填 —— 夹具用最小 schema（列允许的 base 名）。"""
    return {"required_keys": list(keys), "non_comparable_keys": ["note"]}


def _check(name: str, cond: bool, detail: str, failures: list[str]) -> None:
    if cond:
        print(f"PASS {name} | {detail}")
    else:
        failures.append(f"{name}: {detail}")
        print(f"FAIL-DETAIL {name} | {detail}")


def _prepare_cli_tmp() -> tuple[Path, Path]:
    """复制最小仓到 /tmp（只读真仓）；返回 (tmp_root, example_dir)。"""
    import shutil

    repo = HERE.parents[1]
    tmp = Path(tempfile.mkdtemp(prefix="vacuity-cli-"))
    ex = tmp / "examples" / "governed-agent-30min"
    shutil.copytree(HERE, ex)
    for rel in ("_gate_loader.py", "packages/destructive-gate/patterns.json",
                "tools/schemas/metrics_expect.schema.json",
                "tools/gate/__init__.py", "tools/gate/step_result.py"):
        dst = tmp / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(repo / rel, dst)
    return tmp, ex


def _cli_check_in_tmp(expect_payload: dict | None = None):
    """在临时仓副本里跑 run.py --check；只读真仓，改 expect 只改副本。"""
    import json
    import shutil
    import subprocess

    tmp, ex = _prepare_cli_tmp()
    try:
        if expect_payload is not None:
            (ex / "expect.json").write_text(json.dumps(expect_payload), encoding="utf-8")
        return subprocess.run([sys.executable, "run.py", "--check"], cwd=str(ex),
                              stdin=subprocess.DEVNULL, capture_output=True, text=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _cli_check_with_open_stdin(timeout: float = 15.0) -> bool:
    """回归 T12-3：调用方 stdin 保持打开时 --check 仍须有限时间返回（不得被 jq 读挂）。"""
    import shutil
    import subprocess

    tmp, ex = _prepare_cli_tmp()
    proc = subprocess.Popen([sys.executable, "run.py", "--check"], cwd=str(ex),
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True)
    try:
        try:
            proc.wait(timeout=timeout)
            return proc.returncode == 0
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            return False
    finally:
        if proc.stdin is not None:
            proc.stdin.close()
        shutil.rmtree(tmp, ignore_errors=True)


def main() -> int:
    failures: list[str] = []
    total = 0

    # 1a) 负例：expect 空 dict 必须红
    checks = metrics.compare({"x": 1}, {}, schema=_schema("x"))
    total += 1
    _check("metrics.empty-expect-red",
           len(checks) == 1 and not checks[0].ok and checks[0].name == "expect_keys",
           f"checks={[(c.name, c.ok) for c in checks]}", failures)

    # 1b) 负例：只剩注释键（_note）也算空
    checks = metrics.compare({"x": 1}, {"_note": "说明", "note": "说明"}, schema=_schema("x"))
    total += 1
    _check("metrics.comment-only-red", len(checks) == 1 and not checks[0].ok,
           f"checks={[(c.name, c.ok) for c in checks]}", failures)

    # 1c) 正例：有可比对键且值一致 → 全绿
    checks = metrics.compare({"x": 1, "y": "a"}, {"x": 1, "y": "a"}, schema=_schema("x", "y"))
    total += 1
    _check("metrics.normal-green", len(checks) == 2 and all(c.ok for c in checks),
           f"checks={[(c.name, c.ok) for c in checks]}", failures)

    # 1d) 迭代7-Q：allow_empty 口已移除（传即 TypeError）；min_checks=0 也不能放行空表
    try:
        metrics.compare({"x": 1}, {}, schema=_schema("x"),
                        **{"allow_empty": "本节刻意不设期望值（理由示例）"})  # type: ignore[call-arg]
        allow_empty_gone = False
    except TypeError:
        allow_empty_gone = True
    total += 1
    _check("metrics.allow-empty-kwarg-rejected", allow_empty_gone,
           f"TypeError raised={allow_empty_gone}", failures)
    checks = metrics.compare({"x": 1}, {}, min_checks=0, schema=_schema("x"))
    total += 1
    _check("metrics.min-checks-zero-still-red", len(checks) == 1 and not checks[0].ok,
           f"checks={[(c.name, c.ok) for c in checks]}", failures)

    # 1e) 迭代7-Q：未知键 + null ⇒ 必红（旧实现 1/1 假绿）；null 断言已知键也必红
    checks = metrics.compare({"x": 1}, {"not_a_metric": None}, schema=_schema("not_a_metric"))
    total += 1
    _check("metrics.unknown-null-red",
           len(checks) >= 1 and not all(c.ok for c in checks)
           and any(c.name == "not_a_metric" and not c.ok for c in checks),
           f"checks={[(c.name, c.ok, c.actual, c.expect) for c in checks]}", failures)
    checks = metrics.compare({"x": 1}, {"x": None}, schema=_schema("x"))
    total += 1
    _check("metrics.null-assertion-red",
           len(checks) >= 1 and not all(c.ok for c in checks),
           f"checks={[(c.name, c.ok) for c in checks]}", failures)
    checks = metrics.compare({"x": 1}, {"x_min": 0, "x_max": 5}, schema=_schema("x"))
    total += 1
    _check("metrics.bounded-normal-green", len(checks) == 2 and all(c.ok for c in checks),
           f"checks={[(c.name, c.ok) for c in checks]}", failures)
    checks = metrics.compare({"x": 1}, {"missing_min": 0}, schema=_schema("missing"))
    total += 1
    _check("metrics.bounded-unknown-key-red", len(checks) == 1 and not checks[0].ok,
           f"checks={[(c.name, c.ok) for c in checks]}", failures)
    # 1e-2) 迭代8-R3：schema 必填 —— 裸调用 compare(a, e) 直接 TypeError（不再静默降级成只比值）
    try:
        metrics.compare({"x": 1}, {"x": 1})  # type: ignore[call-arg]
        schema_required = False
    except TypeError:
        schema_required = True
    total += 1
    _check("metrics.schema-required-typeerror", schema_required,
           f"TypeError raised={schema_required}", failures)

    # 1f) 迭代7-Q：CLI --check 夹具（未知键+null 的 expect ⇒ RC≠0；正常 expect ⇒ RC=0）
    # T12-3 收尾：在临时仓副本里改 expect.json，绝不写本仓跟踪文件（否则本地备份钩子生成 .bak，
    # 污染后续 selftest 的临时仓副本）。
    r_bad = _cli_check_in_tmp({"not_a_metric": None})
    total += 1
    _check("cli.unknown-null-expect-rc-nonzero", r_bad.returncode != 0,
           f"rc={r_bad.returncode} tail={r_bad.stdout.strip().splitlines()[-1] if r_bad.stdout.strip() else ''}",
           failures)
    r_ok = _cli_check_in_tmp()
    total += 1
    _check("cli.normal-expect-green", r_ok.returncode == 0,
           f"rc={r_ok.returncode} tail={r_ok.stdout.strip().splitlines()[-1] if r_ok.stdout.strip() else ''}",
           failures)
    stdin_ok = _cli_check_with_open_stdin()
    total += 1
    _check("cli.open-stdin-does-not-hang", stdin_ok, f"returned rc=0={stdin_ok}", failures)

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
    import pathlib as _pl
    _d = _pl.Path(__file__).resolve().parent
    while not (_d / "tools" / "gate" / "step_result.py").exists() and _d != _d.parent:
        _d = _d.parent
    _tp = str(_d / "tools")
    if _tp not in sys.path:
        sys.path.append(_tp)
    from gate.step_result import emit_step_from_rc
    sys.exit(emit_step_from_rc("governed-demo", main(), total=1))
