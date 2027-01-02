#!/usr/bin/env python3
"""CLI 入口：解析参数 → 装配四层 → 打出 presenter 返回的字符串。计算里不 print。

用法：
  python3 run.py                  # 表 + SUMMARY
  python3 run.py --json           # 同一批数，机读
  python3 run.py --check          # 与 expect.json 比对，漂移 rc=1
  python3 run.py --selftest-paths # 列出运行期读到的路径，仓外读取则 rc=1
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
# 为什么动 sys.path：示例与仓根 _gate_loader 都是脚本式运行，没有安装成包。
# 用 append 而非 insert：insert 会让同名模块劫持搜索顺序。
sys.path.append(str(HERE))
sys.path.append(str(REPO_ROOT))

import compose_check  # noqa: E402
import fixtures  # noqa: E402
import gate_layer  # noqa: E402
import metrics  # noqa: E402
import path_audit  # noqa: E402
import presenters  # noqa: E402
import scenarios  # noqa: E402
from config import (COMMANDS_PATH, COMPOSE_PATH, EXPECT_PATH, HOUSEHOLD_PATH,  # noqa: E402
                    PATTERNS_PATH)

EXPECTED_READS = (PATTERNS_PATH, HOUSEHOLD_PATH, COMMANDS_PATH, EXPECT_PATH)
# 事故夹具只在 --check 里读（不进 _compute），所以不列入 EXPECTED_READS：
# --selftest-paths 的读取审计保持原样，不多一条、也不少一条。
INCIDENTS_PATH = HERE / "fixtures" / "incidents.json"


def _parse(argv: Sequence[str] | None) -> argparse.Namespace:
    """四个开关：默认表；JSON；比对；读取审计。"""
    parser = argparse.ArgumentParser(description="governed-agent 30 分钟切片")
    parser.add_argument("--json", action="store_true", help="输出 JSON")
    parser.add_argument("--check", action="store_true", help="与 expect.json 比对")
    parser.add_argument("--selftest-paths", action="store_true",
                        help="打印运行期实际读取的路径并断言都在仓库内")
    return parser.parse_args(argv)


def _compute() -> tuple[metrics.Metrics, tuple[metrics.Check, ...], gate_layer.PatternGate]:
    """装配 fixtures → scenarios → metrics 三层，返回数、判定与判据表闸。"""
    household, filler = fixtures.load_household()
    commands = fixtures.load_commands()
    gate = gate_layer.PatternGate.from_repo(REPO_ROOT)
    result = scenarios.run(household, filler, commands, gate)
    return result, metrics.compare(result.as_mapping(), fixtures.load_expect(),
                                   schema=metrics.load_expect_schema()), gate


def _selftest() -> int:
    """先装审计再算：算的过程读了哪些文件全部记下来分类；顺带查 compose 的挂载面与网络面。"""
    audit = path_audit.ReadAudit()
    with audit:
        _compute()
    reads = path_audit.classify(audit.paths, REPO_ROOT, EXPECTED_READS)
    compose = compose_check.inspect(COMPOSE_PATH)
    print(presenters.render_reads(reads, REPO_ROOT))
    print(presenters.render_compose(compose))
    return 0 if reads.ok and compose.ok else 1


def main(argv: Sequence[str] | None = None) -> int:
    """返回进程退出码：0 通过 / 1 漂移 / 2 环境不可用。"""
    args = _parse(argv)
    incident_report = None
    try:
        if args.selftest_paths:
            return _selftest()
        result, checks, gate = _compute()
        if args.check or args.json:
            # 事故夹具：与 slice 的 checks 分开计，读的是本目录 fixtures/incidents.json。
            # --json 也跑一遍，否则机读形态会缺 incidents，文本判红而 JSON 判绿各说各话。
            incident_report = scenarios.run_incidents(
                fixtures.read_json(INCIDENTS_PATH), gate)
    except (fixtures.FixtureError, FileNotFoundError, ImportError, KeyError, OSError) as exc:
        print("ERROR %s: %s" % (type(exc).__name__, exc))
        return 2
    failed = [check for check in checks if not check.ok]
    if args.json:
        print(presenters.render_json(result, checks, incident_report))
        return presenters._rc(len(failed), incident_report)
    print(presenters.render_table(result))
    if args.check and failed:
        print(presenters.render_drift(checks))
    print(presenters.render_summary(result, checks))
    if incident_report is not None:
        if not incident_report.ok:
            print(presenters.render_incident_lines(incident_report))
        print(presenters.render_incident_summary(incident_report))
    return presenters._rc(len(failed), incident_report)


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
