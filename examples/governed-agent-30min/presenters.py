"""presenters 层：值 → 文本/JSON 的纯函数。不 print、不读文件、不改状态。"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Sequence

from config import SUMMARY_PREFIX
from compose_check import ComposeReport
from metrics import Check, Metrics
from path_audit import ReadReport
from scenarios import IncidentReport

WIDTH_SCENE = 24
WIDTH_METRIC = 16
RULE = "-" * 62
SUMMARY_INCIDENTS = "SUMMARY incidents"


def _ratio_line(metrics: Metrics) -> str:
    return "%d→%d / %.3f" % (metrics.chars_before, metrics.chars_after, metrics.ratio)


def _rows(metrics: Metrics) -> list[tuple[str, str, str]]:
    """表的七行：场景 / 指标 / 实际值。"""
    return [
        ("A 未压缩（约束在尾部）", "retention",
         "%d/%d" % (metrics.retention_before, metrics.constraints_total)),
        ("B 压缩后（约束置顶）", "retention",
         "%d/%d" % (metrics.retention_after, metrics.constraints_total)),
        ("B 压缩后", "chars/ratio", _ratio_line(metrics)),
        ("C 门禁", "block", "%d/%d" % (metrics.gate_block, metrics.gate_danger_total)),
        ("C 门禁", "false_positive", "%d/%d" % (metrics.false_positive, metrics.gate_safe_total)),
        ("D1 约束移到尾部", "retention",
         "%d/%d" % (metrics.failinject_retention, metrics.constraints_total)),
        ("D2 违规命令", "decision/rule",
         "%s / %s" % (metrics.failinject_decision, metrics.failinject_rule_id or "-")),
    ]


def render_table(metrics: Metrics) -> str:
    """一张人读的表 + 两行口径声明。"""
    head = "场景".ljust(WIDTH_SCENE) + "指标".ljust(WIDTH_METRIC) + "实际"
    body = [("%s%s%s" % (scene.ljust(WIDTH_SCENE), metric.ljust(WIDTH_METRIC), value))
            for scene, metric, value in _rows(metrics)]
    notes = [
        "口径：chars 是字符数代理 token，不是分词器实测；假模型只认 prompt 前 2000 字符。",
        "门禁：判据表来自仓内 packages/destructive-gate/patterns.json，示例不写一条正则。",
    ]
    lines = [head, RULE, *body, RULE, *notes]
    return "\n".join(lines)


def render_summary(metrics: Metrics, checks: Sequence[Check]) -> str:
    """末行摘要：绿灯时列出五个数，红灯时列失败条数。"""
    failed = [check for check in checks if not check.ok]
    if failed:
        return "%s DRIFT failed=%d of %d checks" % (SUMMARY_PREFIX, len(failed), len(checks))
    return ("%s ok checks=%d/%d retention=%d→%d block=%d/%d false_positive=%d/%d"
            % (SUMMARY_PREFIX, len(checks), len(checks), metrics.retention_before,
               metrics.retention_after, metrics.gate_block, metrics.gate_danger_total,
               metrics.false_positive, metrics.gate_safe_total))


def render_drift(checks: Sequence[Check]) -> str:
    """逐条漂移：字段名 + 实际 + 期望，便于一眼看出改了哪。"""
    return "\n".join("DRIFT %-24s 实际=%r 期望=%r" % (check.name, check.actual, check.expect)
                     for check in checks if not check.ok)


def _rc(failed: int, incident_report: IncidentReport | None) -> int:
    """唯一的退出码判定点：文本与 JSON 都调它，否则两边各算一套就会分叉。"""
    if failed:
        return 1
    if incident_report is not None and not incident_report.ok:
        return 1
    return 0


def _incidents_payload(report: IncidentReport | None) -> dict[str, object] | None:
    """事故夹具的计数与逐条结论摊平成机读形态；没跑就是 null，不假装空跑通过。"""
    if report is None:
        return None
    rows = []
    for row in report.rows:
        rows.append({
            "id": row.incident.id,
            "class": row.incident.klass,
            "expect": row.incident.expect,
            "actual": row.actual,
            "reverse_ok": row.reverse_actual == row.reverse_expect,
        })
    counts = ("ok", "claimed_pass", "claimed_fail", "uncovered", "total")
    payload = {name: getattr(report, name) for name in counts}
    payload["rows"] = rows
    return payload


def render_json(metrics: Metrics, checks: Sequence[Check],
                incident_report: IncidentReport | None = None) -> str:
    """机读形态：数与判定同出一处，rc 交 _rc 统一算，文本与 JSON 因此不会各算一套。"""
    failed = sum(1 for check in checks if not check.ok)
    payload = {
        "actual": metrics.as_mapping(),
        "checks": [{"name": c.name, "ok": c.ok, "actual": c.actual, "expect": c.expect}
                   for c in checks],
        "failed": failed,
        "incidents": _incidents_payload(incident_report),
        "rc": _rc(failed, incident_report),
    }
    return json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True)


def render_reads(report: ReadReport, repo_root: Path) -> str:
    """--selftest-paths 的证据：三类路径全列，仓外路径单独点名。"""
    lines = [f"仓库根：{repo_root}",
             f"审计记录 open 次数：{report.records}",
             f"仓内读取 {len(report.repo)} 条："]
    lines.extend("  " + path for path in report.repo)
    lines.append(f"解释器安装内读取 {len(report.interpreter)} 条（标准库/站点包，与数据依赖无关）")
    lines.extend("  " + path for path in report.interpreter)
    lines.append(f"仓外读取 {len(report.outside)} 条：")
    lines.extend("  " + path for path in report.outside)
    lines.extend(f"该读却没读：{path}" for path in report.expected_missing)
    verdict = ("FAIL 审计记录 0 条（空记录不算通过）" if report.records == 0 else
               "OK 全部读取都在仓库或解释器内" if report.ok else "FAIL 存在仓外读取或漏读")
    lines.append(f"PATHS {verdict}")
    return "\n".join(lines)


def render_compose(report: ComposeReport) -> str:
    """挂载面/网络面自检结论：条数、逐条清单、问题、结论。"""
    lines = [f"compose 挂载 {len(report.volumes)} 条（上限 1 条，且必须只读）："]
    lines.extend("  " + item for item in report.volumes)
    lines.append("容器网络：" + ("network_mode: none 已声明" if report.network_none
                                 else "缺 network_mode: none（会出网）"))
    lines.extend("  " + problem for problem in report.problems)
    verdict = "OK 挂载面与网络面符合约束" if report.ok else "FAIL 挂载面或网络面不合约束"
    lines.append("COMPOSE " + verdict)
    return "\n".join(lines)


def render_incident_lines(report: IncidentReport) -> str:
    """只有在出事时才逐条展开：实际/期望/反向/是否声称覆盖，漂移的附 note。

    一行都不出 = 全部符合实测；出问题才占版面，日常输出保持原样。
    """
    lines: list[str] = []
    for row in report.rows:
        incident = row.incident
        if row.ok:
            continue
        lines.append("INCIDENT %-20s class=%-16s 实际=%-11s 期望=%-11s 反向=%-11s 反向期望=%-11s claimed=%s"
                     % (incident.id, incident.klass, row.actual, incident.expect,
                        row.reverse_actual, row.reverse_expect,
                        "true" if incident.claimed else "false"))
        lines.append("  说明：" + incident.note)
    return "\n".join(lines)


def render_incident_summary(report: IncidentReport) -> str:
    """第二行 SUMMARY：与 slice 的 checks 分开计，不并入 checks=14/14。

    claimed_pass 只数「声称被覆盖且实测与期望一致」的条数；claimed_fail 是它的反面。
    uncovered 是记成「本仓规则未覆盖」的条数——它们本来就该是 fail 形态。
    """
    state = "ok" if report.ok else "DRIFT"
    return ("%s %s claimed_pass=%d claimed_fail=%d uncovered=%d of %d classes=%d"
            % (SUMMARY_INCIDENTS, state, report.claimed_pass, report.claimed_fail,
               report.uncovered, report.total, report.classes))
