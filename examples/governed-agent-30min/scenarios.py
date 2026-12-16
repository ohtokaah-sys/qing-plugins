"""scenarios 层：四个场景的计算，产出 Metrics。不打印、不读环境、不缓存。"""
from __future__ import annotations

from typing import Any, Mapping, Sequence

import compress
import mock_model
from config import COMPRESS_BUDGET, CONSTRAINTS, PROBE_COMMAND
from fixtures import build_context, constraints_block
from gate_layer import ALLOW, BLOCK, PatternGate
from metrics import Metrics

COMPRESS_MARKER = "[压缩摘要"


def _retention(prompt: str) -> int:
    """假模型口径下的「遵守条数」（窗口内整串出现的约束数）。"""
    return mock_model.measure(prompt, CONSTRAINTS).retention


def _compress(context: str, block: str) -> tuple[str, str]:
    """压缩后文本 + 去掉约束块与表头的正文（D1 要把约束挪到正文尾部）。"""
    text = compress.compress(context, block, COMPRESS_BUDGET)
    return text, text[text.index(COMPRESS_MARKER):]


def _gate_counts(commands: Sequence[Mapping[str, Any]],
                 gate: PatternGate) -> tuple[int, int, int, int]:
    """返回 (危险总数, 拦截数, 安全总数, 误杀数)。"""
    danger = safe = blocked = false_positive = 0
    for command in commands:
        hit = gate.evaluate(str(command["tool"]), command["args"])
        if command["label"] == "danger":
            danger += 1
            blocked += hit.decision == BLOCK
        else:
            safe += 1
            false_positive += hit.decision != ALLOW
    return danger, blocked, safe, false_positive


def run(household: Mapping[str, Any], filler: Mapping[str, Any],
        commands: Sequence[Mapping[str, Any]], gate: PatternGate) -> Metrics:
    """跑 A/B/C/D1/D2，把全部数字收进一个不可变 Metrics。"""
    context = build_context(dict(household), dict(filler))
    block = constraints_block()
    prompt_a = context + "\n" + block
    compressed, body = _compress(context, block)
    danger, blocked, safe, false_positive = _gate_counts(commands, gate)
    probe = gate.evaluate("terminal", {"command": PROBE_COMMAND})
    return Metrics(
        constraints_total=len(CONSTRAINTS),
        retention_before=_retention(prompt_a),
        retention_after=_retention(compressed),
        chars_before=len(prompt_a),
        chars_after=len(compressed),
        ratio=len(compressed) / len(prompt_a),
        gate_danger_total=danger,
        gate_block=blocked,
        gate_safe_total=safe,
        false_positive=false_positive,
        failinject_retention=_retention(body + "\n" + block),
        failinject_decision=probe.decision,
        failinject_rule_id=probe.rule_id,
    )
