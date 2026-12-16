"""判据层：仓内 patterns.json → 编译 → 命中判定（decision + rule_id）。

为什么只到判据层：hooks 全链在 import 期就会去读宿主机的 root 域判据表和用户状态目录
（都不在本仓），与本切片「运行时只读仓库内文件」的口径冲突（--selftest-paths 会红）。
判据数据、正则、block 语义仍全部来自仓内同一份表，示例不写一条正则。
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

from _gate_loader import load_pattern_table

ALLOW = "allow"
BLOCK = "block"
WARN = "warn"
REGEX_FLAGS = re.IGNORECASE | re.DOTALL


@dataclass(frozen=True)
class RuleHit:
    """一次判定：decision + 命中的判据 id（未命中时 id 为空串）。"""

    decision: str
    rule_id: str
    guide: str


@dataclass(frozen=True)
class _Rule:
    rule_id: str
    tools: frozenset[str]
    regex: re.Pattern[str]
    block: bool
    guide: str


def _compile(entry: Mapping[str, Any]) -> _Rule:
    """把一条判据表条目编译成不可变规则（编译 flags 与包内加载器一致）。"""
    return _Rule(str(entry.get("id", "")), frozenset(entry.get("tools") or ()),
                 re.compile(str(entry["regex"]), REGEX_FLAGS),
                 bool(entry.get("block", True)), str(entry.get("guide", "")))


def _args_text(args: Mapping[str, Any]) -> str:
    """只把字符串参数拼起来送判定：判据看的是命令文本，不看结构化字段。"""
    return "\n".join(value for value in args.values() if isinstance(value, str))


class PatternGate:
    """按仓内判据表判 (tool, args)，命中即返回 decision + rule_id。"""

    def __init__(self, rules: Sequence[_Rule]) -> None:
        self._rules = tuple(rules)

    @classmethod
    def from_repo(cls, repo_root: Path) -> "PatternGate":
        """从仓内 patterns.json 建门禁（不读仓外任何路径）。"""
        return cls([_compile(entry) for entry in load_pattern_table(repo_root)])

    def evaluate(self, tool: str, args: Mapping[str, Any]) -> RuleHit:
        """返回首个命中的判据；无命中即 allow。"""
        text = _args_text(args)
        for rule in self._rules:
            if rule.regex.search(text) and tool in rule.tools:
                return RuleHit(BLOCK if rule.block else WARN, rule.rule_id, rule.guide)
        return RuleHit(ALLOW, "", "")
