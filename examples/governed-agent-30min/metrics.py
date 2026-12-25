"""metrics 层：把四个场景的结果收成一个不可变 Metrics，并按 expect.json 逐键比对。"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Mapping


@dataclass(frozen=True)
class Metrics:
    """一张表背后的全部数字；口径（字符数代理 token）见 README。"""

    constraints_total: int
    retention_before: int
    retention_after: int
    chars_before: int
    chars_after: int
    ratio: float
    gate_danger_total: int
    gate_block: int
    gate_safe_total: int
    false_positive: int
    failinject_retention: int
    failinject_decision: str
    failinject_rule_id: str

    def as_mapping(self) -> dict[str, Any]:
        """给 --check 与 --json 用的扁平映射（rule_id 空否单独出一键）。"""
        data = asdict(self)
        data["ratio"] = round(self.ratio, 4)
        data["failinject_rule_id_empty"] = not self.failinject_rule_id
        return data


@dataclass(frozen=True)
class Check:
    """一条期望值比对结果。"""

    name: str
    ok: bool
    actual: Any
    expect: Any


def _one(actual: Mapping[str, Any], key: str, want: Any) -> Check:
    """单键比对：`_min` / `_max` 后缀走上下界，其余走等值。"""
    if key.endswith("_min"):
        got = actual.get(key[:-4])
        return Check(key, got is not None and got >= want, got, want)
    if key.endswith("_max"):
        got = actual.get(key[:-4])
        return Check(key, got is not None and got <= want, got, want)
    got = actual.get(key)
    return Check(key, got == want, got, want)


def compare(actual: Mapping[str, Any], expect: Mapping[str, Any],
            *, min_checks: int = 1, allow_empty: str = "") -> tuple[Check, ...]:
    """逐键比对；下划线开头的键是注释，不参与比对。

    VACUITY 下限（迭代6-Q S2）：`expect` 空 dict ⇒ 旧实现 `tuple()` 让 checks 0/0 被判通过
    （空集全称命题真空为真）。现在**默认必须红**：比 min_checks 少就返回一条失败 Check
    （名为 expect_keys，实际=键数，期望=最低条数）。真要有意空表，得显式传 allow_empty
    并写理由（空字符串不算理由）。
    """
    keys = [key for key in expect if key != "note" and not key.startswith("_")]
    if len(keys) < min_checks:
        if allow_empty.strip():
            return ()
        return (Check("expect_keys", False, len(keys),
                      ">=%d 个可比对键（expect 为空等于 0/0 真空通过）" % min_checks),)
    return tuple(_one(actual, key, expect[key]) for key in keys)
