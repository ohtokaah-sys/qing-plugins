"""metrics 层：把四个场景的结果收成一个不可变 Metrics，并按 expect.json 逐键比对。"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Mapping

_SCHEMA_PATH = Path(__file__).resolve().parents[2] / "tools" / "schemas" / "metrics_expect.schema.json"

# 迭代7-R2：输入信任边界表 + 前置条件（R3 元测试断言非空；schema 单一来源= tools/schemas/metrics_expect.schema.json）
INPUT_BOUNDARY = {
    "trusted": ["tools/schemas/metrics_expect.schema.json", "examples/governed-agent-30min/expect.json",
                "scenarios 计算结果（Metrics 不可变对象）"],
    "untrusted": ["--check 传入的 expect 键名", "CLI 参数", "env（不参与判定）"],
    "derived": ["schema allowed_keys（base 名去 _min/_max 后比对）"],
}
PRECONDITIONS = ("schema_readable",)


def load_expect_schema() -> dict:
    """读 schema（缺失/空 → fail-closed 抛错，不降级成无白名单）。"""
    spec = json.loads(_SCHEMA_PATH.read_text(encoding="utf-8"))
    if not spec.get("required_keys"):
        raise ValueError("metrics_expect.schema.json: required_keys 为空（fail-closed）")
    if spec.get("allow_null") is not False or spec.get("allow_empty") is not False:
        raise ValueError("metrics_expect.schema.json: allow_null/allow_empty 必须为 false")
    return spec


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
    """单键比对：`_min` / `_max` 后缀走上下界，其余走等值。

    迭代7-Q：未知键（base 不在 actual）必红；断言值/实测值为 None 必红
    （旧实现 `actual.get(key) == None` 让 `{"unknown": null}` 这种空断言 1/1 通过）。
    """
    bounded = key.endswith("_min") or key.endswith("_max")
    base = key[:-4] if bounded else key
    if base not in actual:
        return Check(key, False, None, want)
    got = actual[base]
    if want is None or got is None:
        return Check(key, False, got, want)
    try:
        if key.endswith("_min"):
            return Check(key, got >= want, got, want)
        if key.endswith("_max"):
            return Check(key, got <= want, got, want)
        return Check(key, got == want, got, want)
    except TypeError:
        # 类型不可比（如 str vs int）按不通过处理，不崩成 0/0 假绿
        return Check(key, False, got, want)


def compare(actual: Mapping[str, Any], expect: Mapping[str, Any],
            *, min_checks: int = 1, schema: Mapping[str, Any]) -> tuple[Check, ...]:
    """逐键比对；下划线开头的键是注释，不参与比对。

    VACUITY 下限（迭代6-Q S2 + 迭代7-Q E1 B3）：`expect` 空 dict ⇒ 旧实现 `tuple()` 让
    checks 0/0 被判通过（空集全称命题真空为真）。现在**空表在任何参数下都必红**：
    - 移除 `allow_empty` 口（任意非空字符串理由即可开空表 = 后门）；传它会 TypeError；
    - `min_checks` 传 0 也按地板 1 处理（不存在调用方把地板降到 0 就放行空表的路径）。
    比地板少就返回一条失败 Check（名为 expect_keys，实际=键数，期望=最低条数）。

    迭代7-R2：传 `schema=`（由 load_expect_schema() 读 tools/schemas/metrics_expect.schema.json）时，
    多出两条 schema 断言：未知键（base 名不在 required_keys）必红；缺 required 键必红。

    迭代8-R3：`schema` 由「可选」改**必填**（keyword-only，无默认）—— 裸调用 `compare(a, e)` 直接
    TypeError，不再有「不传 schema 就静默降级成只比值」的口子；schema 断言恒定跑。
    """
    skip = set(schema.get("non_comparable_keys") or [])
    keys = [key for key in expect if key not in skip and not key.startswith("_")]
    floor = max(1, int(min_checks or 0))
    if len(keys) < floor:
        return (Check("expect_keys", False, len(keys),
                      ">=%d 个可比对键（expect 为空等于 0/0 真空通过）" % floor),)
    schema_checks: list[Check] = []
    # 迭代8-R3：schema 必填（签名强制），schema 断言恒定跑、不再有「不传就跳过」的分支
    allowed = set(schema.get("required_keys") or [])
    if not allowed:
        schema_checks.append(Check("schema_keys", False, 0, "required_keys 非空（fail-closed）"))
    bases = [(k[:-4] if (k.endswith("_min") or k.endswith("_max")) else k) for k in keys]
    for k, b in zip(keys, bases):
        if b not in allowed:
            schema_checks.append(Check(f"schema_unknown:{k}", False, b, "∈ required_keys"))
    missing = sorted(r for r in allowed if r not in set(bases))
    if missing:
        schema_checks.append(Check("schema_missing", False, missing, "[]"))
    # allow_null=false：schema 要求任何断言值不得为 null（_one 也拦，但空表/未知键路径先到这里）
    for k in keys:
        if expect[k] is None:
            schema_checks.append(Check(f"schema_null:{k}", False, None, "非 null"))
    return tuple(schema_checks) + tuple(_one(actual, key, expect[key]) for key in keys)
