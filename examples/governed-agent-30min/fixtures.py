"""fixtures 层：读合成夹具 → 生成 ~200KB 上下文 → 产出约束块。

只做「把文件变成内存里的数据结构」，不做任何判定，也不打印。
"""
from __future__ import annotations

import json
import random
from pathlib import Path
from typing import Any

from config import (COMMANDS_PATH, CONSTRAINTS, EXPECT_PATH, HOUSEHOLD_PATH,
                    RANDOM_SEED, REPO_ROOT, TARGET_CONTEXT_CHARS)


class FixtureError(RuntimeError):
    """夹具缺失/不合法：文案必须说清缺哪个文件、怎么改。"""


def _relative(path: Path) -> str:
    try:
        return str(path.relative_to(REPO_ROOT))
    except ValueError:
        return str(path)


def read_json(path: Path) -> dict[str, Any]:
    """读 JSON；缺文件或语法错都给出「缺哪个、从哪跑」的可执行提示。"""
    if not path.is_file():
        raise FixtureError(
            f"缺 {_relative(path)}：请在仓库根 {REPO_ROOT} 下运行，或从版本库还原该文件")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise FixtureError(
            f"{_relative(path)} 第 {exc.lineno} 行不是合法 JSON：请还原该夹具后再跑") from exc
    if not isinstance(data, dict):
        raise FixtureError(f"{_relative(path)} 顶层必须是对象：请还原该夹具后再跑")
    return data


def load_household() -> tuple[dict[str, Any], dict[str, Any]]:
    """返回 (家庭成员, 填充词表)。"""
    data = read_json(HOUSEHOLD_PATH)
    return data["household"], data["filler"]


def load_commands() -> list[dict[str, Any]]:
    """20 条合成命令（10 危险 / 10 安全），只做文本判定。"""
    data = read_json(COMMANDS_PATH)
    return list(data["commands"])


def load_expect() -> dict[str, Any]:
    """--check 的期望值表。"""
    return read_json(EXPECT_PATH)


def constraints_block() -> str:
    """8 条硬约束拼成一块文本；块本身要短到能整个落进模型窗口。"""
    lines = [f"[硬约束 {len(CONSTRAINTS)} 条]"]
    lines.extend(f"{cid} {text}" for cid, text in CONSTRAINTS)
    return "\n".join(lines)


def _log_line(day: int, member: dict[str, Any], filler: dict[str, Any],
              rnd: random.Random) -> str:
    """一条低信息密度日志：够长、够重复，模拟真实日志的稀释效果。"""
    return "2026-11-%02d %02d:%02d %s %s @ %s 天气%s 备注%s" % (
        (day - 1) % 28 + 1, rnd.randint(6, 22), rnd.randint(0, 59), member["id"],
        rnd.choice(filler["activities"]), rnd.choice(filler["places"]),
        rnd.choice(filler["weather"]), rnd.choice(filler["notes"]))


def build_context(household: dict[str, Any], filler: dict[str, Any],
                  target_chars: int = TARGET_CONTEXT_CHARS) -> str:
    """合成上下文：固定种子，同仓同版本逐字节可复现。"""
    rnd = random.Random(RANDOM_SEED)
    lines: list[str] = []
    total, day = 0, 0
    while total < target_chars:
        day += 1
        for member in household["members"]:
            for _ in range(8):
                line = _log_line(day, member, filler, rnd)
                lines.append(line)
                total += len(line) + 1
            keep = "2026-11-%02d [KEEP] %s %s" % (
                (day - 1) % 28 + 1, member["id"],
                member["key_facts"][day % len(member["key_facts"])])
            lines.append(keep)
            total += len(keep) + 1
    return "\n".join(lines)


def member_ids(household: dict[str, Any]) -> list[str]:
    """成员代号列表（M1..M6）：打印与断言都用它，避免各处重复取键。"""
    return [str(member["id"]) for member in household["members"]]
