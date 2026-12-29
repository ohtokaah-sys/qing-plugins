"""示例压缩器：抽取式压缩 + 约束块置顶。

口径：**字符数代理 token**（不是分词器实测）。这是示例实现，不是生产压缩引擎；
它的全部目的，是把「约束块被长上下文挤到窗口外」变成「约束块在窗口头部」。

为什么用抽取式而不是摘要式：抽取不需要模型、不需要训练、结果逐字节可复现，
30 分钟切片里「可复现」比「压得狠」重要。
"""
from __future__ import annotations

KEEP_MARK = "[KEEP]"
KEY_TERMS = ("过敏", "用药", "接送", "预算", "免打扰")
LONG_LINE_PENALTY = 400.0


def score(line: str) -> float:
    """一行的信息量打分：[KEEP] 最高，含关键事实词次之，长行略降权。"""
    value = 10.0 if KEEP_MARK in line else 0.0
    if any(term in line for term in KEY_TERMS):
        value += 5.0
    return value - len(line) / LONG_LINE_PENALTY


def _ranked_lines(context: str) -> list[tuple[float, str]]:
    """去重 + 打分 + 排序：重复行只留首条，避免预算被同一条日志吃掉。"""
    seen: set[str] = set()
    ranked: list[tuple[float, str]] = []
    for raw in context.splitlines():
        line = raw.strip()
        if not line or line in seen:
            continue
        seen.add(line)
        value = score(line)
        if value > 0:
            ranked.append((value, line))
    ranked.sort(key=lambda pair: (-pair[0], pair[1]))
    return ranked


def _take_within_budget(ranked: list[tuple[float, str]], budget: int) -> list[str]:
    """按分数从高到低装正文，装不下就跳过（不做截断，保持整行）。"""
    body: list[str] = []
    used = 0
    for _value, line in ranked:
        if used + len(line) + 1 > budget:
            continue
        body.append(line)
        used += len(line) + 1
    return body


def compress(context: str, block: str, budget: int) -> str:
    """约束块置顶 + 打分靠前的正文行，正文不超过 budget 字符。"""
    body = _take_within_budget(_ranked_lines(context), budget)
    header = f"\n[压缩摘要 保留 {len(body)} 行]\n"
    return block + header + "\n".join(body) + "\n"
