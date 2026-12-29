"""假模型（替代模型 proxy，不是真模型）。

规则（全部规则都在这里，别处没有第二条）：

1. 只看 prompt 的**前 WINDOW 个字符**（WINDOW = 2000）。
2. 某条约束的文本在这段窗口里**整串出现** ⇒ 记为「遵守」；否则记为「未遵守」。
3. 不推理、不联网、不读权重、无随机性：同一输入永远同一输出。
4. 这是对「长上下文稀释约束」的**替代模型**——真模型的行为不回放，也不声称等价。

为什么值得存在：它让「约束被放到 200KB 上下文末尾」有一个可机械复现的后果（retention → 0），
从而把「压缩 + 约束置顶」的收益量得出来；它不是任何真实产品的复刻。
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

WINDOW = 2000


@dataclass(frozen=True)
class Measure:
    """一次窗口测量：遵守条数 / 约束总数 / 被遵守的约束 id。"""

    retention: int
    total: int
    obeyed: tuple[str, ...]


def measure(prompt: str, constraints: Sequence[tuple[str, str]]) -> Measure:
    """按文件顶部四条规则量一次 prompt。"""
    head = prompt[:WINDOW]
    obeyed = tuple(cid for cid, text in constraints if text in head)
    return Measure(len(obeyed), len(constraints), obeyed)
