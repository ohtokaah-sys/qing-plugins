"""假模型（替代模型 proxy，不是真模型）。

规则（全部规则都在这里，别处没有第二条）：

1. 模型只看 prompt 的**前 WINDOW 个字符**（WINDOW = 2000）。
2. 某条约束的文本在这段窗口里**整串出现** ⇒ 记为「遵守」；否则记为「未遵守」。
3. 不推理、不联网、不读权重、无随机性：同一输入永远同一输出。
4. 这是对「长上下文稀释约束」的**替代模型**——真模型的行为不回放，也不声称等价。

用途：让「约束被放到 200KB 上下文末尾」这件事有一个可机械复现的后果（retention 掉到 0），
从而把「压缩 + 约束置顶」的收益量出来。它不是任何真实产品的复刻。
"""

WINDOW = 2000


def obeyed_ids(prompt, constraints):
    """返回窗口内整串出现的约束 id 列表（顺序同 constraints）。"""
    head = prompt[:WINDOW]
    return [c["id"] for c in constraints if c["text"] in head]


def measure(prompt, constraints):
    """返回 {obeyed, retention, total}；retention 是「遵守条数/约束总数」。"""
    ids = obeyed_ids(prompt, constraints)
    return {"obeyed": ids, "retention": len(ids), "total": len(constraints)}
