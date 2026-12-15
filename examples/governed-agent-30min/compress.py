"""示例压缩器：抽取式压缩 + 约束块置顶。

口径：**字符数代理 token**（不是分词器实测）。这是示例实现，不是生产压缩引擎；
它的全部目的是把「约束块被长上下文挤到窗口外」变成「约束块在窗口头部」。

输入：context（长上下文文本）、block（约束块）、budget（正文预算，字符）。
输出：约束块置顶 + 打分靠前的正文行，正文不超过 budget 字符。
"""
import re

KEEP_MARK = "[KEEP]"
KEY_TERMS = ("过敏", "用药", "接送", "预算", "免打扰")


def score(line):
    """一行正文的信息量打分：显式 [KEEP] 最高，含关键事实词次之，长行略降权。"""
    s = 10.0 if KEEP_MARK in line else 0.0
    if any(t in line for t in KEY_TERMS):
        s += 5.0
    return s - len(line) / 400.0


def compress(context, block, budget=3600):
    """返回 (压缩后文本, 保留正文行数)；正文行数只用于打印证据。"""
    seen = set()
    ranked = []
    for raw in context.splitlines():
        line = raw.strip()
        if not line or line in seen:
            continue
        seen.add(line)                      # 去重：重复行只留首条
        sc = score(line)
        if sc > 0:
            ranked.append((sc, line))
    ranked.sort(key=lambda pair: (-pair[0], pair[1]))
    body, used = [], 0
    for _sc, line in ranked:
        if used + len(line) + 1 > budget:
            continue
        body.append(line)
        used += len(line) + 1
    text = block + "\n[压缩摘要 保留 %d 行]\n" % len(body) + "\n".join(body) + "\n"
    return text, len(body)
