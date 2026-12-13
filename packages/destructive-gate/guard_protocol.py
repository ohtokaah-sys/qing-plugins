"""统一 Guard 协议适配器（spec: docs/ARCH-guard-protocol.md）。

职责边界：**只做归一化映射，不新增、不改动任何判据**。判据仍在本包 hooks/rules 里。
放行返回 decision="allow"（历史实现返回 None，这是协议要消灭的三种表达之一）。
"""

from collections import namedtuple

OWNER = "destructive-gate"
PRIORITY = 100

GuardVerdict = namedtuple("GuardVerdict", "decision reason evidence rule_id priority owner")


def _normalize(raw, tool, args):
    """把 hooks 的 {"action": "block", "message": ...} / None 归一化成 GuardVerdict。"""
    if isinstance(raw, dict) and str(raw.get("action", "")).lower() == "block":
        reason = str(raw.get("message") or "")
        return GuardVerdict("block", reason, {"surface": "tool_call", "tool": tool,
                                             "raw_message_len": len(reason)},
                            _rule_id(reason), PRIORITY, OWNER)
    if isinstance(raw, dict) and str(raw.get("action", "")).lower() == "warn":
        reason = str(raw.get("message") or "")
        return GuardVerdict("warn", reason, {"surface": "tool_call", "tool": tool},
                            _rule_id(reason), PRIORITY, OWNER)
    return GuardVerdict("allow", "", {"surface": "tool_call", "tool": tool}, "", PRIORITY, OWNER)


def _rule_id(reason):
    """从文案里取规则号；取不到返回 UNSPECIFIED（v1 已知缺口：hooks 不回传 pattern id）。"""
    import re
    for pat in (r"\b([A-Z]{2,4}-\d{3})\b", r"§\s*([0-9]+[A-Z]?)"):
        m = re.search(pat, reason)
        if m:
            return m.group(1) if m.lastindex == 1 else m.group(0)
    return "UNSPECIFIED"


def evaluate(tool, args):
    """协议入口。适配层自身异常必须 fail-closed（见 spec §4.5）。"""
    try:
        from .hooks import _on_pre_tool_call
        return _normalize(_on_pre_tool_call(tool, args), tool, args)
    except Exception as exc:  # noqa: BLE001 — 适配层崩了必须拦，不许静默放行
    # reason: 适配器异常 fail-closed 返回 block：协议 §4.5 明文要求，不许静默放行
        return GuardVerdict("block", f"适配器异常，按 fail-closed 处理：{exc}",
                            {"surface": "tool_call", "tool": tool, "error": repr(exc)},
                            "ADAPTER-ERROR", PRIORITY, OWNER)
