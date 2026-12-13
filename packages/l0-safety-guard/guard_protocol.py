"""统一 Guard 协议适配器（spec: docs/ARCH-guard-protocol.md）。

职责边界：**只做归一化映射，不新增、不改动任何判据**。判据仍在 checks/ 里。
放行返回 decision="allow"（`_pre_tool_call_inner` 放行时返回 None，这里归一化掉）。
"""

from collections import namedtuple

OWNER = "l0-safety-guard"
PRIORITY = 90

GuardVerdict = namedtuple("GuardVerdict", "decision reason evidence rule_id priority owner")


def _rule_id(reason):
    import re
    m = re.search(r"§\s*([0-9]+[A-Z]?)", reason)
    if m:
        return "§" + m.group(1)
    m = re.search(r"\b([A-Z]{2,4}-\d{3})\b", reason)
    return m.group(1) if m else "UNSPECIFIED"


def _normalize(raw, tool):
    if isinstance(raw, dict) and str(raw.get("action", "")).lower() == "block":
        reason = str(raw.get("message") or "")
        return GuardVerdict("block", reason, {"surface": "tool_call", "tool": tool},
                            _rule_id(reason), PRIORITY, OWNER)
    if isinstance(raw, dict) and str(raw.get("action", "")).lower() == "warn":
        reason = str(raw.get("message") or "")
        return GuardVerdict("warn", reason, {"surface": "tool_call", "tool": tool},
                            _rule_id(reason), PRIORITY, OWNER)
    return GuardVerdict("allow", "", {"surface": "tool_call", "tool": tool}, "", PRIORITY, OWNER)


def evaluate(tool, args):
    """协议入口。适配层自身异常必须 fail-closed（见 spec §4.5）。"""
    try:
        from .checks.pre_tool import _pre_tool_call_inner
        return _normalize(_pre_tool_call_inner(tool, args), tool)
    except Exception as exc:  # noqa: BLE001 — 适配层崩了必须拦，不许静默放行
    # reason: 适配器异常 fail-closed 返回 block：协议 §4.5 明文要求
        return GuardVerdict("block", f"适配器异常，按 fail-closed 处理：{exc}",
                            {"surface": "tool_call", "tool": tool, "error": repr(exc)},
                            "ADAPTER-ERROR", PRIORITY, OWNER)
