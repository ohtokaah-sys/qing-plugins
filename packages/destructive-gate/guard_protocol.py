"""destructive-gate 适配器：把本包 hooks 的结果翻译成统一 Guard 协议（spec: docs/ARCH-guard-protocol.md）。

适配器不改判据——判据全在 hooks/ 里，这里只做形态映射（dict → GuardVerdict）。

## 字段口径（2026-12-13 外部评审 A1 修）

原实现：放行时 `rule_id` 是空字符串 `""`，`evidence` 只填 surface/tool ⇒ spec 声称必填的
rule_id 在 allow 分支上永远为空，下游拿 rule_id 聚合会静默丢一半裁决（空串既能通过类型
检查又不可消费）。现在：

  - `rule_id` 必填非空：block/warn 取判据号；hooks v1 不回传 pattern id 时固定 `UNSPECIFIED`
    （显式占位，不是判据）；allow 固定 `NO-RULE`（无判据命中，区别于「未知」）。
  - `evidence` 必含 surface/tool/rule_id（与顶层一致，便于单个字段就够用的消费方）；
    有命令入参时追加 `command`（**原样，未归一化**——两包都没有对外归一化器，字段若叫
    normalized 会诱导下游当已归一化用，是错误口径）。
  - `matched` 不再要求：hooks 只回 message 字符串不回命中子串，适配器要填只能重跑正则
    = 第二套判据（会与 hooks 漂移）。spec §2 已把 matched 降级为可选。
"""

import re
from collections import namedtuple

OWNER = "destructive-gate"
PRIORITY = 100

# spec §2：allow / warn / block
RULE_NO_RULE = "NO-RULE"          # allow：无判据命中（不是未知）
RULE_UNSPECIFIED = "UNSPECIFIED"  # warn/block：hooks v1 未回传 pattern id 的显式占位

GuardVerdict = namedtuple("GuardVerdict", "decision reason evidence rule_id priority owner")


def _rule_id(reason):
    """从文案里取规则号；取不到返回 UNSPECIFIED（非空，保证字段可消费）。"""
    m = re.search(r"\b([A-Z]{2,4}-\d{3})\b", reason)
    if m:
        return m.group(1)
    m = re.search(r"§\s*([0-9]+[A-Z]?)", reason)
    if m:
        return "§" + m.group(1)
    return RULE_UNSPECIFIED


def _evidence(tool, rule_id, args):
    ev = {"surface": "tool_call", "tool": tool, "rule_id": rule_id}
    cmd = args.get("command") if isinstance(args, dict) else None
    if isinstance(cmd, str) and cmd.strip():
        ev["command"] = cmd          # 原样命令，未归一化（spec §2 口径）
    return ev


def _normalize(raw, tool, args):
    """spec §3：hooks 返回 dict{action: block|warn|None, message} → GuardVerdict。"""
    if isinstance(raw, dict):
        action = str(raw.get("action") or "").lower()
        if action in ("block", "warn"):
            reason = str(raw.get("message") or "")
            rid = _rule_id(reason)
            ev = _evidence(tool, rid, args)
            ev["raw_message_len"] = len(reason)
            return GuardVerdict(action, reason, ev, rid, PRIORITY, OWNER)
    ev = _evidence(tool, RULE_NO_RULE, args)
    ev["raw_message_len"] = 0
    return GuardVerdict("allow", "", ev, RULE_NO_RULE, PRIORITY, OWNER)


def evaluate(tool, args):
    """协议入口。适配层自身异常必须 fail-closed（见 spec §4.5）。"""
    try:
        from .hooks import _on_pre_tool_call
        return _normalize(_on_pre_tool_call(tool, args), tool, args)
    except Exception as exc:  # noqa: BLE001 — 适配层崩了必须拦，不许静默放行
        # reason: 适配器异常 fail-closed 返回 block：协议 §4.5 明文要求，不许静默放行
        # 2026-12-13（KL 反证 / Kimi A1）：异常分支同样走 _evidence，保证 spec §2「有命令入参时
        # evidence.command 必填」在任何分支都成立（原先这里手写 evidence、漏了 command）
        ev = _evidence(tool, "ADAPTER-ERROR", args)
        ev["error"] = repr(exc)
        ev["raw_message_len"] = 0
        return GuardVerdict("block", f"适配器异常，按 fail-closed 处理：{exc}",
                            ev, "ADAPTER-ERROR", PRIORITY, OWNER)
