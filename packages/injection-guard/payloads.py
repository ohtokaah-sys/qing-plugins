"""输出串构造：阻断串 / warn 标注 / 不可用串（不回灌被阻断的原文）。

由 __init__.py 按职责拆分（纯搬家）。
"""
import json
import logging

from .telemetry import _log_error, _log_hit

logger = logging.getLogger("plugins.injection-guard")

# ── 输出串构造 ──────────────────────────────────────────────────────────────

_REDACTED_PLACEHOLDER = "[…已隐去…]"


def _redact_verbatim(text: str, content: str, min_len: int = 8) -> str:
    """把 text 中与 content 逐字相同的片段（≥ min_len 字符）替换为 […已隐去…]。

    阻断串只允许携带「判断」，不允许携带被阻断内容的原文片段——否则短载荷（如一行指令）
    会被 L2 的 reason 原样带回上下文，阻断就只剩形式意义（2026-09-22 实测抓到）。
    只在 block 路径调用；warn 路径本就原样交付内容，无需隐藏。
    """
    if not text or not content:
        return text
    parts, i, n = [], 0, len(text)
    while i < n:
        if i + min_len <= n and text[i:i + min_len] in content:
            k = min_len
            while i + k < n and text[i:i + k + 1] in content:
                k += 1
            parts.append(_REDACTED_PLACEHOLDER)
            i += k
        else:
            parts.append(text[i])
            i += 1
    out = "".join(parts)
    # 相邻两段各自被洗时会连成 […已隐去…][…已隐去…]——合并成一个，避免噪音
    while _REDACTED_PLACEHOLDER + _REDACTED_PLACEHOLDER in out:
        out = out.replace(_REDACTED_PLACEHOLDER + _REDACTED_PLACEHOLDER, _REDACTED_PLACEHOLDER)
    return out


def _block_payload(tool_name: str, stage: str, verdict: dict, l1, content_len: int,
                   content: str = "") -> str:
    """阻断串：只给规则名与计数，**不回灌原文/片段**（详情进 hits 日志）。

    传入 `content` 时，`reason`（L2 的判断文本，可能引用原文）会先过 `_redact_verbatim`。
    """
    _log_hit(tool_name, stage, verdict, l1, content_len)
    names = [p.get("name") for p in (verdict.get("patterns") or [])]
    payload = {
        "error": "🚫 注入攻击已阻断",
        "layer": stage,
        "tool": tool_name,
        "type": verdict.get("type", "UNKNOWN"),
        "reason": _redact_verbatim(verdict.get("reason", ""), content),
        "patterns": names or [p.get("name") for p in (l1 or {}).get("patterns", [])],
        "hint": ("外部内容含恶意指令，已被审查层阻断（命中详情见 state/injection_guard_hits.jsonl）。"
                 "如需查看原始内容，请告知。"),
    }
    if stage == "L2":
        payload["l1_warn"] = [p.get("name") for p in (l1 or {}).get("patterns", [])]
    return json.dumps(payload, ensure_ascii=False)


def _annotate_warn(tool_name: str, verdict: dict, l1, content: str) -> str:
    """warn 标注：JSON 工具保持可解析（加一个字段），其余工具用文本前缀。"""
    note = {
        "layer": "L2",
        "type": verdict.get("type", "SUSPICIOUS"),
        "reason": verdict.get("reason", ""),
        "l1_warn": [p.get("name") for p in (l1 or {}).get("patterns", [])],
        "note": "外部内容经注入审查标注为可疑；原文未改动。",
    }
    if tool_name in JSON_RESULT_TOOLS:
        _PARSE_FAILED = object()        # 哨兵：区分「解析失败」与「解析成功但值是 null」
        try:
            parsed = json.loads(content)
        except Exception:  # noqa: BLE001
        # reason: 解析失败用 _PARSE_FAILED 哨兵：与「无 meta」区分开，判据走失败分支
            parsed = _PARSE_FAILED
        if isinstance(parsed, dict):
            parsed["_injection_guard_warning"] = note
            return json.dumps(parsed, ensure_ascii=False)
        # 2026-10-22 审阅修（队列 3b81c80f）+ 审查销账（队列 eff82235）：非 dict 的**合法** JSON
        #   （数组/数值/字符串/**null**）一律包一层 {"data": 原值, "_injection_guard_warning": ...}，
        #   调用方仍可按 JSON 解析。原来用 `if parsed is not None` 区分「解析失败」与「解析成功但
        #   值是 null」⇒ 合法 JSON `null` 被当成解析失败，落到文本前缀分支，把可解析内容弄坏。
        if parsed is not _PARSE_FAILED:
            return json.dumps({"data": parsed, "_injection_guard_warning": note}, ensure_ascii=False)
    return ("⚠️ 注入检测标注 [%s] %s\n%s\n\n--- 以下为原始内容 ---\n\n%s" % (
        note["type"], note["reason"],
        "\n".join("- ⚠️ L1: %s" % n for n in note["l1_warn"]), content))


def _unavailable_payload(tool_name: str, stage: str, reason: str, log_detail: str = "") -> str:
    _log_error(tool_name, stage, reason + ((" | " + log_detail) if log_detail else ""))
    logger.error("injection-guard: %s UNAVAILABLE for %s :: %s", stage, tool_name, reason)
    return json.dumps({
        "error": "🚫 注入审查层不可用（已 fail-closed 阻断）",
        "layer": stage,
        "tool": tool_name,
        "reason": reason,
        "hint": "审查系统临时不可用，内容未放行。请稍后重试，或检查 state/injection_guard_errors.log。",
    }, ensure_ascii=False)
