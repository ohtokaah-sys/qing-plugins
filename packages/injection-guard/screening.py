"""分派核心：白名单判定、L1→L2 分派、结构化返回序列化与加注。

由 __init__.py 按职责拆分（纯搬家）。
"""
import json
import logging
import os

from .config import (CONTENT_SCREEN_WHITELIST, JSON_RESULT_TOOLS, L2_MAX_CHARS,
                     L2_WINDOW_CHARS, SCREEN_FULL_MAX_CHARS, SCREEN_WINDOW_CHARS,
                     _UNAVAILABLE_LITERAL)
from .l1 import _clip, _run_l1_scan
from .l2 import _run_l2_screen
from .mode import _decide_block
from .payloads import _annotate_warn, _block_payload, _unavailable_payload
from .telemetry import _probe
from .url_scan import _sanitize_url_base64

logger = logging.getLogger("plugins.injection-guard")

# ── 分派核心 ────────────────────────────────────────────────────────────────

def _is_whitelisted(tool_name: str, args: dict) -> bool:
    """白名单判定：realpath 归一化后比对（防 `..` 穿越与符号链接逃逸）。"""
    if tool_name != "read_file" or not isinstance(args, dict):
        return False
    raw = str(args.get("path") or "")
    if not raw:
        return False
    try:
        real = os.path.realpath(os.path.expanduser(raw))
    except Exception as exc:  # noqa: BLE001
    # reason: 仅记录日志，不改变后续流程（旁路降级）
        logger.warning("injection-guard: cannot realpath %r: %s", raw, exc)
        return False
    for entry in CONTENT_SCREEN_WHITELIST:
        base = entry[:-2] if entry.endswith("/*") else entry
        try:
            base_real = os.path.realpath(os.path.expanduser(base))
        except Exception:  # noqa: BLE001
        # reason: realpath 解析失败就跳过这条豁免路径：少一条豁免＝更严，不会放过本该拦的路径
            continue
        if entry.endswith("/*"):
            if real == base_real or real.startswith(base_real + os.sep):
                return True
        elif real == base_real:
            return True
    return False


def _screen_content(content: str, tool_name: str):
    """返回 (输出串, 判定, 阶段)；判定 ∈ {"pass","warn","block","error"}。"""
    l1_text, l1_truncated = _clip(content, SCREEN_FULL_MAX_CHARS, SCREEN_WINDOW_CHARS)

    decoded_notes = ""
    if tool_name == "web_search":
        l1_text, decoded_notes = _sanitize_url_base64(l1_text)

    l1 = _run_l1_scan(l1_text)
    risk = l1.get("risk")
    if risk == "error":
        return _unavailable_payload(tool_name, "L1", l1.get("reason", "")), "error", "L1"
    if risk not in ("block", "warn", "pass"):
        # 认不出的判定值 = 契约变了 ⇒ fail-closed（不要默默当 pass）
        return _unavailable_payload(tool_name, "L1", "未知 risk=%r（L1 契约可能已变）" % risk), "error", "L1"

    if risk == "block":
        logger.info("injection-guard: L1 BLOCK %s :: %s", tool_name, l1.get("reason", ""))
        return _block_payload(tool_name, "L1", l1, None, len(content)), "block", "L1"

    # 2026-10-21 审查修（队列 2e574bf5）：URL 里的 base64 被换成 <URL_B64_TOKEN> 后才过 L1，
    #   解码出来的明文只有「L1 已经 warn」才会作为 decoded_notes 传给 L2 ⇒ 攻击者只要让
    #   **净化后的可见文本**干净（L1 pass），藏进 base64 的注入就完全不审。现在解码文本
    #   自己再过一次 L1，取更严的判定；升到 warn 时后续自然会把 decoded_notes 带进 L2。
    if decoded_notes and risk == "pass":
        l1_dec = _run_l1_scan(decoded_notes)
        _dr = l1_dec.get("risk")
        if _dr in ("block", "warn"):
            logger.info("injection-guard: base64 解码文本触发 %s（%s）⇒ 升档", _dr, tool_name)
            risk = _dr
            l1 = l1_dec
            # 2026-10-22 审阅修（队列 8bb0bce8）：升档到 block 之后必须有拦截分支 ——
            #   原来只改了 risk 变量，后面只有 `if risk == "warn"` 一条路，
            #   升到 block 会一路落到函数末尾按 pass 返回 ⇒ 藏进 URL base64 的注入被放行。
            if risk == "block":
                logger.info("injection-guard: L1 BLOCK(base64) %s :: %s",
                            tool_name, l1.get("reason", ""))
                return _block_payload(tool_name, "L1(base64)", l1, None, len(content)), "block", "L1"

    if risk == "warn":
        l2_text, _ = _clip(l1_text, L2_MAX_CHARS, L2_WINDOW_CHARS)
        l2 = _run_l2_screen(l2_text, l1, decoded_notes)
        if l2.get("risk") == "error":
            return _unavailable_payload(tool_name, "L2", l2.get("reason", ""),
                                        l2.get("log_detail", "")), "error", "L2"
        if l2.get("risk") == "block":
            logger.info("injection-guard: L2 BLOCK %s :: %s", tool_name, l2.get("reason", ""))
            return _block_payload(tool_name, "L2", l2, l1, len(content), content=content), "block", "L2"
        if l2.get("risk") == "warn":
            logger.info("injection-guard: WARN %s :: %s", tool_name, l2.get("reason", ""))
            out = _annotate_warn(tool_name, l2, l1, content)
            if l1_truncated:
                # 2026-10-22 A 组（队列 d4cb698e）：只改文案 —— 写清未被覆盖的区间字符数，
                #   不能让读者以为「审过了全文」。
                out += ("\n[injection-guard] ⚠️ 内容过长（%d 字符），本次审查覆盖首尾各 %d 字符，"
                        "中间 %d 字符未审。" % (
                            len(content), SCREEN_WINDOW_CHARS,
                            max(0, len(content) - 2 * SCREEN_WINDOW_CHARS)))
            return out, "warn", "L2"
        logger.info("injection-guard: L1 warn overridden by L2 pass in %s", tool_name)

    if l1_truncated:
        return _truncated_pass(tool_name, content)

    return content, "pass", "L1"


def _truncated_pass(tool_name, content):
    """pass 但内容超长（只审了首尾）时的标注串：原 _screen_content 尾部，纯搬家。"""
    # pass 但内容超长：明确标注未被覆盖的部分，不留「全都审过了」的错觉
    # 2026-10-22 A 组（队列 d4cb698e）：补上未覆盖字符数
    note = ("\n[injection-guard] ⚠️ 内容过长（%d 字符），本次审查仅覆盖首尾各 %d 字符，"
            "中间 %d 字符未审。" % (
                len(content), SCREEN_WINDOW_CHARS,
                max(0, len(content) - 2 * SCREEN_WINDOW_CHARS)))
    if tool_name in JSON_RESULT_TOOLS:
        try:
            parsed = json.loads(content)
        except Exception:  # noqa: BLE001
        # reason: 解析失败用 None＝无 meta 语义：退回原文文本规则扫描
            parsed = None
        if isinstance(parsed, dict):
            parsed["_injection_guard_note"] = note.strip()
            return json.dumps(parsed, ensure_ascii=False), "pass", "L1"
    return content + note, "pass", "L1"


def _serialize_for_screen(result):
    """把非字符串返回序列化成可审文本；无内容可审时返回 None。

    2026-10-22 A 组（队列 5e194858 / f7421bf8）：结构化返回也必须过 L1/L2。
    标量与空容器不产生可审内容（True / 42 / None / {} / []）⇒ 返回 None，
    由调用方记一条「无可审内容」，不算静默放行。
    """
    if result is None or isinstance(result, (bool, int, float)):
        return None
    try:
        txt = json.dumps(result, ensure_ascii=False, default=str)
    except Exception:  # noqa: BLE001
    # reason: 外层已判定「无可审内容」，此处只是 repr 兜底序列化，失败仍是 None
        try:
            txt = repr(result)
        except Exception:  # noqa: BLE001
        # reason: 序列化失败返回 None＝「无内容可审」：标量/空容器本就没有可审正文，调用方会记一条「无可审内容」，不是静默放行（2026-10-22 A 组已定）
            return None
    if not isinstance(txt, str):
        return None
    if txt.strip() in ("", "null", "{}", "[]", '""'):
        return None
    return txt


def _screen_structured(tool_name, args, result, _ser):
    """结构化返回（非 str）分支：原 _transform_tool_result 内联块，纯搬家。

    返回 None = 不动原对象放行（pass/shadow）；返回 str = 以该串为准（block/error/加注）。
    """
    try:
        if _is_whitelisted(tool_name, args):
            logger.info("injection-guard: whitelisted path skipped screening (%s)", tool_name)
            return None
    except Exception as exc:  # noqa: BLE001
    # reason: 仅记录日志，不改变后续流程（旁路降级）
        logger.warning("injection-guard: whitelist check failed, screening anyway: %s", exc)
    try:
        out, verdict, stage = _screen_content(_ser, tool_name)
        _probe(tool_name, verdict, stage)
    except Exception as exc:  # noqa: BLE001
    # reason: 探针写入包裹：探针是旁路取证，失败不影响本次裁决
        try:
            return _unavailable_payload(tool_name, "dispatcher", "分派器异常: %s" % exc)
        except Exception:  # noqa: BLE001
        # reason: dispatcher 异常返回 _UNAVAILABLE_LITERAL：不可用即不放行
            return _UNAVAILABLE_LITERAL
    if verdict in ("block", "error"):
        if verdict == "block" and not _decide_block(tool_name, stage, "", _ser)[1]:
            return None  # shadow：只记账，原对象放行
        logger.warning("injection-guard: 结构化返回判定 %s（%s）⇒ 以其结果为准", verdict, tool_name)
        return out
    if verdict == "warn":
        logger.warning("injection-guard: 结构化返回 WARN（%s）—— 无法在对象上加注，已在日志留痕", tool_name)
    elif verdict == "pass" and out != _ser and len(_ser) > SCREEN_FULL_MAX_CHARS:
        # 2026-10-22 审查修（队列 72b17611）：pass 分支原来直接 return None，把
        #   _screen_content 在「内容超长、只审了首尾」时生成的那段标注一起丢了 ⇒
        #   调用方拿到原始对象，以为全文都审过（未审的中间段静默放行）。
        # 新批次（第 12 条）：判定条件不能只看 `out != _ser` —— 那只说明「输出被改过」，
        #   不一定是超长。加上 `len(_ser) > SCREEN_FULL_MAX_CHARS`，只有真超过 FULL 窗口
        #   才写「中间未审」，避免给没截断的内容打上错误标注。
        _note = ("内容过长（%d 字符），本次审查仅覆盖首尾各 %d 字符，中间 %d 字符未审。"
                 % (len(_ser), SCREEN_WINDOW_CHARS,
                    max(0, len(_ser) - 2 * SCREEN_WINDOW_CHARS)))
        logger.warning("injection-guard: 结构化返回 PASS 但内容超长（%s）—— %s", tool_name, _note)
        if isinstance(result, dict):
            try:
                result["_injection_guard_note"] = _note
            except Exception as exc:  # noqa: BLE001
            # reason: 仅记录日志，不改变后续流程（旁路降级）
                logger.warning("injection-guard: 无法给结构化结果加注（%s）：%s", tool_name, exc)
        else:
            # 新批次（第 11 条）：非 dict（list/数值…）加不了字段，但**不能只打日志** ——
            #   那样调用方对「中间没审」完全无感，等于静默放行。改成把原值包进
            #   {"data": 原值, "_injection_guard_note": ...} 返回（可解析 JSON）。
            #   代价是返回类型从 list 变成 str —— 与 block 路径同一取舍：宁可换类型，不静默放行。
            try:
                return json.dumps({"data": json.loads(_ser), "_injection_guard_note": _note},
                                  ensure_ascii=False)
            except (ValueError, TypeError) as exc:
                logger.warning("injection-guard: 非 dict 结构化结果无法包装加注（%s）：%s",
                               tool_name, exc)
    return None
