"""输出侧 hook 入口与后台线程启动（2026-12-13 从 __init__ 拆出）。"""
import logging
import os
import tempfile
import threading
import time

from .alerts import _HOOK_LOG, _hook_debug, _pop_pending_alert
from .core import MIN_RESPONSE_LENGTH, logger

def _skip_reason(response_text, session_id, platform) -> str | None:
    """三道跳过门：非 cron/内部会话、仅 weixin、够长。返回原因串或 None（不跳过）。"""
    if not session_id or str(session_id).startswith("cron_"):
        return f"  → BLOCKED at guard1: session={session_id}"
    if platform != "weixin":
        return f"  → BLOCKED at guard2: platform={platform}"
    if (not response_text or not isinstance(response_text, str)
            or len(response_text.strip()) < MIN_RESPONSE_LENGTH):
        n = len(str(response_text)) if response_text else "None"
        return f"  → BLOCKED at guard3: len={n}"
    return None


def _inject_pending(session_id, response_text):
    """上一轮遗留的 ⚡ 提示拼到本条回复尾部；没有则返回 None。"""
    try:
        pending = _pop_pending_alert(session_id) if session_id else None
        if isinstance(pending, dict):
            alert = pending.get("alert_msg", "")
            if alert and isinstance(response_text, str):
                logger.info(f"conclusion-anchor: injecting pending ⚡ for session {session_id}")
                return response_text + "\n\n---\n" + alert
    except Exception:
        # reason: 注入提示失败时把原响应原样返回：用户看到的是未加提示的回复，比丢回复安全；调用方另有 hook 级兜底日志
        pass
    return None


def _start_background_verify(response_text, session_id) -> None:
    """取 chat_id 后起 daemon 线程做后台校验（失败只记日志）。"""
    try:
        from gateway.session_context import get_session_env
        chat_id = get_session_env("HERMES_SESSION_CHAT_ID")
        if not chat_id:
            return
        threading.Thread(target=_verify_in_background,
                         args=(str(response_text), str(session_id), str(chat_id)),
                         daemon=True).start()
    except Exception as e:
        # reason: 仅记录日志，不改变后续流程（旁路降级）
        logger.error(f"conclusion-anchor: hook setup failed: {e}", exc_info=True)


def _verify_conclusions(response_text, session_id=None, model=None, platform=None, **kwargs):
    """transform_llm_output hook 入口（同步，fire-and-forget 后台线程）。

    2026-12-13 拆解：原 54 行/CCN 18 → 三道跳过门 + 注入 + 起线程各成一个辅助。
    """
    _hook_debug(f"hook called | session={session_id} | platform={platform} | "
                f"len={len(str(response_text))} | time={time.strftime('%H:%M:%S')}")
    reason = _skip_reason(response_text, session_id, platform)
    if reason:
        _hook_debug(reason)
        return None
    injected = _inject_pending(session_id, response_text)
    if injected is not None:
        return injected
    _start_background_verify(response_text, session_id)
    return None  # let original response through unchanged
