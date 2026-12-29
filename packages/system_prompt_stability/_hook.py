"""system_prompt_stability pre_llm_call hook 实现。"""
import hashlib
import logging

from ._store import _check_against_baseline, _system_content

logger = logging.getLogger(__name__)


def _inject(**kwargs) -> dict:
    """pre_llm_call hook — 检测系统提示稳定性。返回 {}（不改动上下文）。"""
    from ._store import _check_against_baseline, _system_content  # 调用时解析（加载器先 exec 兄弟模块）
    try:
        session_id = kwargs.get("session_id") or "unknown"
        turn_id = kwargs.get("turn_id") or 0
        is_first = bool(kwargs.get("is_first_turn", False))
        conv = kwargs.get("conversation_history") or []

        sys_content = _system_content(kwargs, conv)
        if not sys_content:
            return {}

        system_hash = hashlib.sha256(sys_content.encode("utf-8")).hexdigest()
        size = len(sys_content)

        _check_against_baseline(session_id, turn_id, is_first, system_hash, size)
        return {}
    except Exception as e:  # reason: 仅记录日志，不改变后续流程（旁路降级）
        logger.warning("system-prompt-stability: hook error: %s", e)
        return {}
