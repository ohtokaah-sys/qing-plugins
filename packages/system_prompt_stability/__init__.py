"""system_prompt_stability — pre_llm_call hook

检测系统提示字节稳定性，防缓存破坏（2026-08-04 CI #2 落地）。

背景：MEMORY.md 变更 → 摘要 15 分钟内再生（mtime 门控）→ 跨天会话下轮
系统提示字节变化 → 前缀缓存失效 → 全价重算。现有命中率监控是慢信号
（日级），本插件提供每轮即时信号。

机制：
- is_first_turn=True → 取 conversation_history[0]（role=system）算 sha256 存基线
- 后续轮次对比 → 不等 → logger.warning + append cache_break_events.log
- 防御：找不到 system 消息跳过；全 try/except 包住（三层安全网，照抄
  memory_summary_hook 模式）；绝不抛异常影响对话。

来源：CI #2026-08-04 #2 双区注入保缓存（TencentDB 启发 + 内部第十人
deleg_ba5c0fe9 复核落地路径）。
"""

import hashlib

import logging
import os


logger = logging.getLogger(__name__)

_HERMES_HOME = os.environ.get("HERMES_HOME", os.path.expanduser("~/.hermes"))
_STATE_DIR = os.path.join(_HERMES_HOME, "state", "system_prompt_stability")
_EVENTS_LOG = os.path.join(_HERMES_HOME, "state", "cache_break_events.log")


def _event_log_path() -> str:
    return _EVENTS_LOG


def _baseline_path(session_id: str) -> str:
    return os.path.join(_STATE_DIR, f"{session_id}.json")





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
    except Exception as e:
    # reason: 仅记录日志，不改变后续流程（旁路降级）
        logger.warning("system-prompt-stability: hook error: %s", e)
        return {}


def register(ctx) -> None:
    ctx.register_hook("pre_llm_call", _inject)