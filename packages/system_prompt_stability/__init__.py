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
import json
import logging
import os
import time

logger = logging.getLogger(__name__)

_HERMES_HOME = os.environ.get("HERMES_HOME", os.path.expanduser("~/.hermes"))
_STATE_DIR = os.path.join(_HERMES_HOME, "state", "system_prompt_stability")
_EVENTS_LOG = os.path.join(_HERMES_HOME, "state", "cache_break_events.log")


def _event_log_path() -> str:
    return _EVENTS_LOG


def _baseline_path(session_id: str) -> str:
    return os.path.join(_STATE_DIR, f"{session_id}.json")


def _load_baseline(session_id: str):
    try:
        p = _baseline_path(session_id)
        if os.path.exists(p):
            with open(p) as f:
                return json.load(f)
    except Exception as e:
    # reason: 仅记录日志，不改变后续流程（旁路降级）
        logger.warning("system-prompt-stability: load baseline failed: %s", e)
    return None


def _save_baseline(session_id: str, turn_id, system_hash: str, size: int) -> None:
    try:
        os.makedirs(_STATE_DIR, exist_ok=True)
        with open(_baseline_path(session_id), "w") as f:
            json.dump(
                {
                    "session_id": session_id,
                    "first_turn": str(turn_id),
                    "system_hash": system_hash,
                    "system_size": size,
                    "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
                },
                f,
            )
    except Exception as e:
    # reason: 仅记录日志，不改变后续流程（旁路降级）
        logger.warning("system-prompt-stability: save baseline failed: %s", e)


def _append_event(session_id: str, turn_id, old_hash: str, new_hash: str, size: int) -> None:
    try:
        os.makedirs(os.path.dirname(_EVENTS_LOG), exist_ok=True)
        line = (
            f"{time.strftime('%Y-%m-%d %H:%M:%S')} | session={session_id} | "
            f"turn={turn_id} | hash {old_hash[:8]} -> {new_hash[:8]} | size={size}\n"
        )
        with open(_EVENTS_LOG, "a") as f:
            f.write(line)
        logger.warning("system-prompt-stability: CACHE BREAK session=%s turn=%s %s->%s",
                       session_id, turn_id, old_hash[:8], new_hash[:8])
    except Exception as e:
    # reason: 仅记录日志，不改变后续流程（旁路降级）
        logger.warning("system-prompt-stability: append event failed: %s", e)


def _inject(**kwargs) -> dict:
    """pre_llm_call hook — 检测系统提示稳定性。返回 {}（不改动上下文）。"""
    try:
        session_id = kwargs.get("session_id") or "unknown"
        turn_id = kwargs.get("turn_id") or 0
        is_first = bool(kwargs.get("is_first_turn", False))
        conv = kwargs.get("conversation_history") or []

        # 系统提示：优先取 hook 显式传入的 system_prompt（2026-08-05 修复——
        # 生产环境 system prompt 是独立缓存，不在 conversation_history 里，
        # 全库 3590 个 session 零 role=system 消息；此前实现只认
        # conversation_history[0]，导致真实环境永远静默跳过）
        sys_content = kwargs.get("system_prompt") or ""
        if not sys_content:
            # 回退：从 conversation_history 找 system 消息（兼容旧调用方）
            sys_msg = None
            for m in conv:
                if isinstance(m, dict) and m.get("role") == "system":
                    sys_msg = m
                    break
            if sys_msg is not None:
                content = sys_msg.get("content") or ""
                if isinstance(content, str):
                    sys_content = content
        if not sys_content:
            return {}

        system_hash = hashlib.sha256(sys_content.encode("utf-8")).hexdigest()
        size = len(sys_content)

        if is_first:
            # 首轮：存基线
            _save_baseline(session_id, turn_id, system_hash, size)
            return {}

        # 后续轮：对比基线
        base = _load_baseline(session_id)
        if base is None:
            # 无基线（例如进程重启后首轮不是 is_first）——静默重建
            _save_baseline(session_id, turn_id, system_hash, size)
            return {}

        if base.get("system_hash") != system_hash:
            _append_event(session_id, turn_id, base["system_hash"], system_hash, size)
            # 更新基线为当前值（避免同一漂移每轮重复告警）
            _save_baseline(session_id, turn_id, system_hash, size)
        return {}
    except Exception as e:
    # reason: 仅记录日志，不改变后续流程（旁路降级）
        logger.warning("system-prompt-stability: hook error: %s", e)
        return {}


def register(ctx) -> None:
    ctx.register_hook("pre_llm_call", _inject)
