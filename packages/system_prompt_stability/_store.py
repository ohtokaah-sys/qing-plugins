"""system_prompt_stability._store — 基线与事件日志的存储层（2026-12-13 F2 从 __init__ 下沉）。

纯搬家：路径、写盘顺序、告警文案、返回结构未改。
logger 名与父模块一致（取 __name__ 的父前缀），日志路由不变。
"""

import json
import logging
import os
import time

logger = logging.getLogger(__name__.rsplit(".", 1)[0])

def _load_baseline(session_id: str):
    from . import _baseline_path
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
    from . import _STATE_DIR, _baseline_path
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
    from . import _event_log_path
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


def _system_content(kwargs, conv) -> str:
    """取系统提示：优先 hook 显式传入的 system_prompt，回退 conversation_history 里的 system。"""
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
    return sys_content


def _check_against_baseline(session_id, turn_id, is_first, system_hash, size) -> None:
    """首轮存基线；后续轮对比——不等则记事件并刷新基线（避免同一漂移每轮重复告警）。"""
    if is_first:
        # 首轮：存基线
        _save_baseline(session_id, turn_id, system_hash, size)
        return

    # 后续轮：对比基线
    base = _load_baseline(session_id)
    if base is None:
        # 无基线（例如进程重启后首轮不是 is_first）——静默重建
        _save_baseline(session_id, turn_id, system_hash, size)
        return

    if base.get("system_hash") != system_hash:
        _append_event(session_id, turn_id, base["system_hash"], system_hash, size)
        # 更新基线为当前值（避免同一漂移每轮重复告警）
        _save_baseline(session_id, turn_id, system_hash, size)

