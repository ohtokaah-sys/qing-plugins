"""intent-drift-guard._drift_steps — 意图切换判据的守卫/短语/留痕步骤（2026-12-13 F2 从 __init__ 下沉）。

纯搬家：判定顺序、正则、文案、日志、返回结构未改。
父模块（.）的名字一律在函数内解析——插件加载器先 exec 兄弟模块、后 exec __init__。
"""

import json
import logging
import os
import re
import time

def _guard_user_message(kwargs):
    """入参守卫 + 窗口裁剪：返回 (text, recent, history_len)；不该判 → None。"""
    from . import _is_system_msg  # 调用时解析（父模块持有 SYSTEM_PREFIX 与判据）
    user_msg = kwargs.get("user_message", "") or ""
    if not isinstance(user_msg, str):
        return None  # 多模态 list 守卫
    if kwargs.get("is_first_turn", True):
        return None  # 保守默认首轮

    text = user_msg.strip()
    if not text:
        return None
    if _is_system_msg(text):
        return None

    history = kwargs.get("conversation_history", []) or []
    history = history[:-1]  # 去当前轮（实施时日志验证假设）
    recent = history[-10:]  # 窗口限定

    # 任务状态门控：最近 4 条无 assistant/tool 交付 → 无旧任务 → 不触发
    has_recent_task = any(
        m.get("role") in ("assistant", "tool") for m in recent[-4:]
    )
    if not has_recent_task:
        return None
    return text, recent, len(history)


def _phrase_hit(text):
    """命中短语（存实际命中词，非正则整串）；命中词本身在排除表 → 视为同任务调整。"""
    from . import DRIFT_PHRASES, EXCLUDE  # 调用时解析（加载器先 exec 兄弟模块）
    hit = None
    for pat in DRIFT_PHRASES:
        m = re.search(pat, text)
        if m:
            hit = m.group(0)
            break
    if not hit:
        return None
    # 排除表：命中词本身在排除表 → 同任务调整
    if hit in EXCLUDE:
        return None
    return hit


def _chmod600(log_path):
    """敏感日志置 600；失败走降级留痕（不静默、不崩）。"""
    try:
        os.chmod(log_path, 0o600)  # 敏感信息权限
    except Exception as _ce:
    # reason: chmod 600 失败时该日志仍可写：权限降级属需人工介入项，改为写降级留痕（不再静默）
        try:
            from ._degraded import degraded
            degraded("intent-drift.chmod600", f"{type(_ce).__name__}: {_ce} path={log_path}")
        except Exception:
        # reason: 留痕模块自身不可用时只放弃留痕，不得把权限问题升级成崩溃
            pass


def _log_drift_hit(hit, text, total):
    """命中日志（敏感截断 30 字 + 加分母）。"""
    from . import STATE_DIR
    try:
        entry = {
            "t": time.strftime("%Y-%m-%d %H:%M:%S"),
            "hit": hit,
            "msg": text[:30],
            "total": total,
        }
        os.makedirs(STATE_DIR, exist_ok=True)
        log_path = os.path.join(STATE_DIR, "intent_drift_log.jsonl")
        with open(log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        _chmod600(log_path)
    except Exception:
    # reason: 同上：chmod 失败不阻断写入，避免因权限问题丢审计记录（记录在案优于拒绝记录）
        pass


def _write_probe():
    """probe（hook 生效心跳）。"""
    from . import STATE_DIR
    try:
        with open(os.path.join(STATE_DIR, "intent_drift_probe"), "w") as f:
            f.write(time.strftime("%Y-%m-%d %H:%M:%S"))
    except Exception:
    # reason: 写 intent-drift 探针失败：探针供巡检读取，不影响本次裁决
        pass