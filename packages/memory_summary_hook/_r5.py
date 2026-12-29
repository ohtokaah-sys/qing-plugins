"""memory_summary_hook R5 动态检索块（自 __init__.py 搬移；行为不变，仅拆 helper 降 CCN）。"""
import logging
import os
import time

logger = logging.getLogger(__name__)
_HERMES_HOME = os.environ.get("HERMES_HOME", os.path.expanduser("~/.hermes"))

_R5_CACHE = {"key": None, "ts": 0.0, "block": ""}


def _r5_user_text(kwargs):
    msgs = kwargs.get("messages") or []
    for m in reversed(list(msgs)):
        if isinstance(m, dict) and m.get("role") == "user":
            c = m.get("content")
            if isinstance(c, str):
                return c
            if isinstance(c, list):
                return " ".join(b.get("text", "") for b in c if isinstance(b, dict))
            return ""
    return ""


def _r5_cache_hit(key, now):
    return _R5_CACHE["key"] == key and now - _R5_CACHE["ts"] < 30


def _r5_run_query(text):
    import subprocess, sys
    script = os.path.join(_HERMES_HOME, "scripts", "r5_inject.py")
    if not os.path.exists(script):
        return ""
    r = subprocess.run([sys.executable, script, "--mode", "query", "--query", text[:4000]],
                       capture_output=True, text=True, timeout=8)
    if r.returncode != 0:
        logger.warning("memory-summary-hook: r5 query rc=%s %s", r.returncode, (r.stderr or "")[-200:])
        return ""
    return (r.stdout or "").strip()


def _r5_query_block(kwargs):
    """R5（2026-11-28）：取当前轮 user message → r5_inject.py 检索命中条目（≤~350c）；同消息 30s 缓存。"""
    text = _r5_user_text(kwargs)
    if not text.strip():
        return ""
    key = (hash(text[:2000]), len(text))
    now = time.time()
    if _r5_cache_hit(key, now):
        return _R5_CACHE["block"]
    blk = _r5_run_query(text)
    _R5_CACHE.update({"key": key, "ts": now, "block": blk})
    return blk
