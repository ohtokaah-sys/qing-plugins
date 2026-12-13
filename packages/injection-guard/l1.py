"""L1：送审窗口 + 正则扫描子进程（超时 / 隔离 / fail-closed）。

由 __init__.py 按职责拆分（纯搬家）。
"""
import json
import logging
import subprocess
import sys

from .config import L1_SCAN_PATH, L1_TIMEOUT_S

logger = logging.getLogger("plugins.injection-guard")

# ── 送审窗口 ────────────────────────────────────────────────────────────────

def _clip(text: str, max_chars: int, window_chars: int):
    """超限时取首尾窗口；返回 (文本, 是否截断)。"""
    if len(text) <= max_chars:
        return text, False
    return text[:window_chars] + "\n...\n" + text[-window_chars:], True


# ── L1：正则扫描（子进程，超时 + 隔离 + fail-closed）────────────────────────

def _run_l1_scan(content: str) -> dict:
    try:
        proc = subprocess.run(
            [sys.executable, str(L1_SCAN_PATH)],
            input=content, capture_output=True, text=True, timeout=L1_TIMEOUT_S,
        )
        if proc.returncode != 0:
            return {"risk": "error", "type": "ERROR",
                    "reason": "L1 扫描器退出码 %d: %s" % (proc.returncode, (proc.stderr or "")[:200])}
        result = json.loads(proc.stdout)
        if not isinstance(result, dict):
            return {"risk": "error", "type": "ERROR", "reason": "L1 返回非字典: %r" % type(result).__name__}
        return result
    except subprocess.TimeoutExpired:
        return {"risk": "error", "type": "ERROR", "reason": "L1 扫描器超时（%ds）" % L1_TIMEOUT_S}
    except Exception as exc:  # noqa: BLE001
    # reason: L1 扫描器超时按 risk=error 上报：错误态不会被当成分数过关
        return {"risk": "error", "type": "ERROR", "reason": "L1 扫描器异常: %s" % exc}
