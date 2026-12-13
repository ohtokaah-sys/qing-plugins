"""conclusion-anchor 的告警文件与调试落盘辅助（从 __init__ 拆出，2026-12-13）。

拆出原因：__init__.py 单文件 652 行超过质量闸阈值（600）；这四个函数只依赖 stdlib，
搬出去既降文件长度又让它们可单测。判定逻辑一行未改。
"""
import json
import os
import tempfile
import time

PENDING_ALERT_DIR = os.path.expanduser("~/.hermes/pending_alerts")
_HOOK_LOG = os.path.join(tempfile.gettempdir(), "conclusion_hook_called")


def _hook_debug(msg: str) -> None:
    """hook 调试落盘（失败不影响判定）。"""
    try:
        with open(_HOOK_LOG, "a") as f:
            f.write(msg + "\n")
    except OSError:
        # reason: 调试落盘失败不抛：它只服务排查，丢掉这条日志不影响 hook 行为
        pass


def _format_contradiction_alert(contradictions: list[dict]) -> str:
    """格式化 ⚡ 消息"""
    n = len(contradictions)
    lines = [f"⚡ 事实锚点：上一条回复存在 {n} 处可能矛盾\n"]
    for i, c in enumerate(contradictions, 1):
        claim = c.get("claim", "") if isinstance(c, dict) else str(c)
        lines.append(f'{i}. "{claim}"')
        if isinstance(c, dict) and c.get("explanation"):
            lines.append(f"   → {c['explanation']}")
        lines.append("")
    lines.append("💡 以上矛盾可能影响后续对话，建议确认后纠正。")
    return "\n".join(lines)


def _write_pending_alert(session_id: str, chat_id: str, alert_msg: str) -> str:
    """写入 pending_alert 文件 → 返回路径"""
    os.makedirs(PENDING_ALERT_DIR, exist_ok=True)
    ts = int(time.time())
    path = os.path.join(PENDING_ALERT_DIR, f"{session_id}_{ts}.json")
    data = {
        "session_id": session_id,
        "chat_id": chat_id,
        "alert_msg": alert_msg,
        "attempts": 0,
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
    }
    with open(path, "w") as f:
        json.dump(data, f, ensure_ascii=False)
    return path


def _pop_pending_alert(session_id: str) -> dict | None:
    """读取最早未投递的 pending_alert 并清理"""
    if not os.path.exists(PENDING_ALERT_DIR):
        return None
    files = sorted(
        [f for f in os.listdir(PENDING_ALERT_DIR) if f.startswith(session_id)],
        key=lambda x: os.path.getmtime(os.path.join(PENDING_ALERT_DIR, x)),
    )
    for fname in files:
        path = os.path.join(PENDING_ALERT_DIR, fname)
        try:
            with open(path) as f:
                data = json.load(f)
            os.remove(path)
            return data
        except Exception:
        # reason: 读/删 pending 文件失败时按「本会话无待注入」处理：后续 return 的是原响应，裁决不变，只是少一条提示
            pass
    return None


# ═══════════════════════════════════════════════
# Hook 主入口
# ═══════════════════════════════════════════════
