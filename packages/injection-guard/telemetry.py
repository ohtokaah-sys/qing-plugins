"""落痕与心跳：hits/error JSONL、probe 心跳（不静默失败）。

由 __init__.py 按职责拆分（纯搬家）。
"""
import json
import logging
import os
import threading
import time
from pathlib import Path

from .config import (ERROR_LOG_PATH, HITS_LOG_PATH, PROBE_PATH, STATE_DIR,
                     VERSION, _PROBE_LOCK)

logger = logging.getLogger("plugins.injection-guard")

# ── 落痕（不静默失败）───────────────────────────────────────────────────────

def _append_jsonl(path: Path, record: dict) -> None:
    """原子追加一行 JSONL；失败只记日志，绝不影响主流程。"""
    try:
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
    except Exception as exc:  # noqa: BLE001
    # reason: 仅记录日志，不改变后续流程（旁路降级）
        logger.warning("injection-guard: cannot append %s: %s", path.name, exc)


def _log_error(tool_name: str, stage: str, reason: str) -> None:
    """审查层故障必须留痕：这个文件**出现即代表审查在静默失败**。"""
    try:
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y-%m-%dT%H:%M:%S")
        with open(ERROR_LOG_PATH, "a", encoding="utf-8") as fh:
            fh.write("[%s] tool=%s stage=%s reason=%s\n" % (stamp, tool_name, stage, reason))
    except Exception as exc:  # noqa: BLE001
    # reason: 仅记录日志，不改变后续流程（旁路降级）
        logger.error("injection-guard: cannot write error log: %s", exc)


def _log_hit(tool_name: str, stage: str, verdict: dict, l1, content_len: int) -> None:
    """命中详情只落盘、**不回灌进模型上下文**（被阻断的内容不得再交给模型）。"""
    hits = (verdict.get("patterns") if stage == "L1" else None) or (l1 or {}).get("patterns") or []
    _append_jsonl(HITS_LOG_PATH, {
        "ts": time.time(), "tool": tool_name, "stage": stage,
        "type": verdict.get("type"), "reason": verdict.get("reason"),
        "content_len": content_len,
        "patterns": [{"name": p.get("name"), "matched": (p.get("matched") or "")[:200],
                      "context": (p.get("context") or "")[:300]} for p in hits],
    })


def _probe(tool_name: str, verdict: str, stage: str = "") -> None:
    """心跳：证明钩子真的在跑（transform_tool_result 的失败模式是「跑了但没人知道」）。"""
    try:
        with _PROBE_LOCK:                       # 并发工具调用会同时进来，必须串行化读改写
            data = {"last_ts": time.time(), "total": 1, "last_tool": tool_name,
                    "last_verdict": verdict, "last_stage": stage, "version": VERSION}
            if PROBE_PATH.exists():
                old = json.loads(PROBE_PATH.read_text(encoding="utf-8"))
                data["total"] = int(old.get("total", 0)) + 1
                data["errors"] = int(old.get("errors", 0))
            else:
                data["errors"] = 0
            if verdict == "error":
                data["errors"] += 1
            STATE_DIR.mkdir(parents=True, exist_ok=True)
            tmp = PROBE_PATH.with_name("%s.%d.%d.tmp" % (PROBE_PATH.name, os.getpid(), threading.get_ident()))
            tmp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
            os.replace(tmp, PROBE_PATH)
    except Exception as exc:  # noqa: BLE001
    # reason: 仅记录日志，不改变后续流程（旁路降级）
        logger.warning("injection-guard: probe write failed: %s", exc)
