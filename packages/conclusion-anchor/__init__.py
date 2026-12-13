"""
结论锚点插件 — 异步输出侧事实验证 (v7)

架构:
  每轮 Pro 回复后 → hook 返回 None（让回复直接通过）
  → 后台 threading.Thread:
      ① Flash 主张提取
      ② Flash 直读 MEMORY.md 全文，逐条判断矛盾
      ③ 矛盾？→ send_weixin_direct() 追加 ⚡
      ④ 失败？→ 写 pending_alert 文件（下一轮注入）

v7 变更: 废除检索层（N5 embedding 0/10, N5.5 Flash+grep 1/10 双杀）
         改为 Flash 直读 MEMORY 全文做矛盾判断（N6 实测 10/10 召回）

2026-12-13 结构拆分（纯搬家，判定/文案/日志/返回结构逐字未改）:
  core.py            配置 + 与判据无关的工具（读 MEMORY / 调 Flash / 抽主张 / 词匹配 / 上下文消歧）
  entity_check.py    专名冲突判定（P1）
  claims_fulltext.py 主张全文校验（B+ 预过滤 → 组包 → 调 Flash → 解析 → 记日志）
  conclusions.py     输出侧 hook 入口与后台线程启动
  alerts.py          告警拼装 / pending 落盘 / 调试日志
  本文件只做导出与编排（_verify_in_background / register）。
"""
import asyncio
import logging
import os
import threading
import time

from .alerts import (PENDING_ALERT_DIR, _HOOK_LOG, _format_contradiction_alert, _hook_debug,
                     _pop_pending_alert, _write_pending_alert)  # noqa: F401  (兼容旧引用)
from .claims_fulltext import (_claims_prefilter, _entity_conflicts, _hard_contradictions,
                              _log_soft_mismatches, _parse_verify_payload,
                              _verify_claims_fulltext)  # noqa: F401
from .conclusions import (_inject_pending, _skip_reason, _start_background_verify,
                          _verify_conclusions)  # noqa: F401
from .core import (CLAIM_EXTRACTION_SP, FULLTEXT_VERIFY_PROMPT, LLM_CHAT_URL, LLM_KEY,
                   MEMORY_PATH, MIN_RESPONSE_LENGTH, STATE_DB_PATH, TRANSIENT_KEYWORDS,
                   TRANSIENT_PATTERNS, VERIFY_TIMEOUT, _call_flash, _context_filter,
                   _extract_claims, _is_transient, _load_entity_whitelist, _load_memory,
                   _word_match, logger)  # noqa: F401
from .entity_check import (_claim_entities, _entity_check, _has_assertion,
                           _memory_has_other_conflict, _names_of)  # noqa: F401


def _verify_in_background(response_text: str, session_id: str, chat_id: str):
    """后台验证任务（在独立线程中运行）— v7: 主张提取→全文直读验证→⚡投递"""
    try:
        # Step 1: 主张提取
        claims = _extract_claims(response_text)
        if not claims:
            return

        # Step 2: 全文直读验证（v9: B+ 消歧 + D3 判定 + P1 实体校验）
        contradictions = _verify_claims_fulltext(claims, session_id)
        if not contradictions:
            return

        alert_msg = _format_contradiction_alert(contradictions)

        # Step 3: Priority 1 — 直发
        try:
            from gateway.platforms.weixin import send_weixin_direct
            result = asyncio.run(asyncio.wait_for(
                send_weixin_direct(
                    extra={},
                    token=None,
                    chat_id=chat_id,
                    message=alert_msg,
                ),
                timeout=5.0,
            ))
            if isinstance(result, dict) and result.get("success"):
                logger.info(f"conclusion-anchor: ⚡ sent to {chat_id}")
                return
            logger.warning(f"conclusion-anchor: direct send failed: {result}")
        except Exception as e:
        # reason: 仅记录日志，不改变后续流程（旁路降级）
            logger.warning(f"conclusion-anchor: direct send exception: {e}")

        # Step 4: Priority 2 — 写 pending_alert
        alert_path = _write_pending_alert(session_id, chat_id, alert_msg)
        logger.warning(f"conclusion-anchor: ⚡ queued to {alert_path}")

    except Exception as e:
    # reason: 仅记录日志，不改变后续流程（旁路降级）
        logger.error(f"conclusion-anchor: background verify crashed: {e}", exc_info=True)


def register(ctx):
    """注册 transform_llm_output hook"""
    # 落盘标记：证明 register() 被执行
    # 2026-10-22 审查修（队列 fe0d88b4）：①共享 /tmp 下 open("w") 会跟随预先摆好的符号链接
    #   越权覆盖任意文件 ⇒ 改 O_EXCL|O_NOFOLLOW（存在即放弃）；②原文 logger 谎称 "registered v7 hook"，
    #   而注册那行是注释——按实际状态如实记录，否则排查时会被日志带偏。
    try:
        _fd = os.open("/tmp/conclusion_anchor_loaded",
                      os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
        with os.fdopen(_fd, "w") as f:
            f.write(f"loaded at {time.strftime('%Y-%m-%dT%H:%M:%S')}\n")
    except OSError:
        pass
    # ⛔ 已退役（2026-10-11）：职责由 output-orchestrator 接管（p05）。此注册会让
    #    「谁重新启用本插件 → 立刻重现 2026-08-10 的 first-wins 遮蔽事故（88% 轮次
    #    orchestrator 返回值被丢弃）」这颗雷一直埋着，故注释。要恢复需先读事故记录。
    # ctx.register_hook("transform_llm_output", _verify_conclusions)
    logger.info("conclusion-anchor: loaded, hook NOT registered (retired 2026-10-11 → output-orchestrator)")
