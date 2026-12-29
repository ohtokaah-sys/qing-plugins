"""主张全文校验（2026-12-13 从 __init__ 拆出：预过滤 / 组包 / 调用 / 解析 / 记日志）。"""
import json
import re

from .core import (FULLTEXT_VERIFY_PROMPT, VERIFY_TIMEOUT, _call_flash, _context_filter,
                   _is_transient, _load_memory, logger)
from .entity_check import _entity_check

def _claims_prefilter(claims: list[dict], session_id: str = None) -> list[dict]:
    """B+ 预过滤（去掉 transient 会话状态）+ 上下文消歧。"""
    before = len(claims)
    kept = [c for c in claims if not _is_transient(c.get("claim", ""))]
    if before != len(kept):
        logger.info(f"conclusion-anchor: B+ filtered {before}→{len(kept)} claims")
    return _context_filter(kept, session_id)


def _hard_contradictions(parsed: list) -> list[dict]:
    """D3 三级判定里的 HARD_CONTRADICTION 集合。"""
    return [{"claim": c.get("claim", ""), "explanation": c.get("explanation", "")}
            for c in parsed if c.get("verdict") == "HARD_CONTRADICTION"]


def _entity_conflicts(parsed: list, memory: str) -> list[dict]:
    """P1 实体校验：对非 HARD 的 claim 也做专名冲突检测。"""
    out = []
    for c in parsed:
        if c.get("verdict") == "HARD_CONTRADICTION":
            continue
        claim_text = c.get("claim", "")
        if _entity_check(claim_text, memory):
            out.append({"claim": claim_text,
                        "explanation": f"专有名词冲突: {c.get('explanation', 'D3未检测到')}"})
            logger.info(f"conclusion-anchor: P1 entity check found missed conflict: {claim_text[:80]}")
    if out:
        logger.warning(f"conclusion-anchor: P1 added {len(out)} entity-based contradictions")
    return out


def _log_soft_mismatches(parsed: list) -> None:
    """SOFT_MISMATCH 只记日志、不推送。"""
    soft = [c for c in parsed if c.get("verdict") == "SOFT_MISMATCH"]
    if not soft:
        return
    logger.info(f"conclusion-anchor: {len(soft)} SOFT_MISMATCH(es) logged (not pushed)")
    for sm in soft:
        logger.info(f"  SOFT: {sm.get('claim','')[:80]} → {sm.get('explanation','')[:80]}")


def _parse_verify_payload(content: str, memory: str) -> list[dict]:
    """解析 Flash 返回的 JSON 数组 → 矛盾列表（HARD + P1 实体冲突）。解析失败返回 []。"""
    try:
        json_match = re.search(r"\[.*\]", content, re.DOTALL)
        if not json_match:
            return []
        parsed = json.loads(json_match.group())
        if not isinstance(parsed, list):
            return []
        contradictions = _hard_contradictions(parsed)
        contradictions.extend(_entity_conflicts(parsed, memory))
        if contradictions:
            logger.warning(f"conclusion-anchor: {len(contradictions)} HARD_CONTRADICTION(s) found, pushing ⚡")
        _log_soft_mismatches(parsed)
        return contradictions
    except (json.JSONDecodeError, ValueError):
        logger.warning(f"conclusion-anchor: failed to parse verify JSON: {content[:200]}")
        return []


def _verify_claims_fulltext(claims: list[dict], session_id: str = None) -> list[dict]:
    """v9: B+ 预过滤 + 上下文消歧 + D3 三级判定 + P1 实体校验（2026-06-30 部署）。

    2026-12-13 拆解：原 82 行单体（嵌套 6）按「过滤 / 组包 / 调用 / 解析 / 记日志」分成 5 段，
    判定顺序、日志文案、短路语义逐条保留。
    """
    claims = _claims_prefilter(claims, session_id)
    memory = _load_memory()
    if not memory or not claims:
        return []
    claims_json = json.dumps(
        [{"id": i, "claim": c.get("claim", ""), "context": c.get("context", "")}
         for i, c in enumerate(claims)],
        ensure_ascii=False, indent=2,
    )
    prompt = FULLTEXT_VERIFY_PROMPT.format(memory_text=memory, claims_json=claims_json)
    result = _call_flash(
        "你是一个精确的事实一致性校验器。只返回与 MEMORY.md 矛盾的主张。",
        prompt, VERIFY_TIMEOUT,
    )
    if result.get("error"):
        logger.warning(f"conclusion-anchor: fulltext verify failed: {result['error']}")
        return []
    content = result.get("content", "[]")
    logger.info(f"conclusion-anchor: Flash raw verify response ({len(content)} chars): {content[:300]}")
    return _parse_verify_payload(content, memory)
