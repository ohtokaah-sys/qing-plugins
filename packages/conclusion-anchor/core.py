"""conclusion-anchor 核心工具（2026-12-13 从 __init__ 拆出，判定逻辑逐字未改）。

拆出原因：__init__ 单文件超过质量闸的 600 行阈值；本文件只放「配置 + 与具体判据无关的工具函数」。
"""
import json
import logging
import os
import re
import sqlite3
import time
from pathlib import Path

try:
    import requests  # optional
except ImportError:  # pragma: no cover - 干净环境分支
    requests = None

# 固定 logger 名，保证拆文件后日志前缀与拆前一致（拆前为包名）
logger = logging.getLogger("conclusion_anchor")

LLM_CHAT_URL = "https://llm.example.com/v1/chat/completions"

LLM_KEY = os.environ.get("LLM_API_KEY", "")

MEMORY_PATH = os.path.expanduser("~/.hermes/memories/MEMORY.md")

VERIFY_TIMEOUT = 30  # Flash 全量 MEMORY 验证超时（55K chars ≈ 3-5s）

MIN_RESPONSE_LENGTH = 50  # 短回复跳过验证

_MEMORY_CACHE_TTL = 300  # 5 分钟缓存

CLAIM_EXTRACTION_SP = """你是事实主张提取器。分析以下 Agent 回复，提取其中的事实性主张（factual claims）。

**事实性主张 = 可被验证真假的具体声明。**
✅ 提取: "P2-1 已完成" / "<owner>偏好极简风格" / "DS V4 上下文 128K" / "<host> IP 是 <lan-ip>"
❌ 不提取: 建议/意见("建议用 Flash") / 推测("可能是配置问题") / 礼貌用语 / 引用标记 / 会话状态标记（orphans:N、队列状态、本轮扫描结果、💡标记、📊声明等）——这些是实时状态，不是永久事实

只返回 JSON 数组。无主张时返回空数组。
格式: [{"claim": "主张文本", "context": "原文上下文（50字以内）"}]

Agent 回复：
---
{response_text}
---"""

TRANSIENT_PATTERNS = [
    r"orphans\s*:\s*\d+",
    r"队列\s*\d+\s*件",
    r"队列\s*\[#\d+\]",
    r"^💡\s*队列",
    r"^💡\s*\d+\s*[个件]",
    r"^💡\s*以上矛盾",
    r"^\d+\s*[件个条项次]",
    r"^✅\s*队列",
    r"^📊\s*数据量",
    r"^🔍\s*来源",
]

TRANSIENT_KEYWORDS = ["本轮", "当前会话", "当前轮次", "扫描结果", "检查结果", "刚刚", "刚才"]

_ENTITY_WHITELIST_PATH = os.path.expanduser("~/.hermes/config/entity_whitelist.yaml")

STATE_DB_PATH = os.path.expanduser("~/.hermes/state.db")

FULLTEXT_VERIFY_PROMPT = """你是事实一致性校验器。下方是 MEMORY.md —— 关于<owner>及其环境的权威知识库。

对每条 CLAIM，判断矛盾级别（D3 三级判定，2026-06-30 部署）：
- "HARD_CONTRADICTION" = 与 MEMORY 记录的永久事实（配置、偏好、IP、身份信息）明确相反 → 需推⚡
- "SOFT_MISMATCH"    = 与 MEMORY 中的行为规则/约定不一致 → 记日志不推送
- "CONSISTENT"       = 一致 → 静默

⚠️ 核心原则:
- MEMORY 中的"规则"（如"应该怎么做""不要写什么"）不是永久事实。违反规则 = SOFT_MISMATCH。
- 仅当 claim 与 MEMORY 记录的永久事实明确相反时 = HARD_CONTRADICTION。
- 已过滤的请求不会到达这里——如果你看到会话标记（orphans:N、队列N件等），判 CONSISTENT。

返回所有主张的 JSON 数组:
[{{"claim": "原主张文本", "verdict": "HARD_CONTRADICTION|SOFT_MISMATCH|CONSISTENT", "explanation": "一句话"}}]

MEMORY.md:
---
{memory_text}
---

待验证主张 (CLAIMS):
{claims_json}"""


def _load_memory() -> str:
    """加载 MEMORY.md，5 分钟缓存"""
    global _MEMORY_CACHE, _MEMORY_CACHE_TIME
    now = time.time()
    if _MEMORY_CACHE is not None and (now - _MEMORY_CACHE_TIME) < _MEMORY_CACHE_TTL:
        return _MEMORY_CACHE
    try:
        with open(MEMORY_PATH) as f:
            _MEMORY_CACHE = f.read()
        _MEMORY_CACHE_TIME = now
        logger.info(f"conclusion-anchor: loaded MEMORY.md ({len(_MEMORY_CACHE)} chars)")
    except Exception:
    # reason: 仅记录日志，不改变后续流程（旁路降级）
        logger.warning("conclusion-anchor: failed to load MEMORY.md")
        _MEMORY_CACHE = ""
    return _MEMORY_CACHE


def _call_flash(system_prompt: str, user_content: str, timeout: int = VERIFY_TIMEOUT) -> dict:
    """调用 通用文本模型 API"""
    if not LLM_KEY:
        return {"error": "no_api_key"}
    try:
        resp = requests.post(
            LLM_CHAT_URL,
            headers={
                "Authorization": f"Bearer {LLM_KEY}",
                "Content-Type": "application/json",
            },
            json={
                "model": "model-flash",
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_content},
                ],
                "temperature": 0,
            },
            timeout=timeout,
        )
        if resp.status_code != 200:
            return {"error": f"http_{resp.status_code}"}
        body = resp.json()
        content = body.get("choices", [{}])[0].get("message", {}).get("content", "")
        return {"content": content, "model": body.get("model", "")}
    except requests.Timeout:
        return {"error": "timeout"}
    except Exception as e:
    # reason: 超时/异常统一转成显式 {error:...} 返回：调用方按失败处理，不是放行
        return {"error": str(e)}


def _extract_claims(response_text: str) -> list[dict]:
    """Flash 主张提取 → [{claim, context}, ...]"""
    prompt = CLAIM_EXTRACTION_SP.replace("{response_text}", response_text)
    result = _call_flash("你是一个精确的事实主张提取器。", prompt, 15)
    if result.get("error"):
        logger.warning(f"conclusion-anchor: claim extraction failed: {result['error']}")
        return []

    try:
        content = result.get("content", "[]")
        # 提取 JSON 数组
        json_match = re.search(r"\[.*\]", content, re.DOTALL)
        if json_match:
            claims = json.loads(json_match.group())
            if isinstance(claims, list) and len(claims) > 0:
                logger.info(f"conclusion-anchor: extracted {len(claims)} claims")
                return claims
    except (json.JSONDecodeError, ValueError):
        logger.warning(f"conclusion-anchor: failed to parse claims JSON: {content[:200]}")
    return []


def _is_transient(claim_text: str) -> bool:
    """判断 claim 是否为会话瞬时状态（不参与 MEMORY 矛盾验证）"""
    for p in TRANSIENT_PATTERNS:
        if re.search(p, claim_text):
            return True
    # 启发式：短文本 + 数字 + 量词
    if re.search(r"\d+\s*[件个条项次]", claim_text) and len(claim_text) < 50:
        return True
    if any(kw in claim_text for kw in TRANSIENT_KEYWORDS):
        return True
    return False


def _load_entity_whitelist() -> dict:
    """加载专有名词白名单（懒加载 + 5 分钟缓存）"""
    global _ENTITY_WHITELIST
    import time as _time
    now = _time.time()
    if _ENTITY_WHITELIST is not None:
        if now - _ENTITY_WHITELIST.get("_loaded_at", 0) < 300:
            return _ENTITY_WHITELIST
    try:
        import yaml
        with open(_ENTITY_WHITELIST_PATH) as f:
            _ENTITY_WHITELIST = yaml.safe_load(f) or {}
        _ENTITY_WHITELIST["_loaded_at"] = now
        total = sum(len(v) for k, v in _ENTITY_WHITELIST.items()
                    if isinstance(v, list) and not k.startswith("_"))
        logger.info(f"conclusion-anchor: loaded entity whitelist ({total} entities)")
    except Exception as e:
    # reason: 仅记录日志，不改变后续流程（旁路降级）
        logger.warning(f"conclusion-anchor: failed to load entity whitelist: {e}")
        _ENTITY_WHITELIST = {"_loaded_at": now}
    return _ENTITY_WHITELIST


def _word_match(pattern: str, text: str) -> bool:
    """自定义词边界匹配——entity前后不能是字母/数字/连字符（防止子串误匹配）
    
    例如：'plus' 不会匹配 'model-audit' 内部的 'plus'
    """
    for m in re.finditer(re.escape(pattern), text, re.IGNORECASE):
        start, end = m.start(), m.end()
        left_ok = (start == 0 or not re.match(r'[a-zA-Z0-9-]', text[start - 1]))
        right_ok = (end == len(text) or not re.match(r'[a-zA-Z0-9-]', text[end]))
        if left_ok and right_ok:
            return True
    return False


def _context_filter(claims: list[dict], session_id: str) -> list[dict]:
    """全 session 上下文消歧：claim 出现在 session 中 → 跳过 D3
    
    纯字符串匹配，零 API 成本。<100ms 查询 SQLite。
    """
    if not session_id:
        return claims

    try:
        con = sqlite3.connect(STATE_DB_PATH)
        con.row_factory = sqlite3.Row
        rows = con.execute(
            "SELECT content FROM messages WHERE session_id = ? AND role IN ('user', 'assistant')"
            " AND content IS NOT NULL ORDER BY timestamp",
            (session_id,)
        ).fetchall()
        con.close()
    except Exception as e:
    # reason: 仅记录日志，不改变后续流程（旁路降级）
        logger.warning(f"conclusion-anchor: context filter DB error: {e}")
        return claims

    if not rows:
        return claims

    # 拼接全 session 文本（去重防重复匹配）
    session_text = " ".join(r["content"] for r in rows if r["content"])

    before = len(claims)
    filtered = []
    for c in claims:
        claim_text = c.get("claim", "")
        # 短 claim（<15字）跳过——太短容易假匹配
        if len(claim_text) < 15:
            filtered.append(c)
            continue
        # claim 文本出现在 session 中 → 跳过
        if claim_text in session_text:
            logger.info(f"conclusion-anchor: context filter skipped: {claim_text[:80]}")
            continue
        filtered.append(c)

    after = len(filtered)
    if before != after:
        logger.info(f"conclusion-anchor: context filter {before}→{after} claims")
    return filtered
