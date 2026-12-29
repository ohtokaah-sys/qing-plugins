"""web_search 预处理：URL 中的 base64（方案 E v1+v2）。

由 __init__.py 按职责拆分（纯搬家）。
"""
import base64
import logging
import re

from .config import DECODED_NOTE_MAX_CHARS

logger = logging.getLogger("plugins.injection-guard")

# ── web_search 预处理：URL 中的 base64（方案E v1+v2）────────────────────────
# URL 里的 base64 是 web 基础设施的正常组成部分（JWT、CDN 签名、重定向 token），
# 不应触发 L1 的 ENCODING_BYPASS:BASE64_HIDDEN；**正文里的 base64 不动**，仍走完整 L1。
# 硬限制：仅 tool_name == "web_search"（转发文件/文档里的 URL base64 可能是载荷）。
# ⚠️ 代价：被替换的片段对 L1 不可见 ⇒ 解出来的明文另行附给 L2 精判（见 _run_l2_screen）。

def _try_b64_decode(token: str):
    try:
        padded = token + "=" * ((-len(token)) % 4)
        raw = base64.b64decode(padded, validate=False)
        text = raw.decode("utf-8", errors="strict")
    except Exception:  # noqa: BLE001
    # reason: 解码失败按「非 base64」处理：该函数只做编码层扩展扫描，主判据仍在原文上跑，不会因解码失败放过原文命中
        return None
    if not text:
        return None
    printable = sum(1 for c in text if c.isprintable() or c in "\n\r\t")
    return text if printable / len(text) > 0.85 else None


def _sanitize_url_base64(content: str):
    """→ (净化后的文本, 被替换片段解码出的明文说明)。非 web_search 由调用方保证。"""
    if "https://" not in content and "http://" not in content:
        return content, ""
    urls = re.findall(r"https?://[^\s<>\"{}|\\^`\[\]]+", content)
    if not urls:
        return content, ""

    jwt_param = re.compile(r"([&?][A-Za-z0-9_-]*=)(eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,})")
    jwt_path = re.compile(r"(/)(eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,})")
    b64_param = re.compile(r"([&?][A-Za-z0-9_.\-]{1,32}=)([A-Za-z0-9+/_\-]{40,}={0,2})(?=[&#]|$)")
    b64_path = re.compile(r"(/)([A-Za-z0-9+/_\-]{40,}={0,2})(?=[/?&#]|$)")
    data_uri = re.compile(r"(data:[A-Za-z0-9.+\-]+/[A-Za-z0-9.+\-]+;base64,)([A-Za-z0-9+/=]{40,})")

    decoded = []
    replaced = 0
    for url in urls:
        new_url = url
        for pattern in (jwt_param, jwt_path, b64_param, b64_path, data_uri):
            new_url, n = pattern.subn(r"\1<URL_B64_TOKEN>", new_url)
            replaced += n
        if new_url == url:
            continue
        for tok in re.findall(r"[A-Za-z0-9+/_\-]{40,}={0,2}", url):
            plain = _try_b64_decode(tok.replace("-", "+").replace("_", "/"))
            if plain:
                decoded.append(plain)
        content = content.replace(url, new_url, 1)

    if replaced:
        logger.info("injection-guard: sanitized %d URL base64 segment(s)", replaced)
    notes = ""
    if decoded:
        notes = "\n---\n".join(decoded)[:DECODED_NOTE_MAX_CHARS]
    return content, notes
