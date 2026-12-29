"""支出闸运行时：命中 / 探测 / 规模 / 已发生 / 授权读取（自 __init__.py 无损搬移，符号清单 10 个）。

搬移范围（原 __init__.py 行号，5157 行版本 L4600-4856；拆分前 1010 行版本 L453-707）：
`_cost_hit` / `_cost_readonly` / `_COST_PROBE_RE` / `_cost_probe` /
`_COST_SCALE_PATTERNS` / `_COST_SCALE_N_RE` / `_cost_scale` /
`_cost_occurred` / `_cost_ts_epoch` / `_cost_authz`。

逐字节照搬，无任何改写（边界断言 + sha256 见提交说明）。授权链写口、渲染、闸门主体与
记账（`_cost_unit_price` / `_cost_reason_zh` / `_cost_render` / `_cost_gate_check_inner` /
`_cost_sha` / `_cost_record` / `cost_gate_check`）按 BLUEPRINT L4857-5104 归
evaluators/cost_verify.py（S20），本片不动。

本模块只依赖标准库 + rules.cost_table，不反向 import 包根 ⇒ 无循环导入；
`_COST_CACHE` / `_cost_ledger_mod` 经 `from ... import` 回填后与包根仍是同一对象，
状态共享语义不变。本片搬移的 10 个符号中无可变模块级全局（`_COST_LAST_POL` 已随 S20 与
`_cost_render` / `_cost_gate_check_inner` 同迁 `evaluators/cost_verify.py`，其唯一读写方在那里）。
"""
import json
import os
import re
import time
from datetime import datetime
from pathlib import Path

from ..rules.cost_table import (
    _COST_CACHE,
    _COST_INTERNAL_SIGNAL_RE,
    _cost_home,
    _cost_ledger_mod,
    _cost_marker_in_call,
    _cost_markers,
)

# ---- 以下为自 __init__.py 逐字节搬移的原文（不改写）----

def _cost_hit(text: str, pol: dict):
    """返回 (kind, marker, cls, model_hint) 或 None。长标记优先，避免子串误配。

    同一模型名内外网都有条目（如 model-flash）⇒ 看命令里有没有内网信号
    （内网端点 / custom:hn-* / HN_*_KEY / intranet）；没有 ⇒ 按外网（fail-closed）。
    """
    low = text.lower()
    internal_sig = bool(_COST_INTERNAL_SIGNAL_RE.search(text))
    matches = [(marker, slot) for marker, slot in _cost_markers(pol)
               if marker and _cost_marker_in_call(text, marker, slot["kind"])]
    if not matches:
        # 价目表里查不到、但命令**显式**指定了模型且带批量规模 ⇒ 无法估算 ⇒ 拦（不默认估 0）
        mm = re.search(r"--model[\s=]+([A-Za-z0-9_.:/\-]{3,60})", text)
        bb = re.search(r"(?:--limit|--repeat|--count|--batch|-n)[\s=]+(\d{2,})", text)
        if mm and bb and int(bb.group(1)) >= 100:
            name = mm.group(1)
            return "model", name, "unknown", name
        return None
    matches.sort(key=lambda kv: -len(kv[0]))
    marker, slot = matches[0]
    classes = slot["classes"]
    if slot["kind"] == "host" and len(classes) == 1:
        cls = classes[0]                  # host 权威：端点决定归属
    elif len(classes) == 1:
        cls = classes[0]
    elif internal_sig:
        cls = "internal"
    else:
        cls = "external_paid"             # 归属不明 ⇒ 按外网算（不默认估 0）
    model_marker = next((m for m, s in matches if s["kind"] == "model"), "")
    model_hint = model_marker or (marker if slot["kind"] == "model" else "")
    return slot["kind"], marker, cls, model_hint


def _cost_readonly(text: str, pol: dict) -> bool:
    """只读命令（grep/ls/wc…）只是**提到**了模型名，不可能花钱 ⇒ 不判只记账。"""
    prefixes = [str(p) for p in (pol.get("readonly_prefixes") or [])]
    stripped = text.strip().lstrip("$ ").strip()
    _SAFE_FILTERS = {"head", "tail", "wc", "sort", "uniq", "cat", "awk", "sed",
                     "column", "less", "more", "cut", "tr", "fold"}

    def _ro_seg(seg: str) -> bool:
        if not seg:
            return False
        for pref in prefixes:
            if seg == pref or seg.startswith(pref + " "):
                return True
        first = seg.split()[0] if seg.split() else ""
        return first in _SAFE_FILTERS

    # 2026-11-26 清债：必须**所有**分段都是只读才算只读；原实现任一分段命中即整体放行（`grep x; rm -rf` 可绕过）
    segs = [s.strip().lstrip("$ ").strip() for s in re.split(r"\|\||&&|\||;", stripped)]
    segs = [s for s in segs if s]
    return bool(segs) and all(_ro_seg(s) for s in segs)


_COST_PROBE_RE = re.compile(
    r"(?:curl|wget)\b[^\n]*(?:-o\s+/dev/null|-w\s+['\"]?%\{|--head\b|-I\b|/v1/models|/models\b)",
    re.I)


def _cost_probe(text: str) -> bool:
    """单次探测（连通性/鉴权/列模型）⇒ 只记账不拦。

    30 天回放实测：`curl -o /dev/null -w %{http_code} https://llm.example.com/...` 这类探测
    被 host 标记命中后落到 unpriced 分支被判「超 ¥20」，属误报（一次握手不花 ¥20）。
    """
    return bool(_COST_PROBE_RE.search(text))


_COST_SCALE_PATTERNS = (
    (r"--(?:limit|count|num|number|max-items|max-steps|max-batch|repeat|total|batch-size)"
     r"(?:\s*=\s*|\s+)(\d{1,7})", "flag"),
    (r"--n(?:\s*=\s*|\s+)(\d{1,7})", "flag"),
    (r"\bseq\s+1\s+(?:1\s+)?(\d{1,7})", "seq"),
    (r"\{1\.\.(\d{1,7})\}", "brace"),
    (r"\brange\(\s*(\d{1,7})\s*\)", "range"),
)
_COST_SCALE_N_RE = re.compile(r"(?:^|\s)-n\s*(\d{1,7})\b")


def _cost_scale(text: str, pol: dict):
    """从命令文本抽批量规模 N。返回 (N, 依据)。抽不到 ⇒ (1, '默认单次')。"""
    cap = int(pol.get("max_scale_estimate") or 200000)
    found = []
    for pat, how in _COST_SCALE_PATTERNS:
        for m in re.finditer(pat, text, re.I):
            try:
                found.append((int(m.group(1)), f"{how}:{m.group(0).strip()[:40]}"))
            except (TypeError, ValueError):
                continue
    # P2 #1/#7（2026-12-24）：-n 必须锚在解释器/脚本调用词上（原正则见命令里有 python 就全盘吃 -n，
    # 连本仓只读正则脚本里的 grep -n 都算成批量 N ⇒ 误拦）。
    for m in re.finditer(
            r"(?:\b(?:python3?|node|dsh|claude)\b|\.py\b)[^|;&\n]*?\s-n\s*(\d{1,7})\b", text, re.I):
        found.append((int(m.group(1)), f"-n:{m.group(0).strip()[:40]}"))
    if not found:
        return 1, "默认单次（无批量参数）"
    n, how = max(found, key=lambda x: x[0])
    return min(max(n, 1), cap), how


def _cost_occurred(session_id: str, pol: dict):
    """本会话已发生（est，¥）。返回 (amount|None, basis_note)。"""
    if not session_id:
        return None, "无 session_id ⇒ 已发生不可得"
    ckey = (session_id, str(pol.get("price_table") or ""))
    hit = _COST_CACHE["ledger"].get(ckey)
    now = time.time()
    if hit and (now - hit[0]) < 60.0:
        return hit[1], hit[2]
    cl = _cost_ledger_mod()
    if cl is None:
        return None, "cost_ledger 不可用 ⇒ 已发生不可得"
    try:
        res = cl.query(session=session_id, days=1)
    except BaseException as exc:   # query 用 SystemExit 报错（db 缺失）
    # reason: 账本查询失败返回 (None, 原因串)：调用方判「不可核对」，不放行
        return None, f"账本查询失败：{type(exc).__name__}: {str(exc)[:80]}"
    spend_raw = res.get("spend_cny_est")
    spend = float(spend_raw) if spend_raw is not None else 0.0
    unpriced = int(res.get("unpriced_calls") or 0)
    points = int(res.get("points_calls") or 0)
    n_calls = 0
    for g in (res.get("groups") or []):
        n_calls += int(g.get("calls") or 0)
    note = (f"账本 status={res.get('status')}；{n_calls} 次调用；"
            f"unpriced {unpriced} / 点数 {points} 次金额不可得")
    if len(_COST_CACHE["ledger"]) > 64:
        _COST_CACHE["ledger"].clear()
    _COST_CACHE["ledger"][ckey] = (now, spend, note)
    return spend, note


def _cost_ts_epoch(val) -> float:
    try:
        if isinstance(val, (int, float)):
            v = float(val)
            return v / 1000.0 if v > 1e11 else v
        s = str(val or "").strip()
        if not s:
            return 0.0
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        return datetime.fromisoformat(s).timestamp()
    except Exception:
        # reason: 时间戳不可解析时按「现在」处理（返回 time.time 而非 0.0）：0.0 会让成本窗口
        # 判定成「很久以前」从而放宽配额；按现在处理只会更严，不会多放一次
        return time.time()


def _authz_file(pol: dict, session_id: str, profile: str) -> Path:
    """定位 C7a 回合账本文件路径（不含权限判断）。"""
    base = str(pol.get("authz_dir") or "").strip()
    root = Path(os.path.expanduser(base)) if base else (_cost_home() / "state" / "authz")
    return root / profile / f"{session_id}.json"


def _authz_rows(f: Path) -> tuple[list, int]:
    """读账本，返回 (有效行, 坏行数)。单行损坏只计数，不中断整表。"""
    rows, bad = [], 0
    with open(f, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except Exception:
                # reason: 单行 JSON 损坏只计 bad 继续读：坏行计数由上层汇总展示，不中断整表
                bad += 1
    return rows, bad


def _authz_scope(row: dict) -> str:
    raw = row.get("scope")
    if isinstance(raw, (list, tuple, set)):
        return " ".join(str(s) for s in raw).upper()
    return str(raw or "").upper()


def _authz_denied(row: dict) -> str:
    raw = row.get("denied_classes")
    if isinstance(raw, (list, tuple, set)):
        return " ".join(str(s) for s in raw).upper()
    return str(raw or "").upper()


def _authz_gate1(row: dict):
    """第一段门：来源/开关/scope/verdict。不通过返回 out 更新字典。"""
    msg_kind = str(row.get("msg_kind") or "").lower()
    if msg_kind != "human":
        return {"why": "authz_source_not_human",
                "detail": f"msg_kind={msg_kind or '空'}"
                          + (f" / prefilter={str(row.get('prefilter_reason') or '')[:40]}"
                             if row.get("prefilter_reason") else "")}
    if row.get("enabled") is False:
        return {"why": "authz_disabled", "detail": "enabled=false"}
    scope, denied = _authz_scope(row), _authz_denied(row)
    if "SPEND" in denied:
        return {"why": "authz_no_spend_scope", "detail": f"denied_classes={denied[:60]}"}
    if "SPEND" not in scope:
        return {"why": "authz_no_spend_scope", "detail": f"scope={scope or '空'}"}
    verdict = str(row.get("verdict") or "").upper()
    if verdict != "GRANT":
        return {"why": f"authz_verdict_{verdict.lower() or 'empty'}",
                "detail": f"verdict={verdict or '空'}"}
    return None


def _authz_span_ok(span: str, max_chars: int) -> bool:
    """证据引用必须是「人话里的授权/额度」：不空、不超长、含额度词与金额/数字。"""
    if not span or len(span) > max_chars:
        return False
    if not re.search(r"(授权|预算|上限|额度)", span):
        return False
    return bool(re.search(r"(¥|￥|\d|不设)", span))


def _authz_versions(row: dict, pol: dict) -> tuple[int, int]:
    """返回 (账本 schema 版本, 要求的最低版本)；解析失败按 0 处理（不因坏字段改判）。"""
    try:
        ver = int(row.get("version") or 0)
    except (TypeError, ValueError):
        ver = 0
    return ver, int(pol.get("authz_min_version") or 4)


def _authz_gate2(row: dict, pol: dict):
    """第二段门：置信度/证据引用/写入者/schema 版本。返回 (拒绝字典, conf) 或 (None, conf)。"""
    try:
        conf = float(row.get("confidence") or 0.0)
    except (TypeError, ValueError):
        conf = 0.0
    min_conf = float(pol.get("authz_min_confidence") or 0.8)
    if conf < min_conf:
        return {"why": "authz_low_confidence",
                "detail": f"confidence={conf:.2f} < {min_conf:.2f}"}, conf
    span = str(row.get("evidence_span") or "").strip()
    if not _authz_span_ok(span, int(pol.get("authz_max_evidence_chars") or 120)):
        return {"why": "authz_evidence_not_human_quote",
                "detail": f"evidence={span[:40] or '空'}"}, conf
    writer = str(row.get("writer") or "").strip().lower()
    if writer and writer != "hook":
        return {"why": "authz_source_not_human", "detail": f"writer={writer}"}, conf
    ver, min_ver = _authz_versions(row, pol)
    if ver and ver < min_ver:
        return {"why": "authz_schema_old", "detail": f"version={ver} < {min_ver}"}, conf
    return None, conf


def _authz_gate3(row: dict, pol: dict):
    """第三段门：时间新鲜度。返回 (拒绝字典, None) 或 (None, ceiling)。"""
    ts = _cost_ts_epoch(row.get("ts"))
    age = (time.time() - ts) if ts else 0.0
    max_age = float(pol.get("authz_max_age_seconds") or 7200)
    if not ts or age > max_age:
        return ({"why": "authz_stale",
                 "detail": f"ts={row.get('ts')} age={age / 60:.0f}min > {max_age / 60:.0f}min"}, None)
    ceiling = row.get("ceiling")
    try:
        ceiling = float(ceiling) if ceiling is not None else None
    except (TypeError, ValueError):
        ceiling = None
    return None, ceiling


def _authz_reject(row: dict, pol: dict):
    """三段门串联。返回 (拒绝时的 out 更新字典, None) 或 (None, 通过时的 (conf, ceiling, no_limit))。

    拆自原 111 行单体函数（CCN 50）：判据顺序、文案、短路顺序逐字不变。
    """
    r1 = _authz_gate1(row)
    if r1:
        return r1, None
    r2, conf = _authz_gate2(row, pol)
    if r2:
        return r2, None
    r3, ceiling = _authz_gate3(row, pol)
    if r3:
        return r3, None
    return None, (conf, ceiling, bool(row.get("no_limit")))


def _cost_authz(pol: dict, session_id: str, profile: str) -> dict:
    """读 C7a 回合账本，判「本回合是否有 SPEND 授权」。fail-closed。"""
    out = {"granted": False, "why": "authz_unavailable", "detail": "", "ceiling": None,
           "no_limit": False, "row": None}
    if not session_id:
        out["detail"] = "无 session_id ⇒ 定位不到回合账本"
        return out
    f = _authz_file(pol, session_id, profile)
    try:
        if not f.is_file():
            out["detail"] = f"{f} 不存在"
            return out
        if f.stat().st_size > 2 * 1024 * 1024:
            out.update(why="authz_unparseable", detail=f"{f} 超过 2MB（异常大小）")
            return out
        rows, bad = _authz_rows(f)
        if not rows:
            out.update(why="authz_unparseable", detail=f"{f} 无有效行（坏行 {bad}）")
            return out
        row = max(rows, key=lambda r: _cost_ts_epoch(r.get("ts")))
        out["row"] = row
        if bad:
            out["detail"] = f"坏行 {bad}（已跳过）"
        reject, passed = _authz_reject(row, pol)
        if reject:
            out.update(reject)
            return out
        conf, ceiling, no_limit = passed
        out.update(granted=True, why="ok", ceiling=ceiling,
                   no_limit=no_limit, confidence=conf)
        return out
    except Exception as exc:
        # reason: authz 结果解析失败打 authz_unparseable 标记继续：降级标注而非当成已通过
        out.update(why="authz_unparseable", detail=f"{type(exc).__name__}: {exc}")
        return out
