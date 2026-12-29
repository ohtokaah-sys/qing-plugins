"""meta.py — T5c2：23 个 meta 项的执行面裁决（runner 11 / external 9 / n/a 3）。

- runner(11)：policy:* 9 节（用锚定/控制面 policy 校验 present+valid，不读 subject policy）
              + make:quality / make:ledger（在 judge view 上跑 base 控制脚本，只读）
- external(9)：不在本地冒充；只从 --external-results JSON 读取（head_sha 必须与当前 head 一致）
  ci:portable:3.10/3.11/3.12 → "portable (3.10)/(3.11)/(3.12)"；ci:full→"full"；ci:evidence→"evidence"；
  ci:secrets→"secrets"；make:baseline-check→"full"；make:ci→"full"；make:evidence→"evidence"
- n/a(3)：review/s2d/doc 类 → status "na"（不进 ALLOWED/counts，不假绿，不 not_executed）
"""
import json
import os

EXTERNAL_CONTEXT = {
    "ci:portable:3.10": "portable (3.10)",
    "ci:portable:3.11": "portable (3.11)",
    "ci:portable:3.12": "portable (3.12)",
    "ci:full": "full",
    "ci:evidence": "evidence",
    "ci:secrets": "secrets",
    "make:baseline-check": "full",
    "make:ci": "full",
    "make:evidence": "evidence",
}
NA_KINDS = ("review", "s2d", "doc")


def classify(iid, kind):
    if iid in EXTERNAL_CONTEXT:
        return "external"
    if kind in NA_KINDS or str(iid).startswith("kind:"):
        return "na"
    return "runner"


def _norm_status(s):
    s = str(s or "").strip().lower()
    if s in ("pass", "passed", "success", "ok"):
        return "pass"
    if s in ("fail", "failed", "failure", "error", "cancelled", "timed_out"):
        return "fail"
    return "unverified"


def load_external(path, head_sha):
    """→ (ctx_map, error)。ctx_map: context name → (status, raw_status)。
    文件缺失 → ({}, None)；坏 JSON/字段错 → ({}, "bad-json…")；head 不符 → ({}, "head-mismatch")。"""
    if not path:
        return {}, None
    if not os.path.isfile(path):
        return {}, "external-results-missing"
    try:
        doc = json.load(open(path, encoding="utf-8"))
    except (OSError, ValueError) as e:  # noqa: BLE001  # reason: 坏输入按 UNVERIFIED 回报，不崩
        return {}, "external-results-bad-json: %r" % (e,)
    if not isinstance(doc, dict):
        return {}, "external-results-bad-shape"
    if doc.get("head_sha") != head_sha:
        return {}, "external-results-head-mismatch"
    ctx_raw = doc.get("contexts")   # 注意：变量名不得用 raw/policy/pol 等（schema_fields_consumed 的 SEED_NAMES 会误判为 policy 派生）
    items = []
    if isinstance(ctx_raw, dict):
        items = [{"name": k, "status": v.get("status") if isinstance(v, dict) else v} for k, v in ctx_raw.items()]
    elif isinstance(ctx_raw, list):
        items = ctx_raw
    else:
        return {}, "external-results-bad-shape"
    out = {}
    for e in items:
        if not isinstance(e, dict) or not e.get("name"):
            return {}, "external-results-bad-entry"
        out[str(e.get("name"))] = (_norm_status(e.get("status")), str(e.get("status")))
    return out, None


def eval_policy_item(iid, pol_raw, pol_rc):
    sec = iid.split(":", 1)[1] if ":" in iid else iid
    if pol_raw is None or pol_rc != 0:
        return "unverified", 2, "policy not loadable/schema-invalid (rc=%r)" % (pol_rc,)
    if sec not in pol_raw:
        return "fail", 1, "policy section missing: %s" % sec
    return "pass", 0, "policy:%s present+schema-valid (anchored/control policy)" % sec
