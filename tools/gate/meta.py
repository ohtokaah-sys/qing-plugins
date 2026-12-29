"""meta.py — T5c2：23 个 meta 项的执行面裁决（runner / external / n/a）。

- runner：policy:* 9 节 + 本 runner 实现的 make 目标（由 RUNNER_MAKE_TARGETS 声明）；
- external：ci-job（外部 CI status context）+ 其余 make 目标，不本地冒充；
  外部 context 名由 item id 机械推导（ci:<job>[:<ver>] → <job>[(<ver>)]），
  make 目标的部署映射读 policy.contract.external_contexts（缺省用 item id，不写死部署 job 名）；
- n/a：review/s2d/doc 类 → status "na"（不进 ALLOWED/counts，不假绿，不 not_executed）。
"""
import json
import os

RUNNER_MAKE_TARGETS = ("make:quality", "make:ledger")
NA_KINDS = ("review", "s2d", "doc")


def context_for(iid, policy_raw=None):
    """外部 context 名：ci:<job>[:<ver>] 机械推导；其余查 contract.external_contexts。"""
    if str(iid).startswith("ci:"):
        rest = str(iid)[3:]
        parts = rest.split(":")
        if len(parts) >= 2 and parts[1]:
            return "%s (%s)" % (parts[0], parts[1])
        return rest
    contract = (policy_raw or {}).get("contract")
    mapping = (contract or {}).get("external_contexts") if isinstance(contract, dict) else None
    if isinstance(mapping, dict) and isinstance(mapping.get(iid), str) and mapping.get(iid).strip():
        return mapping[iid].strip()
    return str(iid)


def classify(iid, kind):
    if kind in NA_KINDS or str(iid).startswith("kind:"):
        return "na"
    if kind == "ci-job" or str(iid).startswith("ci:"):
        return "external"
    if kind == "make-target":
        return "runner" if str(iid) in RUNNER_MAKE_TARGETS else "external"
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
