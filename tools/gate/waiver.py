"""waiver.py — T4d-fix5 P0-A：waiver 授权绑定（owner ∈ governance.owners / targets 覆盖变化 digest 键 / base 锚定）。"""
import datetime
import json
import os
import subprocess

ANCHOR_ENV = "GATE_ANCHOR_SHA"


def _g(repo_root, *a):
    return subprocess.run(["git", "-C", repo_root] + list(a), capture_output=True, text=True, timeout=30)


def base_ancestor_ok(repo_root, base_sha):
    """base 必须是 HEAD 的真祖先（HEAD/ref 归一后比较）。"""
    r = _g(repo_root, "rev-parse", "--verify", base_sha.strip() + "^{commit}")
    if r.returncode != 0:
        return False
    b = r.stdout.strip()
    hd = _g(repo_root, "rev-parse", "HEAD")
    if hd.returncode != 0 or hd.stdout.strip() == b:
        return False
    return _g(repo_root, "merge-base", "--is-ancestor", b, "HEAD").returncode == 0


def base_ref_allowed(repo_root, base_sha, local_dev=False):
    """T4d-fix5 P0-A：base 只允许①event 锚（GATE_ANCHOR_SHA）②显式 --local-dev 时的 HEAD~1。"""
    if not base_sha:
        return False, "base-missing"
    r = _g(repo_root, "rev-parse", "--verify", str(base_sha).strip() + "^{commit}")
    if r.returncode != 0:
        return False, "base-not-allowed: unresolvable %s" % str(base_sha)[:12]
    full = r.stdout.strip()
    if not base_ancestor_ok(repo_root, full):
        return False, "base-not-allowed: not a strict ancestor"
    anc = (os.environ.get(ANCHOR_ENV) or "").strip()
    if anc and full == anc:
        return True, "event-anchor"
    par = _g(repo_root, "rev-parse", "HEAD~1")
    if local_dev and par.returncode == 0 and full == par.stdout.strip():
        return True, "local-dev(HEAD~1, self-asserted)"
    return False, "base-not-allowed: only GATE_ANCHOR_SHA (event) or --local-dev + HEAD~1; got %s" % full[:12]


def _base_policy_obj(repo_root, base_sha):
    """R13-b3：锚版本 policy（gate-policy.json 优先，缺失回退 release-gate.policy.yaml）+ 锚版 overlay → 编译结果 dict；失败 → None。"""
    sha = str(base_sha).strip()
    for name, is_yaml in (("gate-policy.json", False), ("release-gate.policy.yaml", True)):
        proc = _g(repo_root, "show", "%s:%s" % (sha, name))
        if proc.returncode != 0:
            continue
        try:
            if is_yaml:
                from tools import yaml_mini
                obj = yaml_mini.load(proc.stdout)
            else:
                obj = json.loads(proc.stdout)
        except Exception:  # noqa: BLE001  # reason: 坏 policy → None（调用方 fail-closed）
            return None
        if not isinstance(obj, dict):
            return None
        nm = obj.get("profile")
        if isinstance(nm, str) and nm:
            ovp = _g(repo_root, "show", "%s:profile/%s/policy_overlay.json" % (sha, nm))
            if ovp.returncode == 0:
                try:
                    from . import profile as profile_mod
                    obj = profile_mod.merge_policy(obj, profile_mod.parse_overlay_bytes(ovp.stdout.encode("utf-8")))
                except Exception:  # noqa: BLE001  # reason: 坏 overlay → None
                    return None
        try:
            from . import compiled_policy as _cp
            return _cp.compile_policy(obj, merge_overlay=False).to_dict()
        except Exception:  # noqa: BLE001  # reason: 编译失败 → 原始 dict（owner/ledger 字段仍可用）
            return obj
    return None


def base_ledger_text(repo_root, base_sha):
    """读锚版本账本文本（ledger_path 取自 base policy；yaml-only 同源）；失败 → None。"""
    if not base_ancestor_ok(repo_root, base_sha):
        return None
    ledger_rel = "approvals/ledger.jsonl"
    _pol = _base_policy_obj(repo_root, base_sha) or {}
    lp = _pol.get("ledger_path") or (_pol.get("anchor") or {}).get("ledger_path")
    if isinstance(lp, str) and lp.strip():
        ledger_rel = lp.strip()
    proc = _g(repo_root, "show", "%s:%s" % (str(base_sha).strip(), ledger_rel))
    return proc.stdout if proc.returncode == 0 else None


def owners_from_base(repo_root, base_sha):
    """base policy 的 governance.owners（yaml-only 同源；不可得/坏 → None，调用方 fail-closed）。"""
    obj = _base_policy_obj(repo_root, base_sha)
    if not isinstance(obj, dict):
        return None
    o = (obj.get("governance") or {}).get("owners")
    if not isinstance(o, list):
        return None
    return [x for x in o if isinstance(x, str)]


def changed_digest_keys(old_lock, new_lock):
    od = (old_lock or {}).get("digests") or {}
    nd = (new_lock or {}).get("digests") or {}
    return sorted(k for k in set(od) | set(nd) if od.get(k) != nd.get(k))


def waiver_entry_ok(e, waiver_id, today, changed_keys, owners):
    """P0-A：kind/id/reason/owner 且 owner ∈ governance.owners 且 targets ⊇ 本次变化 digest 键。"""
    if not isinstance(e, dict) or e.get("kind") != "manifest-change" or e.get("id") != waiver_id:
        return False
    if not (e.get("reason") and e.get("owner")):
        return False
    if e.get("owner") not in owners:
        return False
    tg = e.get("targets")
    if not isinstance(tg, list) or not set(changed_keys) <= set(x for x in tg if isinstance(x, str)):
        return False
    try:
        exp = datetime.datetime.strptime(str(e.get("expires") or e.get("expiry")), "%Y-%m-%d").date()
    except ValueError:
        return False
    return today <= exp


def waiver_ok(repo_root, waiver_id, base=None, changed_keys=(), local_dev=False):
    """waiver 只能来自锚版本账本，且 owner/targets 必须匹配（P0-A）。"""
    if not waiver_id:
        return False
    ok_b, _why = base_ref_allowed(repo_root, base, local_dev=local_dev)
    if not ok_b:
        return False
    text = base_ledger_text(repo_root, base)
    if text is None:
        return False
    owners = owners_from_base(repo_root, base)
    if not owners:
        return False
    today = datetime.date.today()
    for ln in text.splitlines():
        ln = ln.strip()
        if not ln:
            continue
        try:
            e = json.loads(ln)
        except Exception:  # noqa: BLE001  # reason: 单行 JSON 坏 → 跳过该行
            continue
        if waiver_entry_ok(e, waiver_id, today, list(changed_keys), set(owners)):
            return True
    return False
