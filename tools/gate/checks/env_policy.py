"""checks/env_policy.py — T5c3：真实消费 policy.env 8 字段（MF-12 T5c 归属）。

消费字段：allow_dynamic / allow_passwd_files / env_policy / expanduser_policy / file / files / name / validation。
校验（只看形状与声明一致性；不改任何安全判定）：
- policy.env 为 dict，四段齐全；
- env_policy 每条：name(大写标识) / reason / validation 非空串，name 不重复；
- allow_dynamic：reason/validation 非空，files 为非空路径列表且文件在 repo_root 存在；
- allow_passwd_files / expanduser_policy：每条 file/reason/validation 非空且 file 存在。
policy 缺/坏 JSON/schema 不合法 → UNVERIFIED rc2；条目违规 → fail rc1。
"""
import os
import re

from .. import checkpolicy
from .. import policy as policy_mod

_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")

GATE_CONTRACT = {
    "id": "gate.env_policy",
    "consumes": ["policy.env.*"],
    "requires": [],
    "selftest": "tools.gate.t5c3_selftest:main",
    "alive_probe": "env_policy entry missing validation -> fail",
    "blocking": True,
    "profile_required": False,
}


def _nonempty_str(v):
    return isinstance(v, str) and bool(v.strip())


def _entry_errs(entries, label, need_name=False, base=None):
    errs = []
    if not isinstance(entries, list):
        return ["env.%s must be list" % label]
    seen = set()
    for i, e in enumerate(entries):
        if not isinstance(e, dict):
            errs.append("env.%s[%d] not object" % (label, i))
            continue
        if not _nonempty_str(e.get("validation")):
            errs.append("env.%s[%d].validation missing/empty" % (label, i))
        for k in ("reason", "file"):
            if k == "file" and need_name:
                continue
            if not _nonempty_str(e.get(k)):
                errs.append("env.%s[%d].%s missing/empty" % (label, i, k))
        if need_name:
            _name_err(errs, e, label, i, seen)
        _file_err(errs, e, label, i, base)
    return errs


def _name_err(errs, e, label, i, seen):
    nm = e.get("name")
    if not _nonempty_str(nm) or not _NAME_RE.match(nm):
        errs.append("env.%s[%d].name invalid" % (label, i))
    elif nm in seen:
        errs.append("env.%s duplicate name %s" % (label, nm))
    else:
        seen.add(nm)


def _file_err(errs, e, label, i, base):
    f = e.get("file")
    if base and _nonempty_str(f) and not os.path.isfile(os.path.join(base, f)):
        errs.append("env.%s[%d].file not found: %s" % (label, i, f))


def _dyn_errs(dyn, base):
    if not isinstance(dyn, dict):
        return ["env.allow_dynamic must be object"]
    errs = []
    for k in ("reason", "validation"):
        if not _nonempty_str(dyn.get(k)):
            errs.append("env.allow_dynamic.%s missing/empty" % k)
    files = dyn.get("files")
    if not isinstance(files, list) or not files:
        errs.append("env.allow_dynamic.files must be non-empty list")
    else:
        for f in files:
            if not _nonempty_str(f) or not os.path.isfile(os.path.join(base, f)):
                errs.append("env.allow_dynamic.files entry not found: %r" % (f,))
    return errs


def _url_errs(repo):
    url = repo.get("remote_url")
    slug = repo.get("slug")
    if url is None:
        return []
    if not _nonempty_str(url) or not re.match(r"^(https?://|git@)", url):
        return ["repo.remote_url not a url: %r" % (url,)]
    if isinstance(slug, str) and slug and slug.split("/")[-1] not in url:
        return ["repo.remote_url does not contain repo slug tail %r" % (slug.split("/")[-1],)]
    return []


def _ratchet_errs(ratchet, aprov):
    rsrc = ratchet.get("source") if isinstance(ratchet, dict) else None
    if rsrc not in ("anchor", "local"):
        return ["ratchet.source invalid: %r" % (rsrc,)]
    if rsrc == "anchor" and aprov not in ("api", "event", "tag", "ledger"):
        return ["ratchet.source=anchor requires valid anchor.provider"]
    return []


def _routing_errs(policy):
    """T6a：真实消费 repo.provider / anchor.provider / repo.remote_url / ratchet(.source)。
    未知 provider / 非法 remote_url / 非法 ratchet.source → fail（不静默）。"""
    repo = policy.get("repo")
    if not isinstance(repo, dict):
        return ["policy.repo missing"]
    anchor = policy.get("anchor")
    prov = repo.get("provider")
    aprov = anchor.get("provider") if isinstance(anchor, dict) else None
    errs = []
    if prov not in ("github", "gitlab", "local"):
        errs.append("repo.provider unknown: %r" % (prov,))
    if aprov not in ("api", "event", "tag", "ledger"):
        errs.append("anchor.provider unknown: %r" % (aprov,))
    if prov == "local" and aprov != "event":
        errs.append("repo.provider=local requires anchor.provider=event (got %r)" % (aprov,))
    errs += _url_errs(repo)
    errs += _ratchet_errs(policy.get("ratchet"), aprov)
    return errs


IMPLEMENTED_REPO_PROVIDERS = ("github", "local")   # T7b：schema 通过但无实现的 provider → UNVERIFIED（不假绿）


def run(repo_root="."):
    cid = GATE_CONTRACT["id"]
    root = os.path.abspath(repo_root)
    # R15-b9：经统一策略入口解析（gate-policy.json 缺失时回退 release-gate.policy.yaml），不硬读 JSON
    path = checkpolicy.resolve(root)
    pol, rc, errs = policy_mod.load_status(path)
    if pol is None:
        return {"id": cid, "status": "unverified", "rc": 2,
                "detail": "policy env check unavailable: rc=%d %s" % (rc, "; ".join(errs)[:160]), "fields": []}
    policy = pol.raw
    prov = (policy.get("repo") or {}).get("provider") if isinstance(policy.get("repo"), dict) else None
    if prov not in IMPLEMENTED_REPO_PROVIDERS:
        return {"id": cid, "status": "unverified", "rc": 2,
                "detail": "provider-not-implemented: repo.provider=%r (implemented: %s)" % (prov, list(IMPLEMENTED_REPO_PROVIDERS)),
                "fields": ["repo.provider"]}
    env = policy.get("env")
    if not isinstance(env, dict):
        return {"id": cid, "status": "fail", "rc": 1, "detail": "policy.env missing", "fields": ["env"]}
    problems = _routing_errs(policy)
    problems += _dyn_errs(env.get("allow_dynamic"), root)
    problems += _entry_errs(env.get("allow_passwd_files"), "allow_passwd_files", base=root)
    problems += _entry_errs(env.get("expanduser_policy"), "expanduser_policy", base=root)
    problems += _entry_errs(env.get("env_policy"), "env_policy", need_name=True)
    if problems:
        return {"id": cid, "status": "fail", "rc": 1, "detail": "; ".join(problems[:6])[:300], "fields": problems}
    return {"id": cid, "status": "pass", "rc": 0,
            "detail": "policy.env declared sections/entries valid (8 fields consumed)", "fields": []}
