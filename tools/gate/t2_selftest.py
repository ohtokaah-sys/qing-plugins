"""t2_selftest.py — T2 锚定/信任边界夹具（全部临时 git 仓与 event fixture，不碰真仓）。

用法（repo 根目录）：
    python3 -m tools.gate.t2_selftest
"""
from tools.gate import policy_store as PS
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import types as _types

from . import anchor as anchor_mod
from . import context as context_mod
from . import policy as policy_mod
from .verdict import PASS, UNVERIFIED, ERROR

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(HERE))
_SIGN_FP = ""
_SIGNER = None
ZERO = "0" * 40
ATTACKER = "attacker@example.invalid"


def _git(repo, *args):
    return subprocess.run(["git", "-C", repo] + list(args), capture_output=True, text=True)


def _git_ok(repo, *args):
    r = _git(repo, *args)
    if r.returncode != 0:
        raise RuntimeError("git %r failed: %s" % (args, r.stderr[-300:]))
    return r.stdout.strip()


def _commit(repo, msg):
    _git_ok(repo, "add", "-A")
    _git_ok(repo, "commit", "-q", "-m", msg)
    return _git_ok(repo, "rev-parse", "HEAD")


def make_repo():
    td = tempfile.mkdtemp(prefix="gate_t2_")
    _git_ok(td, "init", "-q", "-b", "main")
    _git_ok(td, "config", "user.name", "fixture")
    _git_ok(td, "config", "user.email", "fixture@example.invalid")
    shutil.copytree(os.path.join(REPO_ROOT, "tools", "gate"),
                    os.path.join(td, "tools", "gate"),
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    PS.copy_policy(REPO_ROOT, td)
    if _SIGN_FP:
        _ovp = PS.overlay_path(td)
        _oo = json.load(open(_ovp, encoding="utf-8"))
        _oo.setdefault("identity", {})["allowed_signing_keys"] = [_SIGN_FP]
        open(_ovp, "w", encoding="utf-8").write(json.dumps(_oo, ensure_ascii=False, indent=2) + "\n")
    with open(os.path.join(td, "README.md"), "w", encoding="utf-8") as f:
        f.write("fixture repo\n")
    a0 = _commit(td, "A0 base")
    return td, a0


def _ev_pr(base, head):
    return {"pull_request": {"base": {"sha": base, "ref": "refs/heads/main"}, "head": {"sha": head}}}


def _ev_push(before, after, ref="refs/heads/main"):
    return {"before": before, "after": after, "ref": ref}


def mutated_anchor_module():
    src_path = os.path.join(HERE, "anchor.py")
    with open(src_path, "r", encoding="utf-8") as f:
        src = f.read()
    anchor_txt = '    return None if cand != h else ("ANCHOR_SELF", "anchor==target/HEAD")'
    if anchor_txt not in src:
        return None, "mutation anchor invariants matrix (MODE_INVARIANTS/ANCHOR_SELF) missing"
    mutated = src.replace(anchor_txt, '    return None', 1)
    td = tempfile.mkdtemp(prefix="gate_t2_mut_")
    mp = os.path.join(td, "mut_anchor.py")
    with open(mp, "w", encoding="utf-8") as f:
        f.write(mutated)
    spec = importlib.util.spec_from_file_location("mut_anchor", mp)
    if spec is None or spec.loader is None:
        return None, "cannot load mutated anchor"
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod, None


class _FakeRes(object):
    def __init__(self, rc=0, out="", err=""):
        self.returncode = rc
        self.stdout = out
        self.stderr = err


def _raise_timeout(repo, args, timeout):
    raise subprocess.TimeoutExpired(cmd="git", timeout=timeout)


def _setup_fixture(td, a0):
    base_policy_blob = anchor_mod.blob(td, a0, "gate-policy.json")
    _ovrel = os.path.relpath(PS.overlay_path(td), td).replace(os.sep, "/")
    _ovb = anchor_mod.blob(td, a0, _ovrel)   # T6b2c2：policy digest 含 overlay
    base_digest = hashlib.sha256(base_policy_blob + b"\n" + (_ovb or b"")).hexdigest()
    base_tree = anchor_mod.list_tree(td, a0, "tools/gate")
    base_tree_digest = context_mod._tree_digest(base_tree)
    owner = PS.load_merged(td)["identity"]["allowed_emails"][0]   # T6b2c1：identity 从 merged（policy+overlay）读
    # branch cand: non-control change
    _git_ok(td, "checkout", "-q", "-b", "cand")
    with open(os.path.join(td, "notes.txt"), "w", encoding="utf-8") as f:
        f.write("harmless\n")
    b = _commit(td, "B: non-control change")
    # branch cand-control: control-plane change (policy + gate code)
    _git_ok(td, "checkout", "-q", "-b", "cand-control", a0)
    pj = os.path.join(td, "gate-policy.json")
    obj = PS.load_merged(td)   # T6b2c1：merged 读 + overlay-aware 写（split 布局）
    obj["identity"]["allowed_emails"].append(ATTACKER)
    PS.write_policy(pj, obj)
    vp = os.path.join(td, "tools", "gate", "verdict.py")
    with open(vp, "a", encoding="utf-8") as f:
        f.write("\n# candidate tamper marker\n")
    cm = _commit(td, "CM: control-plane change")
    # unrelated root commit (exists in odb, not ancestor of anything)
    c_unrel = _git_ok(td, "commit-tree", a0 + "^{tree}", "-m", "unrelated-root")
    return {"B": b, "CM": cm, "C_UNREL": c_unrel, "base_digest": base_digest,
            "base_tree_digest": base_tree_digest, "owner": owner}


def _case_valid_pr(rec, td, a0, st):
    _git_ok(td, "checkout", "-q", "cand")
    ctx = context_mod.build_context(td, mode="pr", event=_ev_pr(a0, st["B"]), ci_trusted=True)
    ev = context_mod.evaluate(ctx)
    rec("pr_valid_anchor_base", ctx.anchor_sha == a0 and ctx.anchor_source == "event:pr", ctx.errors)
    rec("pr_valid_pass", ev["rc"] == 0 and ev["status"] == PASS and not ctx.control_diff, ev)
    rec("pr_valid_policy_from_base", ctx.policy_digest == st["base_digest"], ctx.policy_digest)
    rec("pr_valid_tree_digest_base", ctx.control_tree_digest == st["base_tree_digest"], ctx.control_tree_digest)


def _case_control_pr(rec, td, a0, st):
    _git_ok(td, "checkout", "-q", "cand-control")
    ctxc = context_mod.build_context(td, mode="pr", event=_ev_pr(a0, st["CM"]), ci_trusted=True)
    evc = context_mod.evaluate(ctxc)
    rec("control_change_detected", ctxc.control_diff is True, ctxc.to_dict())
    rec("control_change_unverified", evc["rc"] == 2 and evc["status"] == UNVERIFIED
        and any("control-plane-change" in r for r in evc["reasons"]), evc)
    rec("control_policy_still_base", ctxc.policy_digest == st["base_digest"], ctxc.policy_digest)
    rec("attacker_rejected_by_base_policy", context_mod.identity_allowed(ctxc, ATTACKER) is False, "")
    rec("owner_allowed_by_base_policy", context_mod.identity_allowed(ctxc, st["owner"]) is True, "")
    rec("control_tree_digest_is_base", ctxc.control_tree_digest == st["base_tree_digest"]
        and ctxc.candidate_control_tree_digest != st["base_tree_digest"],
        (ctxc.control_tree_digest, ctxc.candidate_control_tree_digest))


def _case_control_json(rec, td, a0, st):
    _git_ok(td, "checkout", "-q", "-b", "cand-control-json", a0)
    sp = os.path.join(td, "tools", "gate", "schema", "policy-1.0.json")
    with open(sp, "a", encoding="utf-8") as f:
        f.write("\n")
    cj = _commit(td, "CJ: schema json change")
    ctxj = context_mod.build_context(td, mode="pr", event=_ev_pr(a0, cj), ci_trusted=True)
    evj = context_mod.evaluate(ctxj)
    rec("control_json_change_detected", ctxj.control_diff is True, ctxj.to_dict())
    rec("control_json_digest_still_base", ctxj.control_tree_digest == st["base_tree_digest"], ctxj.control_tree_digest)
    rec("control_json_unverified", evj["rc"] == 2 and evj["status"] == UNVERIFIED, evj)


def _case_control_newfile(rec, td, a0, st):
    _git_ok(td, "checkout", "-q", "-b", "cand-control-newfile", a0)
    with open(os.path.join(td, "tools", "gate", "EXTRA_NOTE.txt"), "w", encoding="utf-8") as f:
        f.write("non-py control file\n")
    cn = _commit(td, "CN: new non-.py control file")
    ctxn = context_mod.build_context(td, mode="pr", event=_ev_pr(a0, cn), ci_trusted=True)
    evn = context_mod.evaluate(ctxn)
    rec("control_newfile_detected", ctxn.control_diff is True and evn["rc"] == 2
        and ctxn.control_tree_digest == st["base_tree_digest"], (ctxn.control_diff, evn))


def _case_anchor_negatives(rec, td, a0, st):
    _git_ok(td, "checkout", "-q", "cand")
    c = context_mod.build_context(td, mode="pr", event=_ev_pr(st["B"], st["B"]), ci_trusted=True)
    rec("anchor_self_rejected", c.error_rc == 2 and any("ANCHOR_SELF" in e for e in c.errors), c.errors)
    c = context_mod.build_context(td, mode="pr", event=None, ci_trusted=True)
    rec("event_missing_rejected", c.error_rc == 2 and any("ANCHOR_MISSING" in e for e in c.errors), c.errors)
    c = context_mod.build_context(td, mode="pr", event=_ev_pr("f" * 40, st["B"]), ci_trusted=True)
    rec("base_not_in_odb_rejected", c.error_rc == 2 and any("ANCHOR_UNREACHABLE" in e for e in c.errors), c.errors)
    c = context_mod.build_context(td, mode="pr", event={"pull_request": {"base": {}, "head": {"sha": st["B"]}}}, ci_trusted=True)
    rec("base_invalid_rejected", c.error_rc == 2 and any("ANCHOR_MISSING" in e for e in c.errors), c.errors)
    c = context_mod.build_context(td, mode="pr", event=_ev_pr(a0, st["B"]), ci_trusted=False)
    rec("forged_event_rejected", c.error_rc == 2 and any("ANCHOR_EVENT_UNTRUSTED" in e for e in c.errors), c.errors)


def _case_push_main(rec, td, a0, st):
    c = context_mod.build_context(td, mode="push-main", event=_ev_push(a0, st["B"]), ci_trusted=True)
    evp = context_mod.evaluate(c)
    rec("push_valid", c.error_rc == 0 and c.anchor_sha == a0 and c.anchor_source == "event:push"
        and evp["rc"] == 0, (c.errors, evp))
    c = context_mod.build_context(td, mode="push-main", event=_ev_push(ZERO, st["B"]), ci_trusted=True)
    rec("push_zero_before_rejected", c.error_rc == 2 and any("ANCHOR_ZERO" in e for e in c.errors), c.errors)
    c = context_mod.build_context(td, mode="push-main", event=_ev_push(st["B"], st["B"]), ci_trusted=True)
    rec("push_before_eq_after_rejected", c.error_rc == 2 and any("ANCHOR_SELF" in e for e in c.errors), c.errors)
    c = context_mod.build_context(td, mode="push-main", event=_ev_push(st["C_UNREL"], st["B"]), ci_trusted=True)
    rec("push_non_ancestor_rejected", c.error_rc == 2 and any("ANCHOR_NOT_ANCESTOR" in e for e in c.errors), c.errors)
    c = context_mod.build_context(td, mode="push-main", event=_ev_push(a0, st["B"]), ci_trusted=False)
    rec("push_untrusted_event_rejected", c.error_rc == 2 and any("ANCHOR_EVENT_UNTRUSTED" in e for e in c.errors), c.errors)


def _case_local_audit(rec, td, a0, st):
    c = context_mod.build_context(td, mode="local-audit", base=a0)
    evl = context_mod.evaluate(c)
    rec("local_audit_ok_but_local_only", c.error_rc == 0 and c.local_only is True
        and evl["rc"] == 2 and evl["status"] == "local-only", (c.errors, evl))
    c = context_mod.build_context(td, mode="local-audit")
    rec("local_audit_requires_base", c.error_rc == 2 and any("LOCAL_BASE_REQUIRED" in e for e in c.errors), c.errors)
    c = context_mod.build_context(td, mode="local-audit", base=st["B"])
    rec("local_audit_self_rejected", c.error_rc == 2 and any("ANCHOR_SELF" in e for e in c.errors), c.errors)


def _case_release_prev_tag(rec, td, a0, st):
    _git_ok(td, "checkout", "-q", "cand")   # HEAD = B
    _SIGNER.sign_tag(td, "v1.0.0", a0)
    _SIGNER.sign_tag(td, "v1.1.0", st["B"])
    c = context_mod.build_context(td, mode="release", event={"release": {"tag_name": "v1.1.0"}}, ci_trusted=True)
    rec("release_prev_tag_anchor", c.error_rc == 0 and c.anchor_sha == a0 and c.anchor_source == "tag:v1.0.0",
        (c.errors, c.anchor_sha, c.anchor_source))
    c2 = context_mod.build_context(td, mode="release", ci_trusted=True,
                                   event={"release": {"tag_name": "v1.1.0", "anchor_sha": "f" * 40}})
    rec("release_payload_anchor_sha_ignored", c2.error_rc == 0 and c2.anchor_sha == a0
        and c2.anchor_sha != "f" * 40, (c2.errors, c2.anchor_sha))


def _case_release_bootstrap(rec):
    td_b, a_b = make_repo()
    try:
        _SIGNER.sign_tag(td_b, "v1.0.0", a_b)
        c = context_mod.build_context(td_b, mode="release", event={"release": {"tag_name": "v1.0.0"}}, ci_trusted=True)
        rec("release_single_tag_bootstrap_required", c.error_rc == 2
            and any("RELEASE_BOOTSTRAP_REQUIRED" in e for e in c.errors), c.errors)
    finally:
        shutil.rmtree(td_b, ignore_errors=True)


def _case_release_prev_is_head(rec):
    td_s, a_s = make_repo()
    try:
        with open(os.path.join(td_s, "f.txt"), "w", encoding="utf-8") as f:
            f.write("b\n")
        b_s = _commit(td_s, "B_s")
        _SIGNER.sign_tag(td_s, "v1.0.0", b_s)   # previous tag == HEAD (self)
        _SIGNER.sign_tag(td_s, "v1.1.0", a_s)   # current release tag
        _git_ok(td_s, "checkout", "-q", b_s)
        c = context_mod.build_context(td_s, mode="release", event={"release": {"tag_name": "v1.1.0"}}, ci_trusted=True)
        rec("release_prev_tag_is_head_rejected", c.error_rc == 2
            and any("ANCHOR_SELF" in e for e in c.errors), c.errors)
    finally:
        shutil.rmtree(td_s, ignore_errors=True)


def _case_release_prev_not_ancestor(rec):
    td_n, a_n = make_repo()
    try:
        with open(os.path.join(td_n, "f.txt"), "w", encoding="utf-8") as f:
            f.write("b\n")
        b_n = _commit(td_n, "B_n")
        c_n = _git_ok(td_n, "commit-tree", a_n + "^{tree}", "-m", "orphan")
        _SIGNER.sign_tag(td_n, "v1.0.0", c_n)
        _SIGNER.sign_tag(td_n, "v2.0.0", b_n)
        c = context_mod.build_context(td_n, mode="release", event={"release": {"tag_name": "v2.0.0"}}, ci_trusted=True)
        rec("release_prev_tag_not_ancestor_rejected", c.error_rc == 2
            and any("ANCHOR_NOT_ANCESTOR" in e for e in c.errors), c.errors)
    finally:
        shutil.rmtree(td_n, ignore_errors=True)


def _case_identity_semantics(rec):
    base_raw = PS.load_merged(REPO_ROOT)
    ident = base_raw["identity"]
    ident["allowed_emails"] = ["owner@example.invalid"]
    ident["allowed_email_domains"] = ["example.org"]
    ident["allowed_bot_idents"] = ["dependabot[bot]"]
    ident["allowed_sha_exceptions"] = [
        {"sha": "a" * 40, "reason": "hotfix", "expires": "2030-01-01"},
        {"sha": "b" * 40, "reason": "expired", "expires": "2020-01-01"},
    ]
    errs_i, _wi = policy_mod.validate_obj(base_raw)
    if errs_i:
        rec("identity_fixture_policy_valid", False, errs_i[:2])
        return
    polx = policy_mod.Policy(base_raw, "<fixture>", "0" * 64, "0" * 64, "fixture")
    fx = _types.SimpleNamespace(base_policy=polx)
    bad_raw = json.loads(json.dumps(base_raw))
    bad_raw["identity"]["allowed_sha_exceptions"].append(
        {"sha": "c" * 40, "reason": "badfmt", "expires": "2030/01/01"})
    fx_bad = _types.SimpleNamespace(base_policy=policy_mod.Policy(bad_raw, "<fixture>", "0" * 64, "0" * 64, "fixture"))
    rec("id_owner_allowed", context_mod.identity_allowed(fx, "OWNER@example.invalid") is True, "")
    rec("id_attacker_denied", context_mod.identity_allowed(fx, ATTACKER) is False, "")
    rec("id_domain_exact_allowed", context_mod.identity_allowed(fx, "x@example.org") is True, "")
    rec("id_domain_sub_denied", context_mod.identity_allowed(fx, "x@sub.example.org") is False, "")
    rec("id_bot_exact", context_mod.identity_allowed(fx, bot_ident="dependabot[bot]") is True, "")
    rec("id_bot_non_exact_denied", context_mod.identity_allowed(fx, bot_ident="dependabot") is False, "")
    rec("id_sha_exception_valid", context_mod.identity_allowed(fx, sha="a" * 40, today="2026-12-27") is True, "")
    rec("id_sha_exception_expired", context_mod.identity_allowed(fx, sha="b" * 40, today="2026-12-27") is False, "")
    rec("id_sha_exception_badfmt", context_mod.identity_allowed(fx_bad, sha="c" * 40, today="2026-12-27") is False, "")
    rec("id_no_args_denied", context_mod.identity_allowed(fx) is False, "")
    rec("id_no_base_policy_denied", context_mod.identity_allowed(
        _types.SimpleNamespace(base_policy=None), "owner@example.invalid") is False, "")


def _case_api_provider(rec, td, a0):
    d = anchor_mod.resolve_api_anchor(td, "refs/heads/main", timeout=15, runner=_raise_timeout)
    rec("api_timeout_unverified", d.rc == 2 and d.reason == "ANCHOR_API_TIMEOUT", d)
    d = anchor_mod.resolve_api_anchor(td, "refs/heads/main", runner=lambda r, a, t: _FakeRes(0, (a0 + "\trefs/heads/main\n")))
    rec("api_success_local_only", d.rc == 0 and d.sha == a0 and d.local_only is True, d)
    d = anchor_mod.resolve_api_anchor(td, "refs/heads/main", runner=lambda r, a, t: _FakeRes(128, "", "fatal"))
    rec("api_failure_unverified", d.rc == 2 and d.reason == "ANCHOR_API_UNAVAILABLE", d)


def _case_replace_ref(rec, td, a0, st):
    _git_ok(td, "checkout", "-q", "cand")
    rr = _git(td, "replace", a0, st["B"])
    rec("replace_ref_created", rr.returncode == 0, rr.stderr[-120:])
    c = context_mod.build_context(td, mode="pr", event=_ev_pr(a0, st["B"]), ci_trusted=True)
    rec("replace_detected_unverified", c.error_rc == 2 and c.anchor_sha is None
        and any("ANCHOR_REPLACE_DETECTED" in e for e in c.errors), c.errors)
    rec("replace_blob_read_isolated", anchor_mod.blob(td, a0, "notes.txt") is None,
        "A0 must not resolve notes.txt even with replace ref")


def _case_grafts(rec, td, a0, st):
    _git_ok(td, "replace", "-d", a0)
    gp = _git_ok(td, "rev-parse", "--git-path", "info/grafts")
    gpath = gp if os.path.isabs(gp) else os.path.join(td, gp)
    os.makedirs(os.path.dirname(gpath), exist_ok=True)
    with open(gpath, "w", encoding="utf-8") as f:
        f.write(a0 + "\n")
    c = context_mod.build_context(td, mode="pr", event=_ev_pr(a0, st["B"]), ci_trusted=True)
    rec("grafts_detected_unverified", c.error_rc == 2
        and any("ANCHOR_REPLACE_DETECTED" in e for e in c.errors), c.errors)
    try:
        os.remove(gpath)
    except OSError:
        pass
    c = context_mod.build_context(td, mode="pr", event=_ev_pr(a0, st["B"]), ci_trusted=True)
    evc2 = context_mod.evaluate(c)
    rec("replace_cleanup_ok", c.error_rc == 0 and evc2["rc"] == 0, (c.errors, evc2))


def _case_chmod_only(rec, td, a0, st):
    _git_ok(td, "checkout", "-q", "-b", "cand-chmod", a0)
    _git_ok(td, "update-index", "--chmod=+x", "tools/gate/verdict.py")
    _git_ok(td, "commit", "-q", "-m", "CH: chmod +x control file")
    ch = _git_ok(td, "rev-parse", "HEAD")
    ctxch = context_mod.build_context(td, mode="pr", event=_ev_pr(a0, ch), ci_trusted=True)
    evch = context_mod.evaluate(ctxch)
    rec("chmod_only_change_detected", ctxch.control_diff is True and evch["rc"] == 2
        and ctxch.control_tree_digest == st["base_tree_digest"], (ctxch.control_diff, evch))


def _case_newline_path(rec, td, a0, st):
    _git_ok(td, "checkout", "-q", "-f", "cand")
    _git_ok(td, "checkout", "-q", "-b", "cand-newline", a0)
    nl_path = os.path.join(td, "tools", "gate", "weird\nname.txt")
    with open(nl_path, "w", encoding="utf-8") as f:
        f.write("nl\n")
    nl = _commit(td, "NL: newline path")
    ctxnl = context_mod.build_context(td, mode="pr", event=_ev_pr(a0, nl), ci_trusted=True)
    evnl = context_mod.evaluate(ctxnl)
    rec("newline_path_detected", ctxnl.control_diff is True and evnl["rc"] == 2, (ctxnl.errors, evnl))


def _case_gitlink(rec, td, a0, st):
    _git_ok(td, "checkout", "-q", "-b", "cand-gitlink", a0)
    _git_ok(td, "update-index", "--add", "--cacheinfo", "160000,%s,tools/gate/vendor" % a0)
    _git_ok(td, "commit", "-q", "-m", "GL: gitlink")
    gl = _git_ok(td, "rev-parse", "HEAD")
    ctxgl = context_mod.build_context(td, mode="pr", event=_ev_pr(a0, gl), ci_trusted=True)
    rec("gitlink_rejected", ctxgl.error_rc == 2 and any("CONTROL_UNSAFE_ENTRY" in e for e in ctxgl.errors), ctxgl.errors)


def _case_alternates(rec, td, a0, st):
    _git_ok(td, "checkout", "-q", "cand")
    gd = anchor_mod._git_dir_of(td)
    alt = os.path.join(gd, "objects", "info", "alternates")
    os.makedirs(os.path.dirname(alt), exist_ok=True)
    with open(alt, "w", encoding="utf-8") as f:
        f.write("/nonexistent-alt-objects\n")
    c = context_mod.build_context(td, mode="pr", event=_ev_pr(a0, st["B"]), ci_trusted=True)
    rec("alternates_detected", c.error_rc == 2 and any("ANCHOR_ALTERNATES_DETECTED" in e for e in c.errors), c.errors)
    try:
        os.remove(alt)
    except OSError:
        pass
    shf = os.path.join(gd, "shallow")
    with open(shf, "w", encoding="utf-8") as f:
        f.write(a0 + "\n")
    c = context_mod.build_context(td, mode="pr", event=_ev_pr(a0, st["B"]), ci_trusted=True)
    rec("shallow_detected", c.error_rc == 2 and any("ANCHOR_SHALLOW_DETECTED" in e for e in c.errors), c.errors)
    try:
        os.remove(shf)
    except OSError:
        pass
    packdir = os.path.join(gd, "objects", "pack")
    os.makedirs(packdir, exist_ok=True)
    pf = os.path.join(packdir, "tmp_t3.promisor")
    with open(pf, "w", encoding="utf-8") as f:
        f.write("")
    c = context_mod.build_context(td, mode="pr", event=_ev_pr(a0, st["B"]), ci_trusted=True)
    rec("promisor_detected", c.error_rc == 2 and any("ANCHOR_PROMISOR_DETECTED" in e for e in c.errors), c.errors)
    try:
        os.remove(pf)
    except OSError:
        pass


def _case_env_hijack(rec, td, a0, st):
    fakepad = tempfile.mkdtemp(prefix="gate_t2_fake_")
    fakegit = os.path.join(fakepad, "git")
    with open(fakegit, "w", encoding="utf-8") as f:
        f.write("#!/bin/sh\necho DEADBEEF00000000000000000000000000000000\n")
    os.chmod(fakegit, 0o755)
    with open(os.path.join(fakepad, "json.py"), "w", encoding="utf-8") as f:
        f.write("raise SystemExit('hijacked json')\n")
    gd = anchor_mod._git_dir_of(td)
    old_env = {k: os.environ.get(k) for k in ("PATH", "PYTHONPATH", "GIT_DIR")}
    try:
        os.environ["PATH"] = fakepad + ":" + (old_env["PATH"] or "/usr/bin:/bin")
        os.environ["PYTHONPATH"] = fakepad
        os.environ["GIT_DIR"] = fakepad
        dd = anchor_mod.resolve_anchor(td, mode="pr", event=_ev_pr(a0, st["B"]), ci_trusted=True)
        rec("path_pythonpath_hijack_blocked", dd.rc == 0 and dd.sha == a0
            and anchor_mod.GIT_BIN.startswith("/usr/bin/"), (dd, anchor_mod.GIT_BIN))
        ce = anchor_mod._git_env(td)
        rec("child_env_sanitized", "PYTHONPATH" not in ce and ce.get("GIT_DIR") == gd
            and ce.get("GIT_ALLOW_PROTOCOL") == "file:https",
            {k: ce.get(k) for k in ("GIT_DIR", "GIT_ALLOW_PROTOCOL")})
    finally:
        for k, v in old_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    shutil.rmtree(fakepad, ignore_errors=True)


def _case_push_extra(rec, td, a0, st):
    _git_ok(td, "checkout", "-q", "cand-control")   # HEAD=CM
    c = context_mod.build_context(td, mode="push-main", event=_ev_push(a0, st["B"]), ci_trusted=True)
    rec("push_after_not_head_rejected", c.error_rc == 2 and any("ANCHOR_HEAD_MISMATCH" in e for e in c.errors), c.errors)
    _git_ok(td, "checkout", "-q", "cand")
    c = context_mod.build_context(td, mode="push-main", event=_ev_push(a0, st["B"], ref="refs/heads/attacker"), ci_trusted=True)
    rec("push_ref_not_protected_rejected", c.error_rc == 2 and any("ANCHOR_REF_NOT_PROTECTED" in e for e in c.errors), c.errors)


def _case_ssh_remote(rec, td):
    dssh = anchor_mod.resolve_api_anchor(td, "refs/heads/main", remote="ssh://127.0.0.1/x")
    rec("ssh_remote_rejected", dssh.rc == 2, dssh)


def _case_mutation(rec, td, st):
    mmod, merr = mutated_anchor_module()
    if merr:
        rec("mutation_self_anchor_caught", False, merr)
    else:
        dm = mmod.resolve_anchor(td, mode="pr", event=_ev_pr(st["B"], st["B"]), ci_trusted=True)
        rec("mutation_self_anchor_caught", dm.rc == 0,
            "mutated anchor rc=%r (expected accepted => original check is load-bearing)" % dm.rc)


def main():
    global _SIGN_FP, _SIGNER
    from ._tagtest import TestSigner
    _SIGNER = TestSigner()
    _SIGN_FP = _SIGNER.fingerprint
    os.environ["GNUPGHOME"] = _SIGNER.home
    os.environ["GITHUB_ACTIONS"] = "true"
    os.environ["GITHUB_EVENT_NAME"] = "push"
    cases = []

    def rec(name, ok, detail=""):
        cases.append((name, bool(ok), str(detail)[:180]))

    td, a0 = make_repo()
    try:
        st = _setup_fixture(td, a0)
        os.environ["GITHUB_EVENT_NAME"] = "pull_request"   # B2a：EVENT_NAME_MATCH 独立不变量（显式 trust 不绕过）
        _case_valid_pr(rec, td, a0, st)
        _case_control_pr(rec, td, a0, st)
        _case_control_json(rec, td, a0, st)
        _case_control_newfile(rec, td, a0, st)
        _case_anchor_negatives(rec, td, a0, st)
        os.environ["GITHUB_EVENT_NAME"] = "push"
        _case_push_main(rec, td, a0, st)
        _case_local_audit(rec, td, a0, st)
        os.environ["GITHUB_EVENT_NAME"] = "release"
        _case_release_prev_tag(rec, td, a0, st)
        _case_release_bootstrap(rec)
        _case_release_prev_is_head(rec)
        _case_release_prev_not_ancestor(rec)
        _case_identity_semantics(rec)
        _case_api_provider(rec, td, a0)
        os.environ["GITHUB_EVENT_NAME"] = "pull_request"
        _case_replace_ref(rec, td, a0, st)
        _case_grafts(rec, td, a0, st)
        _case_chmod_only(rec, td, a0, st)
        _case_newline_path(rec, td, a0, st)
        _case_gitlink(rec, td, a0, st)
        _case_alternates(rec, td, a0, st)
        _case_env_hijack(rec, td, a0, st)
        os.environ["GITHUB_EVENT_NAME"] = "push"
        _case_push_extra(rec, td, a0, st)
        _case_ssh_remote(rec, td)
        os.environ["GITHUB_EVENT_NAME"] = "pull_request"
        _case_mutation(rec, td, st)
    finally:
        shutil.rmtree(td, ignore_errors=True)

    failed = [c for c in cases if not c[1]]
    for name, ok, detail in cases:
        print("CASE %-34s %s  %s" % (name, "PASS" if ok else "FAIL", detail))
    print("T2_SELFTEST total=%d pass=%d fail=%d" % (len(cases), len(cases) - len(failed), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
