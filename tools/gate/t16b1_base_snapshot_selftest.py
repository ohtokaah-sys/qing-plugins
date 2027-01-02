#!/usr/bin/env python3
"""t16b1_base_snapshot_selftest.py — 迭代16-B1 快照信任边界回归夹具（C1）。

根因（主控实测）：
  1. approvals/ledger.jsonl 的 R15-snapshot-b14（kind=snapshot-change，无目标摘要）
     被 `_base_snapshot_waiver` 当 blanket 批准 → 任意候选快照 digest 放行。
  2. `base_snapshot_problem` 的 base 锚不做安全校验：GATE_ANCHOR_SHA=HEAD 自比自
     （或非祖先/非法 ref）可直接通过，无需任何 ledger 豁免。
修复后要求（本夹具逐条断言）：
  - snapshot-change 必须带 target_digest == 候选快照 `_snapshot_payload_digest`；旧条目无效。
  - 只接受 base commit 的 ledger（候选自批无效）。
  - base 锚必须 40-hex commit 字面量、不等于 HEAD、且是 HEAD 祖先（fail-closed）。
  - 合法 PR base / push before 锚与精确绑定 digest 的正控仍放行。
"""
import contextlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if ROOT not in sys.path:
    sys.path.append(ROOT)
CI_CONTRACT = os.path.join(ROOT, "tools", "ci_contract.py")
SNAP_FILE = os.path.join(ROOT, "tools", "gate", "expected_ci_snapshot.json")
def _owner_from_policy():
    # 部署 owner 不写成字面量（portability 门禁扫 tools/）：从源 policy 的 repo.slug 取
    try:
        with open(os.path.join(ROOT, "gate-policy.json"), encoding="utf-8") as f:
            slug = str((json.load(f).get("repo") or {}).get("slug") or "")
        owner = slug.split("/", 1)[0].strip()
        if owner:
            return owner
    except Exception:  # reason: policy 缺失/不可读/无 slug → 回退占位 OWNER，夹具不因元数据缺失崩溃
        pass
    return "owner"


OWNER = _owner_from_policy()


def _load_cc():
    spec = importlib.util.spec_from_file_location("ci_contract_t16b1", CI_CONTRACT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _git(repo, *args):
    p = subprocess.run(["git", "-C", repo] + list(args), capture_output=True, text=True, timeout=30)
    if p.returncode != 0:
        raise RuntimeError("git %s: %s" % (" ".join(args), p.stderr[-200:]))
    return p.stdout.strip()


def _entry(eid="R15-snapshot-b14", **kw):
    e = {"id": eid, "kind": "snapshot-change", "owner": OWNER, "expires": "2027-01-31",
         "reason": "approved snapshot update"}
    e.update(kw)
    return {k: v for k, v in e.items() if v is not None}


def _make_repo(path, snap_doc, base_ledger, cand_ledger=()):
    """建三段 git 仓库：root(base 快照+base ledger) → cand(HEAD)；另有 side orphan 提交（非祖先）。"""
    repo = os.path.join(path, "repo")
    os.makedirs(os.path.join(repo, "tools", "gate"))
    os.makedirs(os.path.join(repo, "approvals"))
    with open(os.path.join(repo, "tools", "gate", "expected_ci_snapshot.json"), "w",
              encoding="utf-8") as f:
        json.dump(snap_doc, f)
    with open(os.path.join(repo, "gate-policy.json"), "w", encoding="utf-8") as f:
        json.dump({"governance": {"owners": [OWNER]}}, f)
    with open(os.path.join(repo, "approvals", "ledger.jsonl"), "w", encoding="utf-8") as f:
        for e in base_ledger:
            f.write(json.dumps(e) + "\n")
    _git(repo, "init", "-q")
    _git(repo, "-c", "user.email=o@x", "-c", "user.name=o", "add", "-A")
    _git(repo, "-c", "user.email=o@x", "-c", "user.name=o", "commit", "-q", "-m", "base snapshot")
    base_sha = _git(repo, "rev-parse", "HEAD")
    branch = _git(repo, "symbolic-ref", "--short", "HEAD")
    _git(repo, "checkout", "-q", "--orphan", "side")
    _git(repo, "-c", "user.email=o@x", "-c", "user.name=o", "add", "-A")
    _git(repo, "-c", "user.email=o@x", "-c", "user.name=o", "commit", "-q", "-m", "side")
    side_sha = _git(repo, "rev-parse", "HEAD")
    _git(repo, "checkout", "-q", branch)
    with open(os.path.join(repo, "approvals", "ledger.jsonl"), "a", encoding="utf-8") as f:
        for e in cand_ledger:
            f.write(json.dumps(e) + "\n")
    _git(repo, "-c", "user.email=o@x", "-c", "user.name=o", "add", "-A")
    _git(repo, "-c", "user.email=o@x", "-c", "user.name=o", "commit", "-q", "--allow-empty",
         "-m", "candidate head")
    return {"repo": repo, "base": base_sha, "head": _git(repo, "rev-parse", "HEAD"),
            "side": side_sha}


def _clear_env():
    os.environ.pop("GATE_ANCHOR_SHA", None)
    os.environ.pop("GITHUB_EVENT_PATH", None)
    os.environ.pop("GATE_CI_TRUSTED", None)


def _set_anchor(v):
    _clear_env()
    os.environ["GATE_ANCHOR_SHA"] = v


def _set_event(path):
    _clear_env()
    os.environ["GITHUB_EVENT_PATH"] = path


def _rec(cases, name, ok, detail=""):
    cases.append((name, bool(ok), str(detail)[:200]))


def _snapshot_digests(ce, snap_doc):
    digest = ce._snapshot_payload_digest(snap_doc)
    forged_doc = dict(snap_doc)
    forged_doc["ci_names"] = list(snap_doc["ci_names"]) + ["__b1_forged__"]
    other_doc = dict(snap_doc)
    other_doc["ci_names"] = list(snap_doc["ci_names"]) + ["__b1_other__"]
    return digest, ce._snapshot_payload_digest(forged_doc), ce._snapshot_payload_digest(other_doc)


def _reject_cases(tmp, ce, snap_doc, digest, forged, other, cases):
    """拒判用例 1-8（blanket/错 digest/自批/自锚/非祖先/非法锚）；返回含 base 仓的 r。"""
    # 1) 无 target_digest 的旧 blanket 条目（R15-snapshot-b14 同形）→ 拒
    r = _make_repo(tmp + "/n1", snap_doc, [_entry()])
    _set_anchor(r["base"])
    prob, note = ce.base_snapshot_problem(root=r["repo"], cand_digest=forged)
    _rec(cases, "t16b1_no_target_digest_rejected",
         bool(prob) and "候选自改控制面快照被拒" in prob and note == "", prob[:140])

    # 2) 错 digest → 拒
    r = _make_repo(tmp + "/n2", snap_doc, [_entry(target_digest="0" * 64)])
    _set_anchor(r["base"])
    prob, _ = ce.base_snapshot_problem(root=r["repo"], cand_digest=forged)
    _rec(cases, "t16b1_wrong_target_digest_rejected",
         bool(prob) and "候选自改控制面快照被拒" in prob, prob[:140])

    # 3) 旧 id 前缀但无 kind（R15-snapshot-b14 原形缺 kind 亦无效）→ 拒
    r = _make_repo(tmp + "/n3", snap_doc,
                   [{"id": "R15-snapshot-b14", "owner": OWNER, "expires": "2027-01-31",
                     "reason": "legacy", "target_digest": forged}])
    _set_anchor(r["base"])
    prob, _ = ce.base_snapshot_problem(root=r["repo"], cand_digest=forged)
    _rec(cases, "t16b1_id_prefix_only_rejected", bool(prob), prob[:140])

    # 4) 正控：target_digest 精确匹配候选 digest → 放行（主控 W→F 合法路径）
    r = _make_repo(tmp + "/p1", snap_doc,
                   [_entry(id="R16-snapshot-ok", target_digest=forged)])
    _set_anchor(r["base"])
    prob, note = ce.base_snapshot_problem(root=r["repo"], cand_digest=forged)
    _rec(cases, "t16b1_exact_target_digest_allowed",
         prob == "" and "snapshot-change-approved:R16-snapshot-ok" in note,
         "prob=%s note=%s" % (prob[:60], note))
    prob2, _ = ce.base_snapshot_problem(root=r["repo"], cand_digest=other)
    _rec(cases, "t16b1_exact_target_digest_not_blanket",
         bool(prob2) and "候选自改控制面快照被拒" in prob2, prob2[:140])

    # 5) 候选 ledger 自批无效（base ledger 无条目；候选提交追加合法绑定条目）
    r = _make_repo(tmp + "/c1", snap_doc, [],
                   cand_ledger=[_entry(id="R16-self", target_digest=forged)])
    _set_anchor(r["base"])
    prob, _ = ce.base_snapshot_problem(root=r["repo"], cand_digest=forged)
    _rec(cases, "t16b1_candidate_ledger_self_approval_invalid", bool(prob), prob[:140])

    # 6) 自锚：符号 ref HEAD 与真实 HEAD sha → 拒
    _set_anchor("HEAD")
    prob, _ = ce.base_snapshot_problem(root=r["repo"], cand_digest=digest)
    _rec(cases, "t16b1_symbolic_head_anchor_rejected", bool(prob) and "锚非法" in prob, prob[:140])
    _set_anchor(r["head"])
    prob, _ = ce.base_snapshot_problem(root=r["repo"], cand_digest=digest)
    _rec(cases, "t16b1_self_anchor_head_rejected", bool(prob) and "自锚" in prob, prob[:140])

    # 7) 非祖先（side orphan 提交）→ 拒
    _set_anchor(r["side"])
    prob, _ = ce.base_snapshot_problem(root=r["repo"], cand_digest=digest)
    _rec(cases, "t16b1_non_ancestor_anchor_rejected",
         bool(prob) and "不是 HEAD 祖先" in prob, prob[:140])

    # 8) 非法锚：短 sha / 乱值 / 分支名 / 全零 40-hex → 拒（fail-closed，不当 absent 跳过）
    all_bad, det = True, []
    for a in (r["base"][:12], "not-a-sha", "master", "0" * 40, "g" * 40):
        _set_anchor(a)
        prob, note = ce.base_snapshot_problem(root=r["repo"], cand_digest=digest)
        ok = bool(prob) and note != "base-snapshot-absent"
        all_bad = all_bad and ok
        det.append("%s→%s" % (a[:10], "rej" if prob else "PASS"))
    _rec(cases, "t16b1_illegal_anchor_rejected_fail_closed", all_bad, " ".join(det))
    return r


def _allow_cases(tmp, ce, snap_doc, digest, forged, r, cases):
    """放行用例 9-11（合法 PR base / push before 锚 / PR 锚 + 精确绑定 digest）。"""
    # 9) 合法 PR base 锚（event 文件）→ 快照一致 → 通过
    ev = os.path.join(tmp, "pr_event.json")
    with open(ev, "w", encoding="utf-8") as f:
        json.dump({"pull_request": {"base": {"sha": r["base"]}}}, f)
    _set_event(ev)
    prob, note = ce.base_snapshot_problem(root=r["repo"], cand_digest=digest)
    _rec(cases, "t16b1_legal_pr_base_anchor_passes",
         prob == "" and note.startswith("base=%s" % r["base"][:12]),
         "prob=%s note=%s" % (prob[:60], note))

    # 10) 合法 push before 锚（event 文件）→ 快照一致 → 通过
    ev2 = os.path.join(tmp, "push_event.json")
    with open(ev2, "w", encoding="utf-8") as f:
        json.dump({"before": r["base"]}, f)
    _set_event(ev2)
    prob, note = ce.base_snapshot_problem(root=r["repo"], cand_digest=digest)
    _rec(cases, "t16b1_legal_push_before_anchor_passes",
         prob == "" and note.startswith("base=%s" % r["base"][:12]),
         "prob=%s note=%s" % (prob[:60], note))

    # 11) 正控：合法 PR base 锚 + base ledger 精确绑定 target_digest → 改快照放行
    r3 = _make_repo(tmp + "/p2", snap_doc,
                    [_entry(id="R16-snapshot-pr", target_digest=forged)])
    ev3 = os.path.join(tmp, "pr_event2.json")
    with open(ev3, "w", encoding="utf-8") as f:
        json.dump({"pull_request": {"base": {"sha": r3["base"]}}}, f)
    _set_event(ev3)
    prob, note = ce.base_snapshot_problem(root=r3["repo"], cand_digest=forged)
    _rec(cases, "t16b1_legal_pr_anchor_plus_bound_digest_allowed",
         prob == "" and "snapshot-change-approved:R16-snapshot-pr" in note,
         "prob=%s note=%s" % (prob[:60], note))


class _FakeProc:
    def __init__(self, docj):
        self.stdout = json.dumps(docj)
        self.stderr = ""
        self.returncode = 0


def _evidence_doc(snap_doc):
    ev_names = list(snap_doc["evidence_names"])
    # 迭代19-R19-B2：rc=0 的 privacy-worktree 明细必须显式 skipped=0（缺字段 fail-closed）
    ev_ok = "rc=0 TOTAL=0 SCANNED=42 person_rule=on tracked=42 human_names=on skipped=0"
    return {"rc": 0,
            "items": [{"name": n, "status": "pass",
                       "evidence": ev_ok if n == "privacy-worktree" else "ok"} for n in ev_names],
            "summary": {"pass": len(ev_names), "fail": 0, "skip": 0, "unverified": 0,
                        "total": len(ev_names), "items": len(ev_names),
                        "min_items": len(ev_names), "ok": True}}


def _ci_doc(snap_doc):
    ci_names = list(snap_doc["ci_names"])
    # 迭代19-R19-B2：rc=0 的 privacy_scan detail 必须显式 skipped=0
    ci_ok = "TOTAL 0 | SCANNED 42 person_rule=on tracked=42 human_names=on skipped=0"
    return {"rc": 0,
            "checks": [{"name": n, "status": "pass",
                        "detail": ci_ok if n == "privacy_scan" else ""} for n in ci_names],
            "summary": {"pass": len(ci_names), "fail": 0, "skip": 0, "unverified": 0,
                        "total": len(ci_names)}}


def _local_dev_skip_note_case(ce, digest, r, cases):
    """迭代16-S4（eval8 N-03/N-04）：local-dev skip 备注必须可见（env 路径）。"""
    prob, note = ce.base_snapshot_problem(root=r["repo"], cand_digest=digest)
    _rec(cases, "t16b1_local_dev_skip_note_returned",
         prob == "" and note == ce.LOCAL_DEV_SKIP_NOTE and "local-dev-skip" in note,
         "prob=%s note=%s" % (prob[:40], note))


def _local_dev_env_cases(ce, cases):
    """--local-dev CLI 等价 env；两者输出都必须带 local-dev-skip 备注。"""
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc_env = ce.main(["evidence"])
    out_env = buf.getvalue()
    _rec(cases, "t16b1_local_dev_env_note_visible_in_ci_contract",
         rc_env == 0 and "CI-CONTRACT OK evidence" in out_env and "local-dev-skip" in out_env,
         out_env.strip().splitlines()[-1][:140] if out_env.strip() else "")
    buf2 = io.StringIO()
    with contextlib.redirect_stdout(buf2):
        rc_cli = ce.main(["--local-dev", "evidence"])
    out_cli = buf2.getvalue()
    _rec(cases, "t16b1_local_dev_cli_flag_equivalent_env",
         rc_cli == 0 and "CI-CONTRACT OK evidence" in out_cli and "local-dev-skip" in out_cli
         and ce._LOCAL_DEV is False,
         out_cli.strip().splitlines()[-1][:140] if out_cli.strip() else "")


def _local_dev_deny_cases(ce, snap_doc, cases):
    """无 local-dev 仍 fail-closed；且 validate_ci 路径不得丢弃 local-dev-skip note。"""
    os.environ.pop("GATE_ALLOW_NO_BASE_SNAPSHOT", None)
    buf3 = io.StringIO()
    with contextlib.redirect_stdout(buf3):
        rc_def = ce.main(["evidence"])
    out_def = buf3.getvalue()
    _rec(cases, "t16b1_no_local_dev_still_fail_closed",
         rc_def == 1 and "CI-CONTRACT FAIL evidence" in out_def and "fail-closed" in out_def
         and "local-dev-skip" not in out_def,
         out_def.strip().splitlines()[-1][:140] if out_def.strip() else "")
    # ci 路径同样不得丢弃 note（模拟候选快照与 plan 已对齐）
    os.environ["GATE_ALLOW_NO_BASE_SNAPSHOT"] = "1"
    ci_doc = _ci_doc(snap_doc)
    orig_plan = ce.candidate_plan_problem
    orig_load = ce._load_repo_tool
    ce.candidate_plan_problem = lambda entry, snap: ""
    ce._load_repo_tool = lambda name: object()
    try:
        ok_ci, _det_ci = ce.validate_ci(ci_doc, 0, False)
        ci_note = ce._LAST_SNAPSHOT_NOTE
    finally:
        ce.candidate_plan_problem = orig_plan
        ce._load_repo_tool = orig_load
    _rec(cases, "t16b1_local_dev_skip_note_after_validate_ci",
         ok_ci and ci_note == ce.LOCAL_DEV_SKIP_NOTE and "local-dev-skip" in ci_note,
         "ok=%s note=%s" % (ok_ci, ci_note))


def _local_dev_cases(ce, snap_doc, digest, r, cases):
    """用例 12：local-dev skip note 可见性 + CLI 等价 env + fail-closed 回归。"""
    ev_doc = _evidence_doc(snap_doc)
    orig_run = subprocess.run
    orig_env_flag = os.environ.get("GATE_ALLOW_NO_BASE_SNAPSHOT")
    _clear_env()
    try:
        os.environ["GATE_ALLOW_NO_BASE_SNAPSHOT"] = "1"
        _local_dev_skip_note_case(ce, digest, r, cases)
        subprocess.run = lambda *a, **k: _FakeProc(ev_doc)
        _local_dev_env_cases(ce, cases)
        _local_dev_deny_cases(ce, snap_doc, cases)
    except Exception as exc:  # noqa: BLE001  # reason: 夹具异常记为 FAIL 而不是静默通过
        _rec(cases, "t16b1_fixture_exception", False, repr(exc))
    finally:
        subprocess.run = orig_run
        if orig_env_flag is None:
            os.environ.pop("GATE_ALLOW_NO_BASE_SNAPSHOT", None)
        else:
            os.environ["GATE_ALLOW_NO_BASE_SNAPSHOT"] = orig_env_flag


def _trusted_env_local_checks(ce, r, digest, cases):
    """可信路径：env / --local-dev / --ci-trusted 均不可用本地豁免（fail-closed）。"""
    prob, note = ce.base_snapshot_problem(root=r["repo"], cand_digest=digest)
    _rec(cases, "t16b1_trusted_env_exemption_rejected",
         bool(prob) and "CI 可信路径" in prob and note == "" and "local-dev-skip" not in prob, prob[:140])
    prev_ld = ce._LOCAL_DEV
    ce._LOCAL_DEV = True
    try:
        prob2, note2 = ce.base_snapshot_problem(root=r["repo"], cand_digest=digest)
    finally:
        ce._LOCAL_DEV = prev_ld
    _rec(cases, "t16b1_trusted_env_local_dev_flag_rejected",
         bool(prob2) and "CI 可信路径" in prob2 and note2 == "", prob2[:140])
    os.environ.pop("GATE_CI_TRUSTED", None)
    prev_tr = ce._CI_TRUSTED
    ce._CI_TRUSTED = True
    try:
        prob3, note3 = ce.base_snapshot_problem(root=r["repo"], cand_digest=digest)
    finally:
        ce._CI_TRUSTED = prev_tr
    _rec(cases, "t16b1_trusted_cli_flag_rejects_env_exemption",
         bool(prob3) and "CI 可信路径" in prob3 and note3 == "", prob3[:140])


def _trusted_child_env_check(ce, cases):
    env_t = ce._run_env()
    _rec(cases, "t16b1_trusted_child_env_strips_exemption",
         "GATE_ALLOW_NO_BASE_SNAPSHOT" not in env_t and env_t.get("GATE_CI_TRUSTED") == "1",
         "has=%s" % ("GATE_ALLOW_NO_BASE_SNAPSHOT" in env_t))


def _trusted_main_checks(ce, ev_doc, cases):
    subprocess.run = lambda *a, **k: _FakeProc(ev_doc)
    for tag, args in (("env", ["evidence"]), ("cli_local_dev", ["--local-dev", "evidence"]),
                      ("cli_ci_trusted", ["--ci-trusted", "evidence"])):
        if tag == "cli_ci_trusted":
            os.environ.pop("GATE_CI_TRUSTED", None)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = ce.main(args)
        out = buf.getvalue()
        _rec(cases, "t16b1_trusted_main_%s_rejected" % tag,
             rc == 1 and "CI-CONTRACT FAIL evidence" in out and "local-dev-skip" not in out,
             "rc=%s %s" % (rc, out.strip().splitlines()[-1][:120] if out.strip() else ""))


def _trusted_local_checks(ce, r, digest, cases):
    os.environ.pop("GATE_CI_TRUSTED", None)
    os.environ["GATE_ALLOW_NO_BASE_SNAPSHOT"] = "1"
    prob4, note4 = ce.base_snapshot_problem(root=r["repo"], cand_digest=digest)
    _rec(cases, "t16b1_untrusted_local_env_still_allowed_with_note",
         prob4 == "" and note4 == ce.LOCAL_DEV_SKIP_NOTE,
         "prob=%s note=%s" % (prob4[:40], note4))
    _rec(cases, "t16b1_untrusted_child_env_passthrough",
         ce._run_env().get("GATE_ALLOW_NO_BASE_SNAPSHOT") == "1", "")
    os.environ["GATE_CI_TRUSTED"] = "0"  # 非精确 '1' 不授信
    prev_ld = ce._LOCAL_DEV
    ce._LOCAL_DEV = True
    try:
        prob5, note5 = ce.base_snapshot_problem(root=r["repo"], cand_digest=digest)
    finally:
        ce._LOCAL_DEV = prev_ld
    _rec(cases, "t16b1_untrusted_other_value_local_dev_allowed",
         prob5 == "" and note5 == ce.LOCAL_DEV_SKIP_NOTE,
         "prob=%s note=%s" % (prob5[:40], note5))


def _trusted_cases(ce, snap_doc, digest, r, cases):
    """迭代17-B1（eval8 N-01）：CI 可信路径禁本地豁免（fail-closed）；本地非可信仍放行带留痕。"""
    ev_doc = _evidence_doc(snap_doc)
    orig_run = subprocess.run
    saved = {k: os.environ.get(k) for k in ("GATE_ALLOW_NO_BASE_SNAPSHOT", "GATE_CI_TRUSTED")}
    try:
        _clear_env()
        os.environ["GATE_CI_TRUSTED"] = "1"
        os.environ["GATE_ALLOW_NO_BASE_SNAPSHOT"] = "1"
        _trusted_env_local_checks(ce, r, digest, cases)
        os.environ["GATE_CI_TRUSTED"] = "1"
        _trusted_child_env_check(ce, cases)
        _trusted_main_checks(ce, ev_doc, cases)
        _trusted_local_checks(ce, r, digest, cases)
    except Exception as exc:  # noqa: BLE001  # reason: 夹具异常记为 FAIL 而不是静默通过
        _rec(cases, "t16b1_trusted_fixture_exception", False, repr(exc))
    finally:
        subprocess.run = orig_run
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def _make_v1_repo(path, v1_doc, cand_doc, base_ledger=(), cand_ledger=()):
    """迭代17-R17-B2：v1 base 提交 →（候选 v2 快照 + 候选 ledger）head 提交。"""
    repo = os.path.join(path, "repo")
    os.makedirs(os.path.join(repo, "tools", "gate"))
    os.makedirs(os.path.join(repo, "approvals"))
    snap_p = os.path.join(repo, "tools", "gate", "expected_ci_snapshot.json")
    with open(snap_p, "w", encoding="utf-8") as f:
        json.dump(v1_doc, f)
    with open(os.path.join(repo, "gate-policy.json"), "w", encoding="utf-8") as f:
        json.dump({"governance": {"owners": [OWNER]}}, f)
    with open(os.path.join(repo, "approvals", "ledger.jsonl"), "w", encoding="utf-8") as f:
        for e in base_ledger:
            f.write(json.dumps(e) + "\n")
    _git(repo, "init", "-q")
    _git(repo, "-c", "user.email=o@x", "-c", "user.name=o", "add", "-A")
    _git(repo, "-c", "user.email=o@x", "-c", "user.name=o", "commit", "-q", "-m", "v1 base snapshot")
    base_sha = _git(repo, "rev-parse", "HEAD")
    with open(snap_p, "w", encoding="utf-8") as f:
        json.dump(cand_doc, f)
    with open(os.path.join(repo, "approvals", "ledger.jsonl"), "a", encoding="utf-8") as f:
        for e in cand_ledger:
            f.write(json.dumps(e) + "\n")
    _git(repo, "-c", "user.email=o@x", "-c", "user.name=o", "add", "-A")
    _git(repo, "-c", "user.email=o@x", "-c", "user.name=o", "commit", "-q", "-m", "v2 candidate")
    return {"repo": repo, "base": base_sha, "head": _git(repo, "rev-parse", "HEAD")}


def _v1_upgrade_cases(tmp, ce, snap_doc, digest, cases):
    """迭代17-R17-B2（eval7 F16-01）：v1→v2 升级也必须走 base ledger 精确 target_digest 绑定。

    此前 base 是 v1 时 names 一致即放行（未走 _base_snapshot_waiver）→「真实 v1 祖先 + 空心 v2 计划」
    即可绕过 snapshot-change 授权。回归必红 + 正控绑定可过 + 正常 v2 不变。
    """
    v1_doc = {"schema": ce.SNAPSHOT_SCHEMA_V1, "ci_names": list(snap_doc["ci_names"]),
              "evidence_names": list(snap_doc["evidence_names"])}
    v1_doc["sha256"] = ce._snapshot_payload_digest(v1_doc)
    hollow = {"schema": ce.SNAPSHOT_SCHEMA, "ci_names": list(snap_doc["ci_names"]),
              "evidence_names": list(snap_doc["evidence_names"]),
              "ci_plan": [{"commands": [["true"]], "files": {}}]}
    hdig = ce._snapshot_payload_digest(hollow)
    hollow["sha256"] = hdig

    # 1) 真实 v1 base + 空心 v2 候选 + base ledger 无 snapshot-change 批准 → 拒（旧代码会放行）
    r1 = _make_v1_repo(tmp + "/v1a", v1_doc, hollow, base_ledger=[])
    _set_anchor(r1["base"])
    prob, note = ce.base_snapshot_problem(root=r1["repo"], cand_digest=hdig)
    _rec(cases, "t16b1_v1_upgrade_no_waiver_rejected",
         bool(prob) and note == "" and "v1→v2" in prob, prob[:140])

    # 2) v1 base + 空白 target_digest 的旧 blanket 条目 → 拒
    r2 = _make_v1_repo(tmp + "/v1b", v1_doc, hollow, base_ledger=[_entry()])
    _set_anchor(r2["base"])
    prob, _ = ce.base_snapshot_problem(root=r2["repo"], cand_digest=hdig)
    _rec(cases, "t16b1_v1_upgrade_blanket_waiver_rejected", bool(prob), prob[:140])

    # 3) v1 base + 错 target_digest → 拒
    r3 = _make_v1_repo(tmp + "/v1c", v1_doc, hollow,
                       base_ledger=[_entry(id="R17-snap-wrong", target_digest="0" * 64)])
    _set_anchor(r3["base"])
    prob, _ = ce.base_snapshot_problem(root=r3["repo"], cand_digest=hdig)
    _rec(cases, "t16b1_v1_upgrade_wrong_digest_rejected", bool(prob), prob[:140])

    # 4) 候选 ledger 自批（base ledger 空，候选追加精确绑定）→ 拒
    r4 = _make_v1_repo(tmp + "/v1d", v1_doc, hollow, base_ledger=[],
                       cand_ledger=[_entry(id="R17-self", target_digest=hdig)])
    _set_anchor(r4["base"])
    prob, _ = ce.base_snapshot_problem(root=r4["repo"], cand_digest=hdig)
    _rec(cases, "t16b1_v1_upgrade_candidate_self_approval_rejected", bool(prob), prob[:140])

    # 5) 正控：base ledger 精确绑定空心 v2 digest → 放行（note 标明 waiver id）
    r5 = _make_v1_repo(tmp + "/v1e", v1_doc, hollow,
                       base_ledger=[_entry(id="R17-snap-ok", target_digest=hdig)])
    _set_anchor(r5["base"])
    prob, note = ce.base_snapshot_problem(root=r5["repo"], cand_digest=hdig)
    _rec(cases, "t16b1_v1_upgrade_bound_digest_allowed",
         prob == "" and "v1-upgrade-compat:snapshot-change-approved:R17-snap-ok" in note,
         "prob=%s note=%s" % (prob[:60], note))

    # 6) v1 base + 候选 names 改 → 仍拒（既有约束不放松）
    other_doc = dict(hollow)
    other_doc["ci_names"] = list(snap_doc["ci_names"]) + ["__b2_extra__"]
    other_doc["sha256"] = ce._snapshot_payload_digest(other_doc)
    r6 = _make_v1_repo(tmp + "/v1f", v1_doc, other_doc,
                       base_ledger=[_entry(id="R17-snap-names", target_digest=other_doc["sha256"])])
    _set_anchor(r6["base"])
    prob, _ = ce.base_snapshot_problem(root=r6["repo"], cand_digest=other_doc["sha256"])
    _rec(cases, "t16b1_v1_upgrade_names_change_still_rejected",
         bool(prob) and "names 与 base 不一致" in prob, prob[:140])

    # 7) 正常 v2 不变：v2 base + 同 digest 候选（无 ledger）→ 仍放行，不带 v1-upgrade 标记
    r7 = _make_repo(tmp + "/v2ok", snap_doc, [])
    _set_anchor(r7["base"])
    prob, note = ce.base_snapshot_problem(root=r7["repo"], cand_digest=digest)
    _rec(cases, "t16b1_normal_v2_unchanged_allowed",
         prob == "" and "v1-upgrade-compat" not in note, "prob=%s note=%s" % (prob[:60], note))


def main():
    if not os.path.isfile(SNAP_FILE):
        print("UNVERIFIED(fixture-missing): tools/gate/expected_ci_snapshot.json 不在")
        return 0
    ce = _load_cc()
    snap_doc = json.load(open(SNAP_FILE, encoding="utf-8"))
    digest, forged, other = _snapshot_digests(ce, snap_doc)
    cases = []
    tmp = tempfile.mkdtemp(prefix="t16b1_")
    saved_anchor = os.environ.get("GATE_ANCHOR_SHA")
    saved_event = os.environ.get("GITHUB_EVENT_PATH")
    try:
        r = _reject_cases(tmp, ce, snap_doc, digest, forged, other, cases)
        _allow_cases(tmp, ce, snap_doc, digest, forged, r, cases)
        _local_dev_cases(ce, snap_doc, digest, r, cases)
        _trusted_cases(ce, snap_doc, digest, r, cases)
        _v1_upgrade_cases(tmp, ce, snap_doc, digest, cases)
    except Exception as exc:  # noqa: BLE001  # reason: 夹具异常记为 FAIL 而不是静默通过
        _rec(cases, "t16b1_fixture_exception", False, repr(exc))
    finally:
        _clear_env()
        if saved_anchor is not None:
            os.environ["GATE_ANCHOR_SHA"] = saved_anchor
        if saved_event is not None:
            os.environ["GITHUB_EVENT_PATH"] = saved_event
        shutil.rmtree(tmp, ignore_errors=True)

    failed = [c for c in cases if not c[1]]
    for n, ok, det in cases:
        print("CASE %-48s %s %s" % (n, "PASS" if ok else "FAIL", det))
    print("T16B1_BASE_SNAPSHOT_SELFTEST total=%d pass=%d fail=%d"
          % (len(cases), len(cases) - len(failed), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
