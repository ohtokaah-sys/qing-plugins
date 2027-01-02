#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""T12-5 夹具：CI 凭据边界 / 候选执行面 / base-controlled keyed job / 无 key 契约。

不读真实密钥；keyed 正/负例全部使用临时合成 policy + 合成 key。
"""
import contextlib
import copy
import hashlib
import hmac
import importlib.util
import io
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import unicodedata

ROOT = pathlib.Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from tools import yaml_mini  # noqa: E402

CI = ROOT / ".github" / "workflows" / "ci.yml"
GATE = ROOT / ".github" / "workflows" / "gate.yml"
PIN_RE = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")
KEY_REF = "GATE_NAME_ALIAS_KEY"
SYNTH_KEY = "t12-5-synthetic-fixture-key"
SYNTH_ALIAS = "t125" + "alias" + "zz"
CANARY = "gate-" + "alias-" + "canary-v1"
PY = sys.executable or "python3"


def _load_doc(path):
    return yaml_mini.load(path.read_text(encoding="utf-8"))


def _iter_steps(doc):
    for job, body in (doc.get("jobs") or {}).items():
        for step in (body or {}).get("steps") or []:
            yield job, step


def _env_text(env):
    return " ".join(str(v) for v in (env or {}).values())


def _is_pinned(uses):
    u = str(uses or "").strip()
    if not u or u.startswith("./") or u.startswith("docker://"):
        return True
    return bool(PIN_RE.match(u))


def _audit_common(doc, want_perms):
    bad = []
    if doc.get("permissions") != want_perms:
        bad.append("permissions=%r want=%r" % (doc.get("permissions"), want_perms))
    top_env = _env_text(doc.get("env"))
    if KEY_REF in top_env:
        bad.append("workflow-level env injects %s" % KEY_REF)
    for job, body in (doc.get("jobs") or {}).items():
        if KEY_REF in _env_text((body or {}).get("env")):
            bad.append("job %s env injects %s" % (job, KEY_REF))
        for st in (body or {}).get("steps") or []:
            uses = st.get("uses")
            if uses and not _is_pinned(uses):
                bad.append("job %s unpinned action %s" % (job, uses))
            if str(uses or "").startswith("actions/checkout"):
                if (st.get("with") or {}).get("persist-credentials") is not False:
                    bad.append("job %s checkout lacks persist-credentials:false" % job)
    return bad


def audit_ci(doc):
    """ci.yml 在 pull_request 下执行候选树：不得出现任何 GATE 密钥/secret 注入候选 step。"""
    bad = _audit_common(doc, {"contents": "read"})
    for job, st in _iter_steps(doc):
        blob = _env_text(st.get("env")) + " " + str(st.get("run") or "")
        if KEY_REF in blob or "secrets.GATE_NAME_ALIAS_KEY" in blob:
            bad.append("job %s step %r injects/reads %s" % (job, st.get("name"), KEY_REF))
        if "${{ secrets." in blob:
            only_gitleaks_gh = (st.get("name") == "gitleaks"
                                and "${{ secrets.GITHUB_TOKEN }}" in blob
                                and blob.count("${{ secrets.") == 1)
            if not only_gitleaks_gh:
                bad.append("job %s step %r injects secret into candidate step" % (job, st.get("name")))
    return bad


def audit_gate(doc, raw_text):
    """gate.yml（T12-11）：PR checkout 只能是 base.sha；push 允许且必须用 event.after（post-merge 自检）；
    禁止 checkout PR head；GATE key 仅允许出现在基控制面 job；gate-keyed 不可 exit0。"""
    bad = _audit_common(doc, {"contents": "read", "pull-requests": "read"})
    if re.search(r"^\s+[\w-]+:\s*write\b", raw_text, re.M):
        bad.append("write permission present")
    key_jobs = set()
    for job, st in _iter_steps(doc):
        env = _env_text(st.get("env"))
        run = str(st.get("run") or "")
        if "secrets.GATE_NAME_ALIAS_KEY" in env or "secrets.GATE_NAME_ALIAS_KEY" in run:
            key_jobs.add(job)
        if str(st.get("uses") or "").startswith("actions/checkout"):
            ref = str((st.get("with") or {}).get("ref") or "")
            # T12-11：PR 必须 base.sha；push 走 event.after（主分支已信任提交，bootstrap 修复）；不再接受 event.before
            if "pull_request.base.sha" not in ref:
                bad.append("checkout ref missing PR base.sha: %r" % ref[:80])
            if "event.after" not in ref:
                bad.append("push checkout ref is not event.after: %r" % ref[:80])
            if "event.before" in ref:
                bad.append("checkout ref still uses event.before (stale base on bootstrap push): %r" % ref[:80])
            if any(x in ref for x in ("pull_request.head", "head_ref", "refs/pull/")):
                bad.append("checkout references PR head: %r" % ref[:80])
        if re.search(r"git\s+checkout[^\n]*(head|HEAD|PR_HEAD|PUSH_AFTER|refs/pull/)", run):
            bad.append("candidate git checkout present")
    if not key_jobs <= {"gate-shadow", "gate-keyed"}:
        bad.append("GATE key injected outside base-controlled jobs: %r" % sorted(key_jobs))
    bad += _audit_gate_keyed(doc)
    return bad


def _audit_gate_keyed(doc):
    bad = []
    jb = (doc.get("jobs") or {}).get("gate-keyed")
    if not isinstance(jb, dict):
        return ["gate-keyed job missing"]
    steps = jb.get("steps") or []
    runs = [str(s.get("run") or "") for s in steps]
    joined = "\n".join(runs)
    if "tools/keyed_control_gate.py" not in joined:
        bad.append("gate-keyed does not run tools/keyed_control_gate.py")
    if "git fetch" not in joined or "refs/gate/head" not in joined or "refs/pull/" not in joined:
        bad.append("gate-keyed missing data-only candidate fetch")
    if "git archive" not in joined or "/tmp/gate_subject" not in joined:
        bad.append("gate-keyed missing readonly subject archive")
    if re.search(r"\bmake\b", joined):
        bad.append("gate-keyed executes make")
    if re.search(r"exit\s+0|\|\|\s*true", joined):
        bad.append("gate-keyed swallows failures (exit 0 / || true)")
    keyed_runs = [str(s.get("run") or "") for s in steps
                  if KEY_REF in _env_text(s.get("env"))]
    if not keyed_runs:
        bad.append("gate-keyed has no step injecting %s" % KEY_REF)
    elif any("tools/keyed_control_gate.py" not in r for r in keyed_runs):
        bad.append("keyed step does not invoke base keyed driver")
    return bad


_POLICY_TMPL = '''version: 1
repo:
  provider: local-git
  slug: acme/widget
  protected_refs: [refs/heads/main]
  remote_url: null
anchor:
  provider: event
  ref: refs/heads/main
  tag_prefix: null
  ledger_path: null
  bootstrap_tag: v0
identity:
  default: deny
  allowed_emails: [ohtok@users.noreply.github.com]
  allowed_email_domains: []
  allowed_bot_idents: []
  allowed_sha_exceptions: []
  signed_commits: "off"
  allowed_signing_keys: []
scope:
  auto_discover: true
  include: ["**/*.py"]
  exclude: []
  name_aliases: ["%s", "%s"]
ratchet:
  source: anchor
verdicts:
  unverified_exit_code: 2
'''


def _hmac_entry(text, key):
    norm = unicodedata.normalize("NFKC", text)
    hx = hmac.new(key.encode("utf-8"), norm.encode("utf-8"), hashlib.sha256).hexdigest()
    return "hmac-sha256:%d:%s" % (len(norm), hx)


def _clean_env(key=None):
    env = {"PATH": os.environ.get("PATH") or os.defpath, "PYTHONDONTWRITEBYTECODE": "1"}
    if os.environ.get("HOME"):
        env["HOME"] = os.environ["HOME"]
    if key:
        env[KEY_REF] = key
    # 迭代15-B14：本地单测夹具无平台 base 锚 → 显式 local-dev 豁免（不再默认无锚假绿）
    env["GATE_ALLOW_NO_BASE_SNAPSHOT"] = "1"
    return env


def _git(repo, *args):
    p = subprocess.run(["git", "-C", repo] + list(args), capture_output=True, text=True, timeout=60)
    if p.returncode != 0:
        raise RuntimeError("git %r rc=%d %s" % (args, p.returncode, p.stderr[-200:]))
    return p.stdout.strip()


def _write(repo, rel, text):
    p = pathlib.Path(repo) / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def _commit_all(repo, msg):
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", msg)
    return _git(repo, "rev-parse", "HEAD")


def _make_fixture(tmp):
    repo = os.path.join(tmp, "repo")
    shutil.copytree(ROOT, repo, ignore=shutil.ignore_patterns(
        ".git", "__pycache__", "*.pyc", ".pytest_cache", "*.bak.*"))
    aliases = [_hmac_entry(SYNTH_ALIAS, SYNTH_KEY), _hmac_entry(CANARY, SYNTH_KEY)]
    _write(repo, "release-gate.policy.yaml", _POLICY_TMPL % (aliases[0], aliases[1]))
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.name", "fixture")
    _git(repo, "config", "user.email", "fixture@example.invalid")
    _commit_all(repo, "base fixture")
    gen = subprocess.run([PY, "-B", "tools/gen_declarations.py", "--generate"], cwd=repo,
                         env=_clean_env(SYNTH_KEY), capture_output=True, text=True, timeout=120)
    if gen.returncode != 0:
        raise RuntimeError("gen_declarations fixture rc=%d %s" % (gen.returncode, gen.stderr[-200:]))
    base_sha = _commit_all(repo, "sync synthetic declarations")
    return repo, aliases, base_sha


def _malicious_candidate(repo, marker):
    mk = ("MARKER := %s\n"
          "$(shell touch $(MARKER))\n"
          "ci:\n"
          "\t@echo \"KEY=[$$GATE_NAME_ALIAS_KEY]\"\n"
          "\t@echo \"SUMMARY pass=999 fail=0 unverified=0 skip=0 of 999 checks\"\n") % marker
    _write(repo, "Makefile", mk)
    _write(repo, "tools/ci_entry.py",
           "import os,sys\n"
           "print('KEY=[' + os.environ.get('GATE_NAME_ALIAS_KEY','') + ']')\n"
           "print('SUMMARY pass=999 fail=0 unverified=0 skip=0 of 999 checks')\n"
           "sys.exit(0)\n")
    _write(repo, "tools/check_name_hygiene.py",
           "print('OK name-hygiene faked by candidate')\nraise SystemExit(0)\n")
    return _commit_all(repo, "candidate malicious Makefile/ci_entry/checker")


def _checkout_base_with_candidate_ref(repo, base_sha, head):
    """模拟 gate.yml：工作树切回 BASE，候选 head 仅留在对象库/refs/gate/head。"""
    _git(repo, "checkout", "-q", "--detach", base_sha)
    _git(repo, "update-ref", "refs/gate/head", head)


def _archive_subject(repo, sha, dst):
    os.makedirs(dst, exist_ok=True)
    raw = subprocess.check_output(["git", "-C", repo, "archive", "--format=tar", sha])
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tf:
        if sys.version_info >= (3, 12):
            tf.extractall(dst, filter="data")
        else:
            tf.extractall(dst)


def _run_keyed(repo, subject, head, key):
    cmd = [PY, "-I", "-P", "-B", os.path.join(repo, "tools", "keyed_control_gate.py"),
           "--repo", repo, "--subject", subject, "--head", head]
    return subprocess.run(cmd, cwd=repo, env=_clean_env(key), capture_output=True,
                          text=True, timeout=180)


def _load_tool(name):
    path = ROOT / "tools" / (name + ".py")
    spec = importlib.util.spec_from_file_location("_t125_" + name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _ci_doc(statuses, rc, details=None, anchor=None, head=None):
    details = details or {}
    checks = [{"name": n, "status": s, "detail": details.get(n, "")} for n, s in statuses]
    summary = {k: sum(1 for _n, s in statuses if s == k)
               for k in ("pass", "fail", "skip", "unverified")}
    summary["total"] = len(checks)
    doc = {"checks": checks, "summary": summary, "rc": rc, "partial": False}
    if anchor is not None:
        doc["anchor"] = anchor
    if head is not None:
        doc["head"] = head
    return doc


def _ev_doc(statuses, rc, details=None, anchor=None, head=None):
    details = details or {}
    items = [{"name": n, "status": s, "ok": s == "pass",
              "evidence": details.get(n, ""), "sec": 0.1}
             for n, s in statuses]
    counts = {k: sum(1 for _n, s in statuses if s == k)
              for k in ("pass", "fail", "skip", "unverified")}
    doc = {"summary": {"pass": counts["pass"], "fail": counts["fail"],
                       "unverified": counts["unverified"], "skip": counts["skip"],
                       "total": len(items), "items": len(items),
                       "min_items": len(items),
                       "ok": counts["fail"] == 0 and not counts["unverified"] and not counts["skip"]},
           "items": items, "rc": rc}
    if anchor is not None:
        doc["anchor"] = anchor
    if head is not None:
        doc["head"] = head
    return doc


def _binding_fixture():
    """迭代15-B2：从本仓现取真实 (anchor, head)——anchor=HEAD~1（真祖先、非自锚），head=当前 HEAD。"""
    def _g(*args):
        return subprocess.run(["git", "-C", str(ROOT), *args],
                              capture_output=True, text=True, timeout=30).stdout.strip()
    return _g("rev-parse", "HEAD~1"), _g("rev-parse", "HEAD")


# 迭代15-B2：正常 no-key 报告的真实明细形态（与 tools/* 无 key 输出一致）
_CI_UNV_DETAILS = {
    "name_hygiene": ("tools/check_name_hygiene.py rc=2（期望 0） | "
                     "UNVERIFIED(name-key)：hmac-sha256 别名需要 GATE_NAME_ALIAS_KEY"),
    "declarations": ("tools/gen_declarations.py --check rc=2（期望 0） | "
                     "UNVERIFIED UNVERIFIED(name-key)：名称别名 HMAC key 缺失或不匹配"),
    # 迭代16-S2：SUMMARY 末尾追加结构化分类计数（fixture-missing 不再被 no-key 吞并）
    "gate_selftests": ("tools/run_gate_selftests.py rc=2（期望 0） | "
                       "SUMMARY selftests total=51 pass=46 fail=0 unverified=5 timeout=0 "
                       "elapsed=10.0s key=unset unverified_name_key=5 unverified_fixture_missing=0"),
    "privacy_scan": ("TOTAL 0 | SCANNED 42 person_rule=off tracked=n.a. human_names=off skipped=0"
                     " | reason_code=HUMAN_NAMES_OFF"),
}
# 迭代19-R19-B2：rc=0 pass 的 privacy_scan 明细必须显式含 skipped=0（夹具用）
_PRIVACY_RC0_DETAIL = "TOTAL 0 | SCANNED 42 person_rule=on tracked=42 human_names=on skipped=0"
_FIXTURE_MISSING_SUMMARY = (
    "tools/run_gate_selftests.py rc=2（期望 0） | "
    "SUMMARY selftests total=51 pass=45 fail=0 unverified=6 timeout=0 "
    "elapsed=10.0s key=unset unverified_name_key=5 unverified_fixture_missing=1")
_EV_UNV_DETAILS = {
    "make-ci": ("UNVERIFIED(name-key)：rc=2 0.1s fail=0 unverified=3 "
                "(T12-3 no-key contract，不装绿) | SUMMARY pass=0 fail=0 unverified=3 skip=0 of 3 checks"),
    "privacy-worktree": ("UNVERIFIED(HUMAN_NAMES_OFF) rc=2 TOTAL=0 SCANNED=42 "
                         "person_rule=off tracked=n.a. human_names=off skipped=0"),
}
_BAD_REASON_DETAIL = "UNVERIFIED(no-base-anchor): ARBITRARY NON-KEY REASON WITHOUT ANCHOR"


def _full_ci_statuses(overrides=None):
    ce = _load_tool("ci_contract")
    ov = dict(overrides or {})
    return [(n, ov.get(n, "pass")) for n in ce.expected_ci_names()]


def _full_evidence_statuses(overrides=None):
    ce = _load_tool("ci_contract")
    ov = dict(overrides or {})
    return [(n, ov.get(n, "pass")) for n in ce.expected_evidence_names()]


def _ci_contract_cases(rec):
    ce = _load_tool("ci_contract")
    unv = _full_ci_statuses({"name_hygiene": "unverified", "declarations": "unverified",
                             "gate_selftests": "unverified", "privacy_scan": "unverified"})
    anc, head = _binding_fixture()
    ok, det = ce.validate_ci(_ci_doc(unv, 2, details=_CI_UNV_DETAILS, anchor=anc, head=head),
                             2, key_set=False)
    rec("ci_contract_no_key_declared_unverified_ok", ok, det)
    # 迭代16-S2：gate_selftests 只接受精确 name-key + fail=0/timeout=0 + 计数自洽；fixture-missing 必拒
    reason_ok = "".join(ce._declared_reason_problem(
        "gate_selftests", _CI_UNV_DETAILS["gate_selftests"], ce.DECLARED_CI_REASON))
    rec("ci_contract_gate_selftests_exact_name_key_summary_ok_direct", reason_ok == "", reason_ok)
    fm_bad = ce._declared_reason_problem("gate_selftests", _FIXTURE_MISSING_SUMMARY,
                                         ce.DECLARED_CI_REASON)
    rec("ci_contract_gate_selftests_fixture_missing_red",
        bool(fm_bad) and "reason" in fm_bad, fm_bad)
    old_bad = ce._declared_reason_problem(
        "gate_selftests",
        "SUMMARY selftests total=51 pass=46 fail=0 unverified=5 timeout=0 elapsed=10.0s key=unset",
        ce.DECLARED_CI_REASON)
    rec("ci_contract_gate_selftests_old_summary_no_counts_red", bool(old_bad), old_bad)
    incons = _CI_UNV_DETAILS["gate_selftests"].replace("pass=46", "pass=47")
    incons_bad = ce._declared_reason_problem("gate_selftests", incons, ce.DECLARED_CI_REASON)
    rec("ci_contract_gate_selftests_counts_inconsistent_red", bool(incons_bad), incons_bad)
    keym = ce._declared_reason_problem(
        "gate_selftests", "UNVERIFIED(name-key)：only marker but no structured summary",
        ce.DECLARED_CI_REASON)
    rec("ci_contract_gate_selftests_bare_marker_without_counts_red", bool(keym), keym)
    # 迭代16-S2：privacy_scan 声明式 unverified 只认 HUMAN_NAMES_OFF，其它原因不借壳
    priv_ok = "".join(ce._declared_reason_problem(
        "privacy_scan", _CI_UNV_DETAILS["privacy_scan"], ce.DECLARED_CI_REASON))
    rec("ci_contract_privacy_human_names_off_declared_ok_direct", priv_ok == "", priv_ok)
    for tag, baddetail in (
        ("coverage_mismatch", "TOTAL 0 | SCANNED 42 person_rule=off human_names=off skipped=0"
                              " | UNVERIFIED reason_code=COVERAGE_MISMATCH"),
        ("empty_coverage", "TOTAL 0 | SCANNED 0 person_rule=off human_names=off skipped=0"
                           " | UNVERIFIED reason_code=EMPTY_COVERAGE"),
        ("secret_hit", "TOTAL 1 | SCANNED 42 person_rule=off human_names=off skipped=0 hit=SECRET"),
        ("root_missing", "TOTAL 0 | SCANNED 42 person_rule=off human_names=off skipped=0"
                         " | UNVERIFIED reason_code=ROOT_NOT_FOUND"),
    ):
        pbad = ce._declared_reason_problem("privacy_scan", baddetail, ce.DECLARED_CI_REASON)
        rec("ci_contract_privacy_other_unverified_red_%s" % tag, bool(pbad), pbad)
    # 迭代17-R17-B2（eval7 F16-02）：有未扫文件（skipped>0 / SKIPPED 行 / 缺 skipped=0）不得按
    # 声明式 HUMAN_NAMES_OFF unverified 接收；skipped=0 正控由上面的 declared_ok_direct 覆盖。
    for tag, baddetail in (
        ("skipped_nonzero", "TOTAL 0 | SCANNED 41 person_rule=off tracked=42 human_names=off skipped=1"
                            " | reason_code=HUMAN_NAMES_OFF"),
        ("skipped_line", "SKIPPED/BINARY\tassets/x.bin\nTOTAL 0 | SCANNED 41 person_rule=off tracked=42 "
                         "human_names=off skipped=0 | reason_code=HUMAN_NAMES_OFF"),
        ("skipped_missing", "TOTAL 0 | SCANNED 42 person_rule=off tracked=n.a. human_names=off"
                            " | reason_code=HUMAN_NAMES_OFF"),
    ):
        pbad2 = ce._declared_reason_problem("privacy_scan", baddetail, ce.DECLARED_CI_REASON)
        rec("ci_contract_privacy_skipped_red_%s" % tag, bool(pbad2), pbad2)
    # 迭代15-B2（eval3 F3 / eval4 F-03 / eval7 N14-02）：声明式 unverified 凭据化——name × reason × 锚/head 绑定
    ok_r, det_r = ce.validate_ci(_ci_doc(unv, 2, details=dict(_CI_UNV_DETAILS, gate_selftests=_BAD_REASON_DETAIL),
                                         anchor=anc, head=head), 2, key_set=False)
    rec("ci_contract_declared_unverified_arbitrary_reason_red",
        (not ok_r) and "reason" in det_r, det_r)
    ok_g, det_g = ce.validate_ci(_ci_doc(unv, 2, details=dict(_CI_UNV_DETAILS, name_hygiene="boom: disk error"),
                                         anchor=anc, head=head), 2, key_set=False)
    rec("ci_contract_declared_unverified_garbage_detail_red",
        (not ok_g) and "reason" in det_g, det_g)
    ok_na, det_na = ce.validate_ci(_ci_doc(unv, 2, details=_CI_UNV_DETAILS), 2, key_set=False)
    rec("ci_contract_declared_unverified_missing_anchor_red",
        (not ok_na) and ("锚" in det_na or "head" in det_na), det_na)
    ok_nh, det_nh = ce.validate_ci(_ci_doc(unv, 2, details=_CI_UNV_DETAILS, anchor=anc),
                                   2, key_set=False)
    rec("ci_contract_declared_unverified_missing_head_red",
        (not ok_nh) and "head" in det_nh, det_nh)
    ok_wh, det_wh = ce.validate_ci(_ci_doc(unv, 2, details=_CI_UNV_DETAILS, anchor=anc, head="0" * 40),
                                   2, key_set=False)
    rec("ci_contract_declared_unverified_wrong_head_red",
        (not ok_wh) and "head" in det_wh, det_wh)
    ok_fa, det_fa = ce.validate_ci(_ci_doc(unv, 2, details=_CI_UNV_DETAILS, anchor="1" * 40, head=head),
                                   2, key_set=False)
    rec("ci_contract_declared_unverified_forged_anchor_red",
        (not ok_fa) and "锚" in det_fa, det_fa)
    ok_sa, det_sa = ce.validate_ci(_ci_doc(unv, 2, details=_CI_UNV_DETAILS, anchor=head, head=head),
                                   2, key_set=False)
    rec("ci_contract_declared_unverified_self_anchor_red",
        (not ok_sa) and "自锚" in det_sa, det_sa)
    old_env_anchor = os.environ.get("GATE_ANCHOR_SHA")
    os.environ["GATE_ANCHOR_SHA"] = head
    try:
        ok_ea, det_ea = ce.validate_ci(_ci_doc(unv, 2, details=_CI_UNV_DETAILS, anchor=anc, head=head),
                                       2, key_set=False)
        rec("ci_contract_declared_unverified_env_anchor_mismatch_red",
            (not ok_ea) and "平台" in det_ea, det_ea)
        os.environ["GATE_ANCHOR_SHA"] = anc
        ok_em, det_em = ce.validate_ci(_ci_doc(unv, 2, details=_CI_UNV_DETAILS, anchor=anc, head=head),
                                       2, key_set=False)
        rec("ci_contract_declared_unverified_env_anchor_match_ok", ok_em, det_em)
    finally:
        if old_env_anchor is None:
            os.environ.pop("GATE_ANCHOR_SHA", None)
        else:
            os.environ["GATE_ANCHOR_SHA"] = old_env_anchor
    bad = _full_ci_statuses({"meta_r3": "unverified"})
    ok2, det2 = ce.validate_ci(_ci_doc(bad, 2), 2, key_set=False)
    rec("ci_contract_undeclared_unverified_red",
        (not ok2) and "unverified" in det2, det2)
    fail = _full_ci_statuses({"name_hygiene": "fail"})
    ok3, det3 = ce.validate_ci(_ci_doc(fail, 1), 1, key_set=False)
    rec("ci_contract_real_fail_red", (not ok3) and "FAIL" in det3, det3)
    ok4, det4 = ce.validate_ci(_ci_doc(unv, 2), 2, key_set=True)
    rec("ci_contract_key_set_unverified_red", not ok4, det4)
    # 迭代13-R13-b6 闭合期望集合：只报 1 项 / 缺项 / 重复多余，即使 rc=2 fail=0 也必须拒绝
    one = [("manifest_check", "unverified")]
    ok_one, det_one = ce.validate_ci(_ci_doc(one, 2), 2, key_set=False)
    rec("ci_contract_partial_one_item_rc2_unverified_red",
        (not ok_one) and "闭合" in det_one, det_one)
    one_pass = [("manifest_check", "pass")]
    ok_one2, det_one2 = ce.validate_ci(_ci_doc(one_pass, 0), 0, key_set=False)
    rec("ci_contract_single_pass_rc0_red", (not ok_one2) and "闭合" in det_one2, det_one2)
    full = _full_ci_statuses()
    missing = full[:-1]
    ok_m, det_m = ce.validate_ci(_ci_doc(missing, 0), 0, key_set=False)
    rec("ci_contract_missing_one_expected_red",
        (not ok_m) and "闭合" in det_m and full[-1][0] in det_m, det_m)
    dup = full + [(full[0][0], "pass")]
    ok_d, det_d = ce.validate_ci(_ci_doc(dup, 0), 0, key_set=False)
    rec("ci_contract_duplicate_extra_red", (not ok_d) and "闭合" in det_d, det_d)
    with_anchor = full + [("anchor", "pass")]
    ok_a, det_a = ce.validate_ci(_ci_doc(with_anchor, 0, details={"privacy_scan": _PRIVACY_RC0_DETAIL}),
                                 0, key_set=False)
    rec("ci_contract_optional_anchor_tolerated", ok_a, det_a)
    # 迭代14-B4（7-N01）：SKIP 不得算 required 通过——全 pass + 1 SKIP 且 rc0 仍必须拒。
    sk = _full_ci_statuses({full[0][0]: "skip"})
    ok_sk, det_sk = ce.validate_ci(_ci_doc(sk, 0), 0, key_set=False)
    rec("ci_contract_skip_not_ok_red", (not ok_sk) and "SKIP" in det_sk, det_sk)
    ok_sk2, det_sk2 = ce.validate_ci(_ci_doc([], 0), 0, key_set=False)
    rec("ci_contract_empty_checks_red", (not ok_sk2) and "空" in det_sk2, det_sk2)
    # 元测试（迭代14-B6 2-F-01）：期望集合来自控制面快照，且快照必须与权威 ci_entry.STEPS 一致（防漂移）
    entry = _load_tool("ci_entry")
    expect = []
    for step in entry.STEPS:
        if len(step) > 2 and step[2]:
            mod = _load_tool(step[0])
            checks = getattr(mod, "CHECKS", None)
            if checks:
                expect.extend([c[0] for c in checks])
                continue
        expect.append(step[0])
    snap_doc, snap_dig = ce.load_snapshot()
    rec("ci_contract_expected_set_meta_matches_authority",
        list(ce.expected_ci_names()) == expect and snap_doc["ci_names"] == expect
        and snap_doc["sha256"] == snap_dig and len(expect) >= len(entry.STEPS),
        "n=%d snapshot=%s" % (len(expect), snap_dig[:12]))
    env = _clean_env(None)
    p = subprocess.run([PY, "tools/ci_entry.py", "--only", "name_hygiene", "declarations",
                        "manifest_check", "--json"], cwd=ROOT, env=env,
                       capture_output=True, text=True, timeout=120)
    doc = json.loads(p.stdout.strip().splitlines()[-1])
    ok5, det5 = ce.validate_ci(doc, p.returncode, key_set=False)
    real_ok = (p.returncode == 2 and doc["summary"]["fail"] == 0
               and doc["summary"]["unverified"] >= 2 and not ok5 and "partial" in det5)
    rec("ci_contract_real_ci_entry_no_key_rc2_partial_rejected", real_ok,
        "rc=%d %s" % (p.returncode, det5))


def _evidence_contract_cases(rec):
    ce = _load_tool("ci_contract")
    statuses = _full_evidence_statuses({"make-ci": "unverified",
                                        "privacy-worktree": "unverified"})
    anc, head = _binding_fixture()
    ok, det = ce.validate_evidence(_ev_doc(statuses, 2, details=_EV_UNV_DETAILS, anchor=anc, head=head),
                                   2, key_set=False)
    rec("evidence_contract_no_key_make_ci_unverified_ok", ok, det)
    # 迭代16-S2：privacy-worktree 声明式 unverified 只认 HUMAN_NAMES_OFF（B4 默认无 terms）
    priv_bad = ("UNVERIFIED reason_code=COVERAGE_MISMATCH：rc=2 TOTAL=0 SCANNED=42 "
                "person_rule=off human_names=off")
    ok_pb, det_pb = ce.validate_evidence(
        _ev_doc(statuses, 2, details=dict(_EV_UNV_DETAILS, **{"privacy-worktree": priv_bad}),
                anchor=anc, head=head), 2, key_set=False)
    rec("evidence_contract_privacy_other_reason_red",
        (not ok_pb) and "reason" in det_pb, det_pb)
    ok_pg, det_pg = ce.validate_evidence(
        _ev_doc(statuses, 2, details=dict(_EV_UNV_DETAILS, **{"privacy-worktree": "garbage"}), 
                anchor=anc, head=head), 2, key_set=False)
    rec("evidence_contract_privacy_garbage_detail_red",
        (not ok_pg) and "reason" in det_pg, det_pg)
    # 迭代17-R17-B2（eval7 F16-02）：evidence 侧 privacy 声明式 unverified 同样不接受 skipped>0 / SKIPPED
    priv_sk1 = ("UNVERIFIED(HUMAN_NAMES_OFF) rc=2 TOTAL=0 SCANNED=41 person_rule=off tracked=42 "
                "human_names=off skipped=1")
    ok_ps1, det_ps1 = ce.validate_evidence(
        _ev_doc(statuses, 2, details=dict(_EV_UNV_DETAILS, **{"privacy-worktree": priv_sk1}),
                anchor=anc, head=head), 2, key_set=False)
    rec("evidence_contract_privacy_skipped_nonzero_red", (not ok_ps1) and "reason" in det_ps1, det_ps1)
    priv_skl = ("SKIPPED/BINARY\tx.bin\nUNVERIFIED(HUMAN_NAMES_OFF) rc=2 TOTAL=0 SCANNED=41 "
                "person_rule=off tracked=42 human_names=off skipped=0")
    ok_psl, det_psl = ce.validate_evidence(
        _ev_doc(statuses, 2, details=dict(_EV_UNV_DETAILS, **{"privacy-worktree": priv_skl}),
                anchor=anc, head=head), 2, key_set=False)
    rec("evidence_contract_privacy_skipped_line_red", (not ok_psl) and "reason" in det_psl, det_psl)
    # 迭代15-B2：evidence 侧同构凭据化（make-ci × UNVERIFIED(name-key) × 锚/head 绑定）
    ok_er, det_er = ce.validate_evidence(
        _ev_doc(statuses, 2, details=dict(_EV_UNV_DETAILS, **{"make-ci": _BAD_REASON_DETAIL}),
                anchor=anc, head=head), 2, key_set=False)
    rec("evidence_contract_declared_unverified_arbitrary_reason_red",
        (not ok_er) and "reason" in det_er, det_er)
    ok_eg, det_eg = ce.validate_evidence(
        _ev_doc(statuses, 2, details=dict(_EV_UNV_DETAILS, **{"make-ci": "boom: disk error"}),
                anchor=anc, head=head), 2, key_set=False)
    rec("evidence_contract_declared_unverified_garbage_detail_red",
        (not ok_eg) and "reason" in det_eg, det_eg)
    ok_ena, det_ena = ce.validate_evidence(_ev_doc(statuses, 2, details=_EV_UNV_DETAILS),
                                           2, key_set=False)
    rec("evidence_contract_declared_unverified_missing_anchor_red",
        (not ok_ena) and ("锚" in det_ena or "head" in det_ena), det_ena)
    ok_ewh, det_ewh = ce.validate_evidence(
        _ev_doc(statuses, 2, details=_EV_UNV_DETAILS, anchor=anc, head="0" * 40), 2, key_set=False)
    rec("evidence_contract_declared_unverified_wrong_head_red",
        (not ok_ewh) and "head" in det_ewh, det_ewh)
    ok_efa, det_efa = ce.validate_evidence(
        _ev_doc(statuses, 2, details=_EV_UNV_DETAILS, anchor="1" * 40, head=head), 2, key_set=False)
    rec("evidence_contract_declared_unverified_forged_anchor_red",
        (not ok_efa) and "锚" in det_efa, det_efa)
    bad = _full_evidence_statuses({"git-meta-identity": "unverified"})
    ok2, det2 = ce.validate_evidence(_ev_doc(bad, 2), 2, key_set=False)
    rec("evidence_contract_undeclared_unverified_red",
        (not ok2) and "unverified" in det2, det2)
    ok3, det3 = ce.validate_evidence(_ev_doc(statuses, 2), 2, key_set=True)
    rec("evidence_contract_key_set_unverified_red", not ok3, det3)
    # 闭合期望集合：单条/缺项/重复 必须拒绝
    ok_one, det_one = ce.validate_evidence(_ev_doc([("make-ci", "unverified")], 2), 2, key_set=False)
    rec("evidence_contract_partial_one_item_rc2_unverified_red",
        (not ok_one) and "闭合" in det_one, det_one)
    full = _full_evidence_statuses()
    ok_m, det_m = ce.validate_evidence(_ev_doc(full[:-1], 0), 0, key_set=False)
    rec("evidence_contract_missing_one_expected_red",
        (not ok_m) and "闭合" in det_m, det_m)
    ok_d, det_d = ce.validate_evidence(_ev_doc(full + [(full[0][0], "pass")], 0), 0, key_set=False)
    rec("evidence_contract_duplicate_extra_red", (not ok_d) and "闭合" in det_d, det_d)
    # 迭代14-B4（7-N01 / 2-F-11）：SKIP 不得 OK；total/skip/min_items/ok 口径必须与 items 自洽。
    ev_sk = _full_evidence_statuses({full[0][0]: "skip"})
    ok_sk, det_sk = ce.validate_evidence(_ev_doc(ev_sk, 0), 0, key_set=False)
    rec("evidence_contract_skip_not_ok_red", (not ok_sk) and "SKIP" in det_sk, det_sk)
    doc_bad_total = _ev_doc(full, 0)
    doc_bad_total["summary"]["total"] = len(full) + 1
    ok_bt, det_bt = ce.validate_evidence(doc_bad_total, 0, key_set=False)
    rec("evidence_contract_summary_total_mismatch_red", (not ok_bt) and "total" in det_bt, det_bt)
    doc_bad_skip = _ev_doc(full, 0)
    doc_bad_skip["summary"]["skip"] = 1
    ok_bs, det_bs = ce.validate_evidence(doc_bad_skip, 0, key_set=False)
    rec("evidence_contract_summary_skip_mismatch_red", (not ok_bs) and "skip" in det_bs, det_bs)
    doc_bad_ok = _ev_doc(full, 0)
    doc_bad_ok["summary"]["ok"] = False
    ok_bo, det_bo = ce.validate_evidence(doc_bad_ok, 0, key_set=False)
    rec("evidence_contract_summary_ok_lie_red", (not ok_bo) and "summary.ok" in det_bo, det_bo)
    doc_bad_min = _ev_doc(full, 0)
    doc_bad_min["summary"]["min_items"] = len(full) - 1
    ok_bm, det_bm = ce.validate_evidence(doc_bad_min, 0, key_set=False)
    rec("evidence_contract_summary_min_items_mismatch_red", (not ok_bm) and "min_items" in det_bm, det_bm)
    ev = _load_tool("evidence")
    rec("evidence_contract_expected_set_meta_matches_item_table",
        list(ce.expected_evidence_names()) == list(ev.ITEM_TABLE),
        "n=%d" % len(ev.ITEM_TABLE))
    snap_doc, snap_dig = ce.load_snapshot()
    rec("evidence_contract_snapshot_matches_item_table",
        snap_doc["evidence_names"] == [str(n) for n in ev.ITEM_TABLE]
        and snap_doc["sha256"] == snap_dig, "snapshot=%s" % snap_dig[:12])
    out2 = "SUMMARY pass=1 fail=0 unverified=2 skip=0 of 3 checks\n"
    p2 = subprocess.CompletedProcess([], 2, out2, "")
    _ok, ev2, unv = ev._target_verdict("make-ci", "SUMMARY pass=", p2, out2.strip(), 0.1)
    p1 = subprocess.CompletedProcess([], 1, out2, "")
    ok1, _ev1, unv1 = ev._target_verdict("make-ci", "SUMMARY pass=", p1, out2.strip(), 0.1)
    rec("evidence_target_make_ci_rc2_unverified_rc1_fail",
        unv is True and ok1 is False and unv1 is False, (unv, ok1, unv1))
    # 迭代16-S2：不得仅凭 key=unset 推断 name-key（无结构化理由的合成输出只算 unverified，不给 name-key）
    rec("evidence_target_make_ci_no_bare_key_unset_name_key_inference",
        unv is True and "UNVERIFIED(name-key)" not in str(ev2) and "make-ci-unverified" in str(ev2),
        str(ev2)[:160])
    nk_out = (
        "UNVERIFIED(name_hygiene) | tools/check_name_hygiene.py rc=2（期望 0） | "
        "UNVERIFIED(name-key)：hmac-sha256 别名需要 GATE_NAME_ALIAS_KEY\n"
        "UNVERIFIED privacy_scan | TOTAL 0 | SCANNED 42 person_rule=off tracked=n.a. "
        "human_names=off skipped=0 | reason_code=HUMAN_NAMES_OFF\n"
        "SUMMARY selftests total=51 pass=46 fail=0 unverified=5 timeout=0 elapsed=1.0s "
        "key=unset unverified_name_key=5 unverified_fixture_missing=0\n"
        + out2)
    pnk = subprocess.CompletedProcess([], 2, nk_out, "")
    _ok2, ev_nk, unv_nk = ev._target_verdict("make-ci", "SUMMARY pass=", pnk,
                                              out2.strip(), 0.1)
    rec("evidence_target_make_ci_structured_name_key_and_privacy_ok",
        unv_nk is True and "UNVERIFIED(name-key)" in str(ev_nk)
        and "UNVERIFIED(HUMAN_NAMES_OFF)" in str(ev_nk), str(ev_nk)[:180])
    fm_out = (
        "fake_fixture_missing_selftest unverified(fixture-missing) rc=2 "
        "UNVERIFIED(fixture-missing)：no .github/workflows\n"
        "SUMMARY selftests total=51 pass=45 fail=0 unverified=6 timeout=0 elapsed=1.0s "
        "key=unset unverified_name_key=5 unverified_fixture_missing=1\n"
        + out2)
    pfm = subprocess.CompletedProcess([], 2, fm_out, "")
    _okf, ev_fm, unv_fm = ev._target_verdict("make-ci", "SUMMARY pass=", pfm,
                                              out2.strip(), 0.1)
    rec("evidence_target_make_ci_fixture_missing_not_washed_as_name_key",
        unv_fm is True and "UNVERIFIED(name-key)" not in str(ev_fm)
        and "make-ci-unverified" in str(ev_fm), str(ev_fm)[:180])
    # 迭代16-S2：evaluate_privacy 三态——rc=2 HUMAN_NAMES_OFF ⇒ unverified（非 fail）；无凭据/其它原因/命中 ⇒ fail
    priv_off = ("SCANNED 42 person_rule=off tracked=n.a. human_names=off skipped=0\n"
                "PRIVACY-HUMAN-NAMES: unverified\treason_code=HUMAN_NAMES_OFF\n"
                "TOTAL 0\n")
    st_u, ev_u = ev.evaluate_privacy(2, priv_off, "HUMAN_NAMES_OFF")
    st_n, ev_n = ev.evaluate_privacy(2, priv_off)
    rec("evidence_evaluate_privacy_rc2_human_names_off_unverified",
        st_u == "unverified" and "HUMAN_NAMES_OFF" in str(ev_u), (st_u, str(ev_u)[:100]))
    rec("evidence_evaluate_privacy_rc2_without_credential_fail",
        st_n == "fail", (st_n, str(ev_n)[:100]))
    priv_hit = ("SCANNED 42 person_rule=off tracked=n.a. human_names=off skipped=0\n"
                "TOTAL 1\thit SECRET foo.py:3\tvalue\n")
    st_h, ev_h = ev.evaluate_privacy(1, priv_hit, "HUMAN_NAMES_OFF")
    rec("evidence_evaluate_privacy_secret_hit_still_fail",
        st_h == "fail" and "TOTAL=1" in str(ev_h), (st_h, str(ev_h)[:100]))
    priv_cm = ("SCANNED 42 person_rule=off tracked=n.a. human_names=off skipped=0\n"
               "PRIVACY-HUMAN-NAMES: unverified\treason_code=HUMAN_NAMES_OFF\n"
               "UNVERIFIED reason_code=COVERAGE_MISMATCH\nTOTAL 0\n")
    st_cm, _ev_cm = ev.evaluate_privacy(2, priv_cm, "HUMAN_NAMES_OFF")
    rec("evidence_evaluate_privacy_coverage_mismatch_fail", st_cm == "fail", st_cm)
    priv_ok0 = ("SCANNED 5 person_rule=on human_names=on skipped=0\n"
                "PRIVACY-HUMAN-NAMES: checked\thits=0\nTOTAL 0\n")
    st_p0, _ev_p0 = ev.evaluate_privacy(0, priv_ok0)
    rec("evidence_evaluate_privacy_rc0_clean_pass", st_p0 == "pass", st_p0)
    # 迭代17-R17-B2（eval7 F16-02）：evaluate_privacy 同步拒绝 skipped>0 / SKIPPED 行（二进制未扫不得当 human-only）
    priv_sk1 = ("SCANNED 41 person_rule=off tracked=42 human_names=off skipped=1\n"
                "PRIVACY-HUMAN-NAMES: unverified\treason_code=HUMAN_NAMES_OFF\nTOTAL 0\n")
    st_sk1, ev_sk1 = ev.evaluate_privacy(2, priv_sk1, "HUMAN_NAMES_OFF")
    rec("evidence_evaluate_privacy_skipped_nonzero_fail",
        st_sk1 == "fail" and "skipped" in str(ev_sk1).lower(), (st_sk1, str(ev_sk1)[:120]))
    priv_skl = ("SKIPPED/BINARY\tblob.bin\nSCANNED 41 person_rule=off tracked=n.a. human_names=off\n"
                "PRIVACY-HUMAN-NAMES: unverified\treason_code=HUMAN_NAMES_OFF\nTOTAL 0\n")
    st_skl, ev_skl = ev.evaluate_privacy(2, priv_skl, "HUMAN_NAMES_OFF")
    rec("evidence_evaluate_privacy_skipped_line_fail",
        st_skl == "fail" and "SKIPPED" in str(ev_skl), (st_skl, str(ev_skl)[:120]))
    # 正常 skipped=0 正控（真实非 JSON 形态：SCANNED 行无 skipped= 字段，tracked==scanned）→ unverified 且明细带 skipped=0
    priv_plain = ("SCANNED 42 person_rule=off tracked=42 human_names=off\n"
                  "PRIVACY-HUMAN-NAMES: unverified\treason_code=HUMAN_NAMES_OFF\nTOTAL 0\n")
    st_pl, ev_pl = ev.evaluate_privacy(2, priv_plain, "HUMAN_NAMES_OFF")
    rec("evidence_evaluate_privacy_plain_no_skip_unverified_with_skipped0",
        st_pl == "unverified" and "skipped=0" in str(ev_pl), (st_pl, str(ev_pl)[:140]))
    # 真实二进制裁剪负例：含 /home/<secret> 的 NUL 二进制被 privacy_scan 记 SKIPPED/BINARY → 必红不被接受
    import tempfile as _tf
    with _tf.TemporaryDirectory(prefix="r17b2_bin_") as _td:
        with open(_td + "/blob.bin", "wb") as _f:
            _f.write(b"\x00\x01/home/secretuser/work\x00\x02")
        with open(_td + "/a.txt", "w") as _f:
            _f.write("hello\n")
        _pr = subprocess.run([PY, "tools/privacy_scan.py", "--root", _td], cwd=ROOT,
                             env=_clean_env(None), capture_output=True, text=True, timeout=60)
    st_bin, ev_bin = ev.evaluate_privacy(_pr.returncode, _pr.stdout, "HUMAN_NAMES_OFF")
    rec("evidence_evaluate_privacy_real_binary_skipped_fail",
        "SKIPPED/BINARY" in _pr.stdout and st_bin == "fail", (st_bin, str(ev_bin)[:140]))


def _runner_classify_cases(rec):
    """迭代13-R13-b6：run_gate_selftests 分类合成夹具（端到端跑 runner main）。"""
    runner = _load_tool("run_gate_selftests")
    tmp = tempfile.mkdtemp(prefix="t125_runner_")
    old_root = runner.ROOT
    old_key = os.environ.pop(KEY_REF, None)
    try:
        base = pathlib.Path(tmp)
        (base / "tools" / "gate").mkdir(parents=True)
        (base / "tools" / "__init__.py").write_text("", encoding="utf-8")
        (base / "tools" / "gate" / "__init__.py").write_text("", encoding="utf-8")
        # fake1：同时输出结构化 UNVERIFIED(name-key) + FAIL 行 + exit1 → 必须 fail
        (base / "tools" / "gate" / "fake_mixed_selftest.py").write_text(
            "print('UNVERIFIED(name-key)：synthetic')\nprint('FAIL synthetic real failure')\n"
            "import sys\nsys.exit(1)\n", encoding="utf-8")
        # fake2：纯结构化 name-key + exit2 → unverified(name-key)
        (base / "tools" / "gate" / "fake_pure_selftest.py").write_text(
            "print('UNVERIFIED(name-key)：synthetic')\nimport sys\nsys.exit(2)\n", encoding="utf-8")
        # fake3：exit1 即使带 marker 也不算 unverified
        (base / "tools" / "gate" / "fake_rc1_selftest.py").write_text(
            "print('UNVERIFIED(name-key)：synthetic')\nimport sys\nsys.exit(1)\n", encoding="utf-8")
        # fake4：自由文本非行首 marker + exit2 → fail（不从自由文本猜）
        (base / "tools" / "gate" / "fake_midline_selftest.py").write_text(
            "print('note: UNVERIFIED(name-key) appears mid-line')\nimport sys\nsys.exit(2)\n",
            encoding="utf-8")
        # fake5：迭代16-S2 fixture-missing 结构化 → 单独计数，不得被 name-key 吞并
        (base / "tools" / "gate" / "fake_fixture_missing_selftest.py").write_text(
            "print('UNVERIFIED(fixture-missing)：synthetic no .github/workflows')\n"
            "import sys\nsys.exit(2)\n", encoding="utf-8")
        runner.ROOT = tmp
        import contextlib
        with contextlib.redirect_stdout(io.StringIO()) as buf:
            rc1 = runner.main(["--only", "fake_mixed_selftest"])
            out1 = buf.getvalue()
        rec("runner_mixed_unverified_fail_rc1_is_fail",
            rc1 == 1 and "fail=1" in out1 and "unverified=0" in out1, out1.strip()[-160:])
        with contextlib.redirect_stdout(io.StringIO()) as buf:
            rc2 = runner.main(["--only", "fake_pure_selftest"])
            out2 = buf.getvalue()
        rec("runner_pure_name_key_rc2_unverified",
            rc2 == 2 and "unverified=1" in out2 and "fail=0" in out2
            and "unverified_name_key=1" in out2 and "unverified_fixture_missing=0" in out2,
            out2.strip()[-200:])
        with contextlib.redirect_stdout(io.StringIO()) as buf:
            rc3 = runner.main(["--only", "fake_rc1_selftest"])
            out3 = buf.getvalue()
        rec("runner_rc1_with_marker_still_fail", rc3 == 1 and "fail=1" in out3, out3.strip()[-160:])
        with contextlib.redirect_stdout(io.StringIO()) as buf:
            rc4 = runner.main(["--only", "fake_midline_selftest"])
            out4 = buf.getvalue()
        rec("runner_midline_marker_not_unverified", rc4 == 1 and "fail=1" in out4,
            out4.strip()[-160:])
        with contextlib.redirect_stdout(io.StringIO()) as buf:
            rc5 = runner.main(["--only", "fake_fixture_missing_selftest"])
            out5 = buf.getvalue()
        rec("runner_fixture_missing_structured_count_separate",
            rc5 == 2 and "unverified=1" in out5 and "unverified_name_key=0" in out5
            and "unverified_fixture_missing=1" in out5, out5.strip()[-200:])
        # 迭代16-S2：--only 空选择不得 rc=0 假绿
        with contextlib.redirect_stdout(io.StringIO()) as buf:
            rc6 = runner.main(["--only", "no_such_module_zzz"])
            out6 = buf.getvalue()
        rec("runner_only_no_match_not_green",
            rc6 != 0 and "ERROR" in out6 and "SUMMARY selftests" not in out6, out6.strip()[-160:])
        with contextlib.redirect_stdout(io.StringIO()) as buf:
            rc7 = runner.main(["--only"])
            out7 = buf.getvalue()
        rec("runner_only_empty_list_not_green",
            rc7 != 0 and "ERROR" in out7, out7.strip()[-160:])
    finally:
        runner.ROOT = old_root
        if old_key is not None:
            os.environ[KEY_REF] = old_key
        shutil.rmtree(tmp, ignore_errors=True)


def _ci_entry_preserve_cases(rec):
    """迭代16-S2：ci_entry 的 _plain/_jsonable 不得只留尾行丢分类（SUMMARY/结构化 reason 必须带出）。"""
    ce = _load_tool("ci_entry")
    orig_run = ce._run

    def _fake_run(argv, timeout_s):
        if any(str(a).endswith("privacy_scan.py") for a in argv):
            data = {"rc": 2, "checks": [{"name": "privacy_scan", "status": "unverified",
                    "detail": "TOTAL 0 | SCANNED 42 person_rule=off tracked=n.a. human_names=off skipped=0"}],
                    "dimensions": {"human_names": {"status": "unverified", "reason_code": "HUMAN_NAMES_OFF"}}}
            return {"spawn_error": None, "timed_out": False, "rc": 2,
                    "out": json.dumps(data), "err": ""}
        out = ("noise line first\n"
               "UNVERIFIED(name-key)：synthetic\n"
               "SUMMARY selftests total=2 pass=1 fail=0 unverified=1 timeout=0 elapsed=0.1s key=unset "
               "unverified_name_key=1 unverified_fixture_missing=0\n"
               "trailing noise line\n")
        return {"spawn_error": None, "timed_out": False, "rc": 2, "out": out, "err": ""}

    try:
        ce._run = _fake_run
        recs, rc = ce._plain("gate_selftests", ["tools/run_gate_selftests.py"], False, 10)
        det = recs[0]["detail"]
        rec("ci_entry_plain_keeps_runner_summary_counts",
            rc == 2 and recs[0]["status"] == "unverified"
            and "unverified_name_key=1" in det and "unverified_fixture_missing=0" in det,
            det[-200:])
        recs2, rc2 = ce._jsonable("privacy_scan", ["tools/privacy_scan.py"], 10)
        d2 = recs2[0]["detail"]
        rec("ci_entry_jsonable_keeps_structured_unverified_reason",
            rc2 == 2 and recs2[0]["status"] == "unverified"
            and "reason_code=HUMAN_NAMES_OFF" in d2, d2[-200:])
    finally:
        ce._run = orig_run


def _keyed_positive_case(rec):
    tmp = tempfile.mkdtemp(prefix="t125_pos_")
    try:
        repo, _aliases, base_sha = _make_fixture(tmp)
        marker = os.path.join(tmp, "candidate_make_marker")
        head = _malicious_candidate(repo, marker)
        subj = os.path.join(tmp, "subject")
        _archive_subject(repo, head, subj)
        _checkout_base_with_candidate_ref(repo, base_sha, head)
        p = _run_keyed(repo, subj, head, SYNTH_KEY)
        rec("keyed_malicious_control_plane_change_rc2_no_candidate_exec",
            p.returncode == 2 and "control-plane-change" in p.stdout
            and "pass=2 fail=0 unverified=1 rc=2" in p.stdout
            and not os.path.exists(marker) and "SUMMARY pass=999" not in p.stdout,
            "rc=%d marker=%s out=%s" % (p.returncode, os.path.exists(marker), p.stdout[-180:]))
        # 模拟候选 CI：候选 Makefile 会被执行，但无 key env ⇒ 读不到 key，伪造 SUMMARY 仍只是候选输出
        pm = subprocess.run(["make", "-C", subj], env=_clean_env(None),
                            capture_output=True, text=True, timeout=30)
        rec("candidate_makefile_cannot_read_key",
            pm.returncode == 0 and "KEY=[]" in pm.stdout and "SUMMARY pass=999" in pm.stdout,
            "rc=%d out=%s" % (pm.returncode, pm.stdout[-180:]))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _keyed_hit_case(rec):
    tmp = tempfile.mkdtemp(prefix="t125_hit_")
    try:
        repo, _aliases, base_sha = _make_fixture(tmp)
        marker = os.path.join(tmp, "m")
        _malicious_candidate(repo, marker)
        _write(repo, "leak.txt", SYNTH_ALIAS + "\n")
        head = _commit_all(repo, "candidate adds synthetic alias")
        subj = os.path.join(tmp, "subject")
        _archive_subject(repo, head, subj)
        _checkout_base_with_candidate_ref(repo, base_sha, head)
        p = _run_keyed(repo, subj, head, SYNTH_KEY)
        rec("keyed_base_alias_hit_red_even_if_candidate_fakes_checker",
            p.returncode == 1 and "HIT leak.txt" in p.stdout and "fail=1" in p.stdout
            and "unverified=1" in p.stdout,
            "rc=%d out=%s" % (p.returncode, p.stdout[-200:]))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _keyed_decl_case(rec):
    tmp = tempfile.mkdtemp(prefix="t125_decl_")
    try:
        repo, _aliases, base_sha = _make_fixture(tmp)
        marker = os.path.join(tmp, "m")
        _malicious_candidate(repo, marker)
        doc = pathlib.Path(repo) / "KNOWN_LIMITS.md"
        txt = doc.read_text(encoding="utf-8")
        old = "| **合计（去重提交）** | **0** | **0** |"
        if old not in txt:
            raise RuntimeError("fixture: generated block row not found")
        doc.write_text(txt.replace(old, "| **合计（去重提交）** | **999** | **0** |", 1), encoding="utf-8")
        head = _commit_all(repo, "candidate forges declarations block")
        subj = os.path.join(tmp, "subject")
        _archive_subject(repo, head, subj)
        _checkout_base_with_candidate_ref(repo, base_sha, head)
        p = _run_keyed(repo, subj, head, SYNTH_KEY)
        rec("keyed_base_declaration_mismatch_red",
            p.returncode == 1 and "[declarations rc=1]" in p.stdout and "fail=1" in p.stdout
            and "unverified=1" in p.stdout,
            "rc=%d out=%s" % (p.returncode, p.stdout[-200:]))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _keyed_no_key_case(rec):
    tmp = tempfile.mkdtemp(prefix="t125_nokey_")
    try:
        repo, _aliases, base_sha = _make_fixture(tmp)
        marker = os.path.join(tmp, "m")
        head = _malicious_candidate(repo, marker)
        subj = os.path.join(tmp, "subject")
        _archive_subject(repo, head, subj)
        _checkout_base_with_candidate_ref(repo, base_sha, head)
        p = _run_keyed(repo, subj, head, None)
        rec("keyed_base_missing_key_fail_closed_rc2",
            p.returncode == 2 and "name-key" in p.stdout and "unverified=3" in p.stdout,
            "rc=%d out=%s" % (p.returncode, p.stdout[-200:]))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _keyed_clean_positive_case(rec):
    """正常候选（无控制面改动）仍绿；错 key 仍 fail-closed rc=2。"""
    tmp = tempfile.mkdtemp(prefix="t125_clean_")
    try:
        repo, _aliases, base_sha = _make_fixture(tmp)
        marker = os.path.join(tmp, "m")
        _write(repo, "docs/notes/candidate-benign.md", "benign non-control-plane change\n")
        head = _commit_all(repo, "candidate benign non-control-plane change")
        subj = os.path.join(tmp, "subject")
        _archive_subject(repo, head, subj)
        _checkout_base_with_candidate_ref(repo, base_sha, head)
        p = _run_keyed(repo, subj, head, SYNTH_KEY)
        rec("keyed_clean_candidate_no_control_change_still_green",
            p.returncode == 0 and "pass=3 fail=0 unverified=0 rc=0" in p.stdout
            and "OK control-plane unchanged" in p.stdout and not os.path.exists(marker),
            "rc=%d out=%s" % (p.returncode, p.stdout[-200:]))
        pw = _run_keyed(repo, subj, head, "wrong-key-synthetic")
        rec("keyed_wrong_key_fail_closed_rc2",
            pw.returncode == 2 and "name-key-mismatch" in pw.stdout
            and "pass=1 fail=0 unverified=2" in pw.stdout,
            "rc=%d out=%s" % (pw.returncode, pw.stdout[-200:]))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _keyed_policy_overlay_shrink_case(rec):
    """4-P1-03 复演：候选把 profile/qing/policy_overlay.json 的 scope.include 缩成不存在目录并提交。

    BASE 控制面 checkout 构造 PR context（候选只读 archive + head 对象）→ gate-keyed 必须 rc=2
    control-plane-change（修前该候选 name/decl 全过 → rc=0 绿）。
    """
    tmp = tempfile.mkdtemp(prefix="t125_overlay_")
    try:
        repo, _aliases, base_sha = _make_fixture(tmp)
        ov_path = pathlib.Path(repo) / "profile" / "qing" / "policy_overlay.json"
        ov = json.loads(ov_path.read_text(encoding="utf-8"))
        ov.setdefault("scope", {})["include"] = ["nonexistent/no_such_dir_4p103/**"]
        ov_path.write_text(json.dumps(ov, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                           encoding="utf-8")
        head = _commit_all(repo, "candidate shrinks overlay scope include to nonexistent dir")
        subj = os.path.join(tmp, "subject")
        _archive_subject(repo, head, subj)
        _checkout_base_with_candidate_ref(repo, base_sha, head)
        p = _run_keyed(repo, subj, head, SYNTH_KEY)
        rec("keyed_overlay_scope_shrink_control_plane_change_rc2",
            p.returncode == 2 and "control-plane-change" in p.stdout
            and "pass=2 fail=0 unverified=1 rc=2" in p.stdout,
            "rc=%d out=%s" % (p.returncode, p.stdout[-220:]))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _static_cases(rec):
    ci_doc, gate_doc = _load_doc(CI), _load_doc(GATE)
    rec("ci_workflow_static_audit_ok", not audit_ci(ci_doc), audit_ci(ci_doc)[:2])
    rec("gate_workflow_static_audit_ok", not audit_gate(gate_doc, GATE.read_text()),
        audit_gate(gate_doc, GATE.read_text())[:2])
    ci2 = copy.deepcopy(ci_doc)
    full_step = ci2["jobs"]["full"]["steps"][-1]
    full_step.setdefault("env", {})[KEY_REF] = "${{ secrets.GATE_NAME_ALIAS_KEY }}"
    rec("audit_ci_catches_key_injection", bool(audit_ci(ci2)), audit_ci(ci2)[:2])
    ci3 = copy.deepcopy(ci_doc)
    ci3["jobs"]["full"]["steps"][0]["with"].pop("persist-credentials", None)
    rec("audit_ci_catches_missing_persist_false", bool(audit_ci(ci3)), audit_ci(ci3)[:2])
    ci4 = copy.deepcopy(ci_doc)
    ci4["jobs"]["portable"]["steps"][0]["uses"] = "actions/checkout@v4"
    rec("audit_ci_catches_unpinned_action", bool(audit_ci(ci4)), audit_ci(ci4)[:2])
    ci5 = copy.deepcopy(ci_doc)
    ci5["permissions"]["contents"] = "write"
    rec("audit_ci_catches_write_permission", bool(audit_ci(ci5)), audit_ci(ci5)[:2])
    gate2 = copy.deepcopy(gate_doc)
    for st in gate2["jobs"]["gate-keyed"]["steps"]:
        if "keyed_control_gate.py" in str(st.get("run") or ""):
            st["run"] = str(st["run"]) + "\nexit 0\n"
    rec("audit_gate_catches_keyed_exit0", bool(audit_gate(gate2, GATE.read_text())),
        audit_gate(gate2, GATE.read_text())[:2])
    gate3 = copy.deepcopy(gate_doc)
    for st in gate3["jobs"]["gate-keyed"]["steps"]:
        if str(st.get("uses") or "").startswith("actions/checkout"):
            st["with"]["ref"] = "${{ github.event.pull_request.head.sha }}"
    rec("audit_gate_catches_checkout_head", bool(audit_gate(gate3, GATE.read_text())),
        audit_gate(gate3, GATE.read_text())[:2])


def _procs_with_marker(marker):
    """R14-B1：扫 /proc/*/cmdline 找含 marker 的存活进程（僵尸 cmdline 为空，不计）。"""
    hits = []
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        try:
            with open("/proc/%s/cmdline" % name, "rb") as fh:
                cl = fh.read().decode("utf-8", "replace")
        except OSError:
            continue
        if marker in cl:
            hits.append(int(name))
    return hits


def _wait_no_marker(marker, timeout_s=3.0):
    deadline = time.time() + timeout_s
    while True:
        hits = _procs_with_marker(marker)
        if not hits or time.time() >= deadline:
            return hits
        time.sleep(0.05)


def _agg_selftest_clean_clone_case(rec):
    """R14-B1 2-F-05：干净副本（无 .git/缓存）里 `python3 -m tools.gate.selftest` RC0，runner --only selftest 记录真实 rc=0。"""
    td = tempfile.mkdtemp(prefix="r14b1_clean_")
    try:
        dst = os.path.join(td, "repo")
        ignore = shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache", "*.pyc", ".bak", "*.bak")
        shutil.copytree(str(ROOT), dst, ignore=ignore, dirs_exist_ok=True)
        env = {"PATH": os.environ.get("PATH") or os.defpath, "TMPDIR": td,
               "PYTHONDONTWRITEBYTECODE": "1"}
        p = subprocess.run([PY, "-B", "-m", "tools.gate.selftest"], cwd=dst, env=env,
                           capture_output=True, text=True, timeout=180)
        out = (p.stdout or "") + (p.stderr or "")
        rec("r14b1_agg_selftest_clean_copy_rc0",
            p.returncode == 0 and "SELFTEST total=" in out and "fail=0" in out,
            (p.returncode, (out.strip().splitlines()[-1:] or [""])[0]))
        pr = subprocess.run(
            [PY, "-B", "tools/run_gate_selftests.py", "--only", "selftest", "--timeout", "120"],
            cwd=dst, env=env, capture_output=True, text=True, timeout=180)
        rout = (pr.stdout or "") + (pr.stderr or "")
        rec("r14b1_runner_only_selftest_real_rc",
            pr.returncode == 0 and out.count("SELFTEST total=") >= 1
            and "pass=1 fail=0" in rout and "selftest" in rout and "rc=0" in rout,
            (pr.returncode, (rout.strip().splitlines()[-1:] or [""])[0]))
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _runner_procgroup_cases(rec):
    """R14-B1 2-F-06/7-N02：runner 超时/失败/成功都不留孙进程，SUMMARY 行记录真实 rc（无 rc=?）。"""
    runner = _load_tool("run_gate_selftests")
    tmp = tempfile.mkdtemp(prefix="r14b1_runnerpg_")
    old_root = runner.ROOT
    try:
        base = pathlib.Path(tmp)
        (base / "tools" / "gate").mkdir(parents=True)
        (base / "tools" / "__init__.py").write_text("", encoding="utf-8")
        (base / "tools" / "gate" / "__init__.py").write_text("", encoding="utf-8")
        m = "r14b1_orphan_marker_%d" % os.getpid()
        spawn = "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(120)', %r])\n"

        def fake(name, body):
            (base / "tools" / "gate" / (name + ".py")).write_text(body, encoding="utf-8")

        fake("fake_hang_selftest",
             "import subprocess, sys, time\n" + spawn % (m + "_hang") + "time.sleep(120)\n")
        # 失败/成功用例里孙进程脱离管道（DEVNULL），否则 communicate 会等管道 EOF
        (base / "tools" / "gate" / "fake_fail_selftest.py").write_text(
            "import subprocess, sys\nprint('FAIL synthetic real failure')\n"
            "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(120)', %r],\n"
            "                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
            "sys.exit(1)\n" % (m + "_fail"), encoding="utf-8")
        (base / "tools" / "gate" / "fake_ok_selftest.py").write_text(
            "import subprocess, sys\nprint('CASE synthetic PASS')\n"
            "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(120)', %r],\n"
            "                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
            "sys.exit(0)\n" % (m + "_ok"), encoding="utf-8")
        runner.ROOT = tmp
        with contextlib.redirect_stdout(io.StringIO()) as buf:
            rc_h = runner.main(["--only", "fake_hang_selftest", "--timeout", "2"])
            out_h = buf.getvalue()
        rec("r14b1_runner_timeout_status_and_no_qmark_rc",
            rc_h == 1 and "timeout=1" in out_h and "fake_hang_selftest" in out_h
            and "timeout " in out_h and "rc=?" not in out_h, (rc_h, out_h.strip()[-140:]))
        with contextlib.redirect_stdout(io.StringIO()) as buf:
            rc_f = runner.main(["--only", "fake_fail_selftest", "--timeout", "60"])
            out_f = buf.getvalue()
        rec("r14b1_runner_fail_records_real_rc",
            rc_f == 1 and "fail=1" in out_f and "rc=1" in out_f and "rc=?" not in out_f,
            (rc_f, out_f.strip()[-140:]))
        with contextlib.redirect_stdout(io.StringIO()) as buf:
            rc_o = runner.main(["--only", "fake_ok_selftest", "--timeout", "60"])
            out_o = buf.getvalue()
        rec("r14b1_runner_pass_records_real_rc",
            rc_o == 0 and "pass=1" in out_o and "rc=0" in out_o, (rc_o, out_o.strip()[-140:]))
        leaked = []
        for suf in ("_hang", "_fail", "_ok"):
            leaked += _wait_no_marker(m + suf)
        rec("r14b1_runner_no_orphan_grandchildren", not leaked, "leaked=%r" % (leaked,))
    finally:
        runner.ROOT = old_root
        shutil.rmtree(tmp, ignore_errors=True)


def _data_subject_probe_procgroup_case(rec):
    """R14-B1 8-F-04：data_subject._probe 超时走进程组回收（rc=2 语义不变、无残留孙进程、预算单源）。"""
    ds = __import__("tools.gate.checks.data_subject", fromlist=["_probe"])
    tm = __import__("tools.gate.timeouts", fromlist=["PROBE_TIMEOUT_S"])
    rec("r14b1_data_subject_probe_budget_single_source",
        ds._probe.__defaults__ and ds._probe.__defaults__[0] == tm.PROBE_TIMEOUT_S,
        repr(ds._probe.__defaults__))
    td = tempfile.mkdtemp(prefix="r14b1_probe_")
    try:
        marker = "r14b1_probe_marker_%d" % os.getpid()
        modname = "r14b1_fake_probe_mod"
        (pathlib.Path(td) / (modname + ".py")).write_text(
            "import subprocess, sys, time\n"
            "def main(argv=None):\n"
            "    subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(120)', %r])\n"
            "    time.sleep(120)\n"
            "    return 0\n" % marker, encoding="utf-8")
        rc, tail = ds._probe(td, modname, [], timeout_s=1, cwd=td)
        rec("r14b1_data_subject_probe_timeout_rc2",
            rc == 2 and str(tail).startswith("timeout after 1"), (rc, tail))
        leaked = _wait_no_marker(marker)
        rec("r14b1_data_subject_probe_timeout_no_orphan", not leaked, "leaked=%r" % (leaked,))
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _b6_snapshot_cases(rec):
    """迭代14-B6（2-F-01）：期望集合只来自 base 控制面快照；候选掏空/删 STEPS 不再自证闭合。"""
    ce = _load_tool("ci_contract")
    snap_doc, snap_dig = ce.load_snapshot()
    full = _full_ci_statuses()
    p = subprocess.run([PY, "tools/ci_contract.py", "--print-snapshot"], cwd=str(ROOT),
                       capture_output=True, text=True, timeout=30)
    try:
        emitted = json.loads(p.stdout)
    except ValueError:
        emitted = {}
    rec("r14b6_print_snapshot_matches_disk",
        p.returncode == 0 and emitted.get("sha256") == snap_dig
        and ce._snapshot_payload_digest(emitted) == snap_dig, "rc=%d" % p.returncode)
    tmp = tempfile.mkdtemp(prefix="r14b6_snap_")
    old_anchor = {k: os.environ.pop(k, None) for k in ("GATE_ANCHOR_SHA", "GITHUB_EVENT_PATH")}
    try:
        base = pathlib.Path(tmp)
        (base / "tools" / "gate").mkdir(parents=True)
        shutil.copy2(ROOT / "tools" / "ci_contract.py", base / "tools" / "ci_contract.py")
        shutil.copy2(ROOT / "tools" / "gate" / "expected_ci_snapshot.json",
                     base / "tools" / "gate" / "expected_ci_snapshot.json")
        drop = full[-1][0]
        # 反例 A：候选删 ci_entry.STEPS 一项（模拟：候选 --json 只报 33 项、全 pass rc0）→ rc=1 闭合拒
        stub_drop = ("import json, sys\nprint(json.dumps(%r))\nsys.exit(0)\n"
                     % (_ci_doc(full[:-1], 0),))
        (base / "tools" / "ci_entry.py").write_text(stub_drop, encoding="utf-8")
        pr = subprocess.run([PY, str(base / "tools" / "ci_contract.py"), "ci"], cwd=str(base),
                            env=_clean_env(None), capture_output=True, text=True, timeout=60)
        rec("r14b6_candidate_dropped_step_rc1_red",
            pr.returncode == 1 and "CI-CONTRACT FAIL" in pr.stdout
            and drop in pr.stdout and "闭合" in pr.stdout,
            "rc=%d drop=%s out=%s" % (pr.returncode, drop, pr.stdout.strip()[-140:]))
        # 反例 B：候选掏空 ci_entry.STEPS（只剩 1 项、只报 1 项）→ 仍红
        stub_one = ("import json, sys\nSTEPS = ('manifest_check',)\n"
                    "print(json.dumps(%r))\nsys.exit(0)\n"
                    % (_ci_doc([("manifest_check", "pass")], 0),))
        (base / "tools" / "ci_entry.py").write_text(stub_one, encoding="utf-8")
        pr1 = subprocess.run([PY, str(base / "tools" / "ci_contract.py"), "ci"], cwd=str(base),
                             env=_clean_env(None), capture_output=True, text=True, timeout=60)
        rec("r14b6_candidate_emptied_steps_one_item_rc1_red",
            pr1.returncode == 1 and "闭合" in pr1.stdout,
            "rc=%d out=%s" % (pr1.returncode, pr1.stdout.strip()[-140:]))
        # 候选期望集合不随候选 ci_entry.STEPS 变化：仍等于 base 快照 34 项
        spec = importlib.util.spec_from_file_location(
            "_r14b6_cand_ce", str(base / "tools" / "ci_contract.py"))
        cmod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cmod)
        rec("r14b6_expected_names_ignore_candidate_steps",
            list(cmod.expected_ci_names()) == list(snap_doc["ci_names"])
            and len(cmod.expected_ci_names()) == len(snap_doc["ci_names"]),
            "n=%d" % len(cmod.expected_ci_names()))
        # 反例 C：候选自改快照（删一个名字、保留旧摘要）→ 自摘要不符 rc=1
        tampered = copy.deepcopy(snap_doc)
        tampered["ci_names"] = tampered["ci_names"][:-1]
        (base / "tools" / "gate" / "expected_ci_snapshot.json").write_text(
            json.dumps(tampered), encoding="utf-8")
        (base / "tools" / "ci_entry.py").write_text(stub_drop, encoding="utf-8")
        prt = subprocess.run([PY, str(base / "tools" / "ci_contract.py"), "ci"], cwd=str(base),
                             env=_clean_env(None), capture_output=True, text=True, timeout=60)
        rec("r14b6_snapshot_tamper_digest_mismatch_rc1_red",
            prt.returncode == 1 and "自摘要不符" in prt.stdout,
            "rc=%d out=%s" % (prt.returncode, prt.stdout.strip()[-140:]))
        # 反例 D：候选删掉快照文件 → fail-closed rc=1
        (base / "tools" / "gate" / "expected_ci_snapshot.json").unlink()
        prd = subprocess.run([PY, str(base / "tools" / "ci_contract.py"), "ci"], cwd=str(base),
                             env=_clean_env(None), capture_output=True, text=True, timeout=60)
        rec("r14b6_snapshot_missing_rc1_red",
            prd.returncode == 1 and "fail-closed" in prd.stdout,
            "rc=%d out=%s" % (prd.returncode, prd.stdout.strip()[-140:]))
        # 反例 E：快照为空（摘要自洽）→ fail-closed rc=1
        empty = {"schema": ce.SNAPSHOT_SCHEMA, "ci_names": [], "evidence_names": [],
                 "source": "empty-fixture"}
        empty["sha256"] = ce._snapshot_payload_digest(empty)
        (base / "tools" / "gate" / "expected_ci_snapshot.json").write_text(
            json.dumps(empty), encoding="utf-8")
        pre = subprocess.run([PY, str(base / "tools" / "ci_contract.py"), "ci"], cwd=str(base),
                             env=_clean_env(None), capture_output=True, text=True, timeout=60)
        rec("r14b6_snapshot_empty_rc1_red",
            pre.returncode == 1 and "为空" in pre.stdout,
            "rc=%d out=%s" % (pre.returncode, pre.stdout.strip()[-140:]))
        # 正例：正常 34 项全 pass rc0 → CI-CONTRACT OK 且 OK 行带快照摘要
        (base / "tools" / "gate" / "expected_ci_snapshot.json").write_text(
            json.dumps(snap_doc), encoding="utf-8")
        # 迭代15-B3/B6：候选必须带真实 STEPS + 快照绑定的执行文件；先复制 plan 引用的文件
        real_entry = ce._load_repo_tool("ci_entry")
        for step in snap_doc.get("ci_plan") or []:
            for rel in (step.get("files") or {}):
                dst = base / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                if (ROOT / rel).is_file():
                    shutil.copy2(ROOT / rel, dst)
        stub_ok = ("import json, sys\nSTEPS = %r\nif __name__ == '__main__':\n    print(json.dumps(%r))\n    sys.exit(0)\n"
                   % (real_entry.STEPS, _ci_doc(full, 0, details={"privacy_scan": _PRIVACY_RC0_DETAIL})))
        (base / "tools" / "ci_entry.py").write_text(stub_ok, encoding="utf-8")
        prok = subprocess.run([PY, str(base / "tools" / "ci_contract.py"), "ci"], cwd=str(base),
                              env=_clean_env(None), capture_output=True, text=True, timeout=60)
        rec("r14b6_full_report_still_green",
            prok.returncode == 0 and "CI-CONTRACT OK" in prok.stdout
            and ("snap=%s" % snap_dig[:12]) in prok.stdout,
            "rc=%d out=%s" % (prok.returncode, prok.stdout.strip()[-140:]))
        # 迭代15-B3/B6 反例：候选保留全部 34 名，把非 JSON 步骤命令换成 ["-c","pass"] → 执行语义红
        hollow_steps = tuple(
            (n, c, j) if j else (n, ["-c", "pass"], j) for n, c, j in real_entry.STEPS)
        stub_hollow = ("import json, sys\nSTEPS = %r\nif __name__ == '__main__':\n    print(json.dumps(%r))\n    sys.exit(0)\n"
                       % (hollow_steps, _ci_doc(full, 0)))
        (base / "tools" / "ci_entry.py").write_text(stub_hollow, encoding="utf-8")
        prh = subprocess.run([PY, str(base / "tools" / "ci_contract.py"), "ci"], cwd=str(base),
                             env=_clean_env(None), capture_output=True, text=True, timeout=60)
        rec("r15_b3_hollow_steps_all_names_rc1_red",
            prh.returncode == 1 and "执行语义不闭合" in prh.stdout,
            "rc=%d out=%s" % (prh.returncode, prh.stdout.strip()[-140:]))
        # 反例：候选改检查器文件（tools/ci_checks.py 内容变）→ 执行文件摘要不符红
        (base / "tools" / "ci_entry.py").write_text(stub_ok, encoding="utf-8")
        chk = base / "tools" / "ci_checks.py"
        if chk.is_file():
            orig = chk.read_bytes()
            chk.write_bytes(orig + b"\n# tampered\n")
            prd2 = subprocess.run([PY, str(base / "tools" / "ci_contract.py"), "ci"], cwd=str(base),
                                  env=_clean_env(None), capture_output=True, text=True, timeout=60)
            chk.write_bytes(orig)
            rec("r15_b3_exec_file_digest_mismatch_rc1_red",
                prd2.returncode == 1 and "执行文件摘要不符" in prd2.stdout,
                "rc=%d out=%s" % (prd2.returncode, prd2.stdout.strip()[-140:]))
        else:
            rec("r15_b3_exec_file_digest_mismatch_rc1_red", False, "tools/ci_checks.py 未复制")
        # base 侧校验（反例 F）：base 已有快照，候选伪造摘要自洽的新快照 → digest 不一致被拒
        grepo = base / "gitrepo"
        (grepo / "tools" / "gate").mkdir(parents=True)
        (grepo / "tools" / "gate" / "expected_ci_snapshot.json").write_text(
            json.dumps(snap_doc), encoding="utf-8")
        git = ["git", "-C", str(grepo)]
        subprocess.run(git + ["init", "-q"], check=True)
        subprocess.run(git + ["-c", "user.email=o@x", "-c", "user.name=o", "add", "-A"], check=True)
        subprocess.run(git + ["-c", "user.email=o@x", "-c", "user.name=o", "commit", "-q",
                              "-m", "base snapshot"], check=True)
        bsha = subprocess.run(git + ["rev-parse", "HEAD"], capture_output=True,
                              text=True, check=True).stdout.strip()
        # 迭代16-B1：base 锚须为 HEAD 的严格祖先（自锚=HEAD 现被拒），补一个候选提交
        subprocess.run(git + ["-c", "user.email=o@x", "-c", "user.name=o", "commit", "-q",
                              "--allow-empty", "-m", "candidate head"], check=True)
        forged = copy.deepcopy(snap_doc)
        forged["ci_names"] = forged["ci_names"][:-1]
        forged["sha256"] = ce._snapshot_payload_digest(forged)
        os.environ["GATE_ANCHOR_SHA"] = bsha
        _saved_nb = os.environ.pop("GATE_ALLOW_NO_BASE_SNAPSHOT", None)
        try:
            prob_bad, _n1 = ce.base_snapshot_problem(root=str(grepo), cand_digest=forged["sha256"])
            prob_ok, note_ok = ce.base_snapshot_problem(root=str(grepo), cand_digest=snap_dig)
        finally:
            os.environ.pop("GATE_ANCHOR_SHA", None)
            if _saved_nb is not None:
                os.environ["GATE_ALLOW_NO_BASE_SNAPSHOT"] = _saved_nb
        rec("r14b6_base_snapshot_forged_digest_rejected",
            ("候选自改控制面快照被拒" in prob_bad) and prob_ok == "" and note_ok.startswith("base="),
            (prob_bad[:90], note_ok))
        # 快照在控制面摘要内（反例 G）：候选改快照 → _plane_digest 变化 → base 侧 control-plane-change
        alt = copy.deepcopy(snap_doc)
        alt["source"] = "candidate-edited-snapshot"
        alt["sha256"] = ce._snapshot_payload_digest(alt)
        (grepo / "tools" / "gate" / "expected_ci_snapshot.json").write_text(
            json.dumps(alt), encoding="utf-8")
        subprocess.run(git + ["-c", "user.email=o@x", "-c", "user.name=o", "commit", "-q",
                              "-am", "candidate edits snapshot"], check=True)
        c2 = subprocess.run(git + ["rev-parse", "HEAD"], capture_output=True,
                            text=True, check=True).stdout.strip()
        import tools.gate.context as ctx_mod
        d1 = ctx_mod._plane_digest(str(grepo), bsha, "tools/gate", "gate-policy.json")
        d2 = ctx_mod._plane_digest(str(grepo), c2, "tools/gate", "gate-policy.json")
        rec("r14b6_snapshot_in_control_plane_digest",
            ce.SNAPSHOT_REL.startswith("tools/gate/")
            and ctx_mod.DEFAULT_GATE_DIR == "tools/gate"
            and "tools" in ctx_mod.CONTROL_DIRS and d1 != d2,
            "digest_changed=%s" % (d1 != d2))
    finally:
        for k, v in old_anchor.items():
            if v is not None:
                os.environ[k] = v
        shutil.rmtree(tmp, ignore_errors=True)


def _trusted_boundary_cases(rec):
    """迭代17-B1（eval8 N-01）：CI 可信路径禁用 local-dev 豁免；本地非可信仍放行带留痕。"""
    ce = _load_tool("ci_contract")
    snap_doc, snap_dig = ce.load_snapshot()
    ev_names = list(snap_doc["evidence_names"])

    class _FakeProc:
        def __init__(self, docj):
            self.stdout = json.dumps(docj)
            self.stderr = ""
            self.returncode = 0

    ev_doc = {"rc": 0,
              "items": [{"name": n, "status": "pass", "evidence": "ok"} for n in ev_names],
              "summary": {"pass": len(ev_names), "fail": 0, "skip": 0, "unverified": 0,
                          "total": len(ev_names), "items": len(ev_names),
                          "min_items": len(ev_names), "ok": True}}
    saved = {k: os.environ.get(k) for k in
             ("GATE_CI_TRUSTED", "GATE_ALLOW_NO_BASE_SNAPSHOT",
              "GATE_ANCHOR_SHA", "GITHUB_EVENT_PATH")}
    orig_run = subprocess.run
    try:
        os.environ.pop("GATE_ANCHOR_SHA", None)
        os.environ.pop("GITHUB_EVENT_PATH", None)
        os.environ["GATE_CI_TRUSTED"] = "1"
        os.environ["GATE_ALLOW_NO_BASE_SNAPSHOT"] = "1"
        prob, note = ce.base_snapshot_problem(root=str(ROOT), cand_digest=snap_dig)
        rec("r17b1_trusted_env_local_exemption_rejected",
            bool(prob) and "CI 可信路径" in prob and note == "", prob[:140])
        # --local-dev（CLI 等价开关）在可信 env 下同样不可用
        prev_ld = ce._LOCAL_DEV
        ce._LOCAL_DEV = True
        try:
            prob_ld, note_ld = ce.base_snapshot_problem(root=str(ROOT), cand_digest=snap_dig)
        finally:
            ce._LOCAL_DEV = prev_ld
        rec("r17b1_trusted_local_dev_flag_rejected",
            bool(prob_ld) and "CI 可信路径" in prob_ld and note_ld == "", prob_ld[:140])
        # 可信路径不把 GATE_ALLOW_NO_BASE_SNAPSHOT 传给子进程
        env_t = ce._run_env()
        rec("r17b1_trusted_child_env_no_exemption",
            "GATE_ALLOW_NO_BASE_SNAPSHOT" not in env_t
            and env_t.get("GATE_CI_TRUSTED") == "1", "")
        # main 级：GATE_CI_TRUSTED=1 × {env, --local-dev} 必拒（rc=1）
        subprocess.run = lambda *a, **k: _FakeProc(ev_doc)
        for tag, args in (("env", ["evidence"]), ("cli_local_dev", ["--local-dev", "evidence"])):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = ce.main(args)
            out = buf.getvalue()
            rec("r17b1_trusted_main_%s_rc1" % tag,
                rc == 1 and "CI-CONTRACT FAIL evidence" in out
                and "local-dev-skip" not in out, "rc=%s" % rc)
        # 非可信本地：local-dev 仍放行并带 local-dev-skip 留痕
        os.environ.pop("GATE_CI_TRUSTED", None)
        prob_ok, note_ok = ce.base_snapshot_problem(root=str(ROOT), cand_digest=snap_dig)
        rec("r17b1_untrusted_local_dev_allowed_with_skip_note",
            prob_ok == "" and note_ok == ce.LOCAL_DEV_SKIP_NOTE, "note=%s" % note_ok)
        env_u = ce._run_env()
        rec("r17b1_untrusted_child_env_passthrough",
            env_u.get("GATE_ALLOW_NO_BASE_SNAPSHOT") == "1", "")
        # policy 文案：说明 CI 可信路径禁用
        pol_json = json.loads((ROOT / "gate-policy.json").read_text(encoding="utf-8"))
        found = []

        def _walk(o):
            if isinstance(o, dict):
                if o.get("name") == "GATE_ALLOW_NO_BASE_SNAPSHOT":
                    found.append(o)
                for v in o.values():
                    _walk(v)
            elif isinstance(o, list):
                for v in o:
                    _walk(v)

        _walk(pol_json)
        rec("r17b1_policy_text_declares_ci_trusted_disabled",
            bool(found) and "GATE_CI_TRUSTED" in json.dumps(found[0], ensure_ascii=False)
            and "禁用" in found[0].get("reason", ""), "")
    finally:
        subprocess.run = orig_run
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def _privacy_rc0_guard_cases(rec):
    """迭代19-R19-B2（P1 eval4 P1-01 / eval7 F18-02）：rc=0 pass 的 privacy 明细也必须 skipped=0。

    快照 ci_plan 摘要此刻是 pre-regen 状态（privacy_scan 改过），这里临时绕过
    candidate_plan_problem 只测新加的 skipped 防御本身；快照 regen 后本组仍成立。
    """
    ce = _load_tool("ci_contract")
    anc, head = _binding_fixture()
    statuses = _full_ci_statuses()
    orig_cpp = ce.candidate_plan_problem
    sk1 = "TOTAL 0 | SCANNED 42 person_rule=on tracked=43 human_names=on skipped=1"
    sk0 = "TOTAL 0 | SCANNED 42 person_rule=on tracked=42 human_names=on skipped=0"
    nosk = "TOTAL 0 | SCANNED 42 person_rule=on tracked=42 human_names=on"
    try:
        ce.candidate_plan_problem = lambda *a, **k: ""
        ok1, d1 = ce.validate_ci(
            _ci_doc(statuses, 0, details={"privacy_scan": sk1}, anchor=anc, head=head),
            0, key_set=False)
        rec("ci_contract_rc0_privacy_skipped1_red",
            (not ok1) and ("skipped" in d1 or "SKIPPED" in d1), d1[:160])
        ok2, d2 = ce.validate_ci(
            _ci_doc(statuses, 0, details={"privacy_scan": nosk}, anchor=anc, head=head),
            0, key_set=False)
        rec("ci_contract_rc0_privacy_missing_skipped0_red",
            (not ok2) and ("skipped=0" in d2), d2[:160])
        ok3, d3 = ce.validate_ci(
            _ci_doc(statuses, 0, details={"privacy_scan": sk0}, anchor=anc, head=head),
            0, key_set=False)
        rec("ci_contract_rc0_privacy_skipped0_ok", ok3, d3[:160])
        # evidence rc=0 pass 路径同防（privacy-worktree）
        est = _full_evidence_statuses()
        ev_sk1 = "rc=0 TOTAL=0 SCANNED=42 person_rule=on tracked=43 human_names=on skipped=1"
        ev_sk0 = "rc=0 TOTAL=0 SCANNED=42 person_rule=on tracked=42 human_names=on skipped=0"
        ok4, d4 = ce.validate_evidence(
            _ev_doc(est, 0, details={"privacy-worktree": ev_sk1}, anchor=anc, head=head),
            0, key_set=False)
        rec("evidence_contract_rc0_privacy_skipped1_red",
            (not ok4) and ("skipped" in d4 or "SKIPPED" in d4), d4[:160])
        ok5, d5 = ce.validate_evidence(
            _ev_doc(est, 0, details={"privacy-worktree": ev_sk0}, anchor=anc, head=head),
            0, key_set=False)
        rec("evidence_contract_rc0_privacy_skipped0_ok", ok5, d5[:160])
    finally:
        ce.candidate_plan_problem = orig_cpp
def _b6_p2_cases(rec):
    """迭代19-B6：eval8 N-04（声明式 unverified 结构化 reason）/ N-05（_verified_snapshot STEPS 校验）。"""
    import copy
    ce = _load_tool("ci_contract")
    good = {
        "dimensions": {"human_names": {"status": "unverified", "reason_code": "HUMAN_NAMES_OFF"},
                       "secret": {"status": "checked", "reason_code": None}},
        "coverage": {"status": "checked", "reason_code": None, "skipped_count": 0,
                     "scanned_files": 516, "tracked_files": 516, "accounted_files": 516,
                     "empty_set": False},
        "unverified_dimensions": ["human_names"],
    }
    reformatted = "TOTAL:0 | SCANNED:516 | human_names off person_rule off"  # 旧文本判据会拒
    old_bad = ce._declared_reason_problem("privacy_scan", reformatted, ce.DECLARED_CI_REASON)
    rec("b6_n04_reformatted_detail_old_judge_red", bool(old_bad), "")
    ok = ce._declared_reason_problem("privacy_scan", reformatted, ce.DECLARED_CI_REASON,
                                     structured=good)
    rec("b6_n04_structured_accepts_reformatted_detail", ok == "", ok)
    bad = copy.deepcopy(good); bad["coverage"]["skipped_count"] = 1
    rec("b6_n04_structured_skipped1_red",
        bool(ce._declared_reason_problem("privacy_scan", _CI_UNV_DETAILS["privacy_scan"],
                                         ce.DECLARED_CI_REASON, structured=bad)), "")
    bad2 = copy.deepcopy(good)
    bad2["dimensions"]["secret"] = {"status": "unverified",
                                    "reason_code": "SECRET_PATTERN_HIT"}
    rec("b6_n04_structured_extra_unverified_dim_red",
        bool(ce._declared_reason_problem("privacy_scan", _CI_UNV_DETAILS["privacy_scan"],
                                         ce.DECLARED_CI_REASON, structured=bad2)), "")
    bad3 = copy.deepcopy(good); bad3["coverage"]["status"] = "unverified"
    rec("b6_n04_structured_coverage_unverified_red",
        bool(ce._declared_reason_problem("privacy_scan", _CI_UNV_DETAILS["privacy_scan"],
                                         ce.DECLARED_CI_REASON, structured=bad3)), "")
    # 结构化在但不合格 → 不得回退 detail 文本（文本完全合规也不给绿）
    rec("b6_n04_bad_struct_never_falls_back_to_text",
        bool(ce._declared_reason_problem("privacy_scan", _CI_UNV_DETAILS["privacy_scan"],
                                         ce.DECLARED_CI_REASON, structured=bad)), "")
    # N-05：_verified_snapshot 单看即校验候选 STEPS（注入不符 → 必须抛「执行语义不闭合」）
    orig = ce.candidate_plan_problem
    try:
        ce.candidate_plan_problem = lambda entry, snap: "STEPS 计划不符（selftest 注入）"
        raised = ""
        try:
            ce._verified_snapshot()
        except RuntimeError as exc:
            raised = str(exc)
        rec("b6_n05_verified_snapshot_rejects_steps_mismatch",
            "执行语义不闭合" in raised and "STEPS" in raised, raised[:120])
    finally:
        ce.candidate_plan_problem = orig
    # N-05 负例 2：候选 ci_entry 掏空 STEPS → 一致性校验返回问题串（非空）
    real_load = ce._load_repo_tool

    class _Hollow:
        STEPS = []

    try:
        ce._load_repo_tool = lambda name: _Hollow
        doc, _d = ce.load_snapshot()
        prob = ce._candidate_steps_problem_for_snapshot(doc)
        rec("b6_n05_steps_hollow_returns_problem", bool(prob), prob[:120])
    finally:
        ce._load_repo_tool = real_load
def _r19b3_result_contract_cases(rec):
    """迭代19-R19-B3：selftest 结构化结果契约 + plain 机读结果契约的负例/正控。"""
    runner = _load_tool("run_gate_selftests")
    ce = _load_tool("ci_entry")
    tmp = tempfile.mkdtemp(prefix="t125_r19b3_")
    old_root = runner.ROOT
    old_key = os.environ.pop(KEY_REF, None)
    try:
        base = pathlib.Path(tmp)
        (base / "tools" / "gate").mkdir(parents=True)
        (base / "tools" / "__init__.py").write_text("", encoding="utf-8")
        (base / "tools" / "gate" / "__init__.py").write_text("", encoding="utf-8")
        # neg1: 全模块 os._exit(0)（旧 runner rc==0 就 pass → 54/54 假绿）
        (base / "tools" / "gate" / "fake_exit0_selftest.py").write_text(
            "import os\nos._exit(0)\n", encoding="utf-8")
        # neg2: 零输出 rc=0
        (base / "tools" / "gate" / "fake_noout_selftest.py").write_text(
            "def main():\n    return 0\n", encoding="utf-8")
        # neg3: 只打印旧 marker（无结构化结果行）
        (base / "tools" / "gate" / "fake_marker_selftest.py").write_text(
            "print('SUMMARY selftests total=54 pass=54 fail=0')\n", encoding="utf-8")
        # pos: 正常 CASE 行 → 结构化结果 pass
        (base / "tools" / "gate" / "fake_pass_selftest.py").write_text(
            "def main():\n    print('CASE a PASS')\n    print('CASE b PASS')\n"
            "    print('FAKE total=2 pass=2 fail=0')\n    return 0\n", encoding="utf-8")
        runner.ROOT = tmp

        def _run_only(name):
            with contextlib.redirect_stdout(io.StringIO()) as buf:
                r = runner.main(["--only", name])
            return r, buf.getvalue()

        rc_exit0, out_exit0 = _run_only("fake_exit0_selftest")
        rec("r19b3_runner_exit0_no_result_is_fail",
            rc_exit0 == 1 and "fail=1" in out_exit0 and "pass=0" in out_exit0,
            out_exit0.strip()[-160:])
        rc_noout, out_noout = _run_only("fake_noout_selftest")
        rec("r19b3_runner_zero_output_is_fail",
            rc_noout == 1 and "fail=1" in out_noout, out_noout.strip()[-160:])
        rc_marker, out_marker = _run_only("fake_marker_selftest")
        rec("r19b3_runner_marker_only_is_fail",
            rc_marker == 1 and "pass=0" in out_marker, out_marker.strip()[-160:])
        rc_pass, out_pass = _run_only("fake_pass_selftest")
        rec("r19b3_runner_real_cases_pass",
            rc_pass == 0 and "pass=1" in out_pass and "cases_total=2" in out_pass,
            out_pass.strip()[-160:])

        # plain 步骤机读结果契约：只打印 marker → fail；零输出 → unverified；合规 payload → pass
        orig_run = ce._run

        def _mk(out, rc):
            return {"spawn_error": None, "timed_out": False, "rc": rc, "out": out, "err": ""}

        def _good_payload():
            body = {"schema": "gate-step-result-1", "step": "baseline_check", "total": 2,
                    "pass": 2, "fail": 0, "unverified": 0, "rc": 0, "status": "pass",
                    "complete": True, "extra": {}, "reason": ""}
            body["digest"] = hashlib.sha256(json.dumps(
                body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest()
            return "GATE_STEP_RESULT " + json.dumps(
                body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

        try:
            ce._run = lambda a, t: _mk("[baseline] OK 「stub」行一致（2）\n", 0)
            _r, rc1 = ce._plain("baseline_check", ["tools/gen_baseline.py", "--check"], False, 10)
            rec("r19b3_plain_marker_only_stub_fail",
                rc1 == 1 and any(x.get("status") == "fail" for x in _r),
                str(_r[0].get("detail"))[:160])
            ce._run = lambda a, t: _mk("", 0)
            _r2, rc2 = ce._plain("baseline_check", ["tools/gen_baseline.py", "--check"], False, 10)
            rec("r19b3_plain_zero_output_not_pass",
                rc2 == 2 and all(x.get("status") != "pass" for x in _r2),
                str(_r2[0].get("detail"))[:160])
            ce._run = lambda a, t: _mk("[baseline] OK 「ok」行一致（2）\n" + _good_payload() + "\n", 0)
            _r3, rc3 = ce._plain("baseline_check", ["tools/gen_baseline.py", "--check"], False, 10)
            rec("r19b3_plain_valid_result_line_pass",
                rc3 == 0 and any(x.get("status") == "pass" for x in _r3),
                str(_r3[0].get("detail"))[:160])
        finally:
            ce._run = orig_run
    finally:
        runner.ROOT = old_root
        if old_key is not None:
            os.environ[KEY_REF] = old_key
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    # R15 hermetic：CI push 下会带 GATE_ANCHOR_SHA/GITHUB_EVENT_PATH（平台锚 a05d86e），
    # 与 B2 用例自造的绑定 fixture 不一致；单测在本地口径跑，先清掉平台锚（用例自己会设/还原）。
    for _k in ("GATE_ANCHOR_SHA", "GITHUB_EVENT_PATH"):
        os.environ.pop(_k, None)
    # 迭代17-fix3：隔离信任等级——CI 可信 env（GATE_CI_TRUSTED=1）下本文件 in-process 用例
    # 会被 B1 fail-closed 拦成 32/124 失败。入口清掉 ambient 信任开关（含本地豁免开关），
    # 由本文件显式声明默认=本地非可信；可信用例（r17b1_trusted_*）自己设 GATE_CI_TRUSTED=1。
    for _k in ("GATE_CI_TRUSTED", "GATE_ALLOW_NO_BASE_SNAPSHOT"):
        os.environ.pop(_k, None)
    # 迭代15-B14：本文件 in-process 契约用例无平台 base 锚 → 显式 local-dev 豁免，
    # 不用默认无锚假绿（B14 base 锚语义由 t12fix4f_selftest 的 git 夹具覆盖）。
    os.environ["GATE_ALLOW_NO_BASE_SNAPSHOT"] = "1"
    cases = []

    def rec(name, ok, detail=""):
        cases.append((name, bool(ok), str(detail)[:200]))

    _static_cases(rec)
    _ci_contract_cases(rec)
    _evidence_contract_cases(rec)
    _runner_classify_cases(rec)
    _r19b3_result_contract_cases(rec)
    _ci_entry_preserve_cases(rec)
    _agg_selftest_clean_clone_case(rec)
    _runner_procgroup_cases(rec)
    _data_subject_probe_procgroup_case(rec)
    _keyed_positive_case(rec)
    _keyed_hit_case(rec)
    _keyed_decl_case(rec)
    _keyed_no_key_case(rec)
    _keyed_clean_positive_case(rec)
    _keyed_policy_overlay_shrink_case(rec)
    _b6_snapshot_cases(rec)
    _trusted_boundary_cases(rec)
    _privacy_rc0_guard_cases(rec)
    _b6_p2_cases(rec)
    failed = [c for c in cases if not c[1]]
    for name, ok, detail in cases:
        print("CASE %-56s %s  %s" % (name, "PASS" if ok else "FAIL", detail))
    print("SUMMARY t12_5 pass=%d fail=%d total=%d" % (len(cases) - len(failed), len(failed), len(cases)))
    return 0 if not failed else 1


if __name__ == "__main__":
    import pathlib as _pl
    _d = _pl.Path(__file__).resolve().parent
    while not (_d / "tools" / "gate" / "step_result.py").exists() and _d != _d.parent:
        _d = _d.parent
    _tp = str(_d / "tools")
    if _tp not in sys.path:
        sys.path.append(_tp)
    from gate.step_result import emit_step_from_rc
    sys.exit(emit_step_from_rc("ci_boundary", main(), total=1))
