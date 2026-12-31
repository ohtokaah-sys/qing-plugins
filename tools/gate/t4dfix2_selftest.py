"""t4dfix2_selftest.py — T4d-fix2 夹具（MU-6/7/11/13/16 + P2-3/P2-5）。"""
import os
import shutil
import subprocess
import sys
import tempfile

from . import approval as ap
from .checks import schema_fields_consumed as chk_fields
from .checks import schema_single as chk_single
from . import registry as registry_mod
from . import run as run_mod
from . import t4c1_selftest as t4c1

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(HERE))


def _g(repo, *a):
    return subprocess.run(["git", "-C", repo] + list(a), capture_output=True, text=True)


def _gok(repo, *a):
    r = _g(repo, *a)
    if r.returncode != 0:
        raise RuntimeError("git %r: %s" % (a, r.stderr[-160:]))
    return r.stdout.strip()


def _mu6_cases(rec):
    cases = {
        "join": 'import os\np = "".join(["gate-", "policy.json"])\nopen(p)\n',
        "percent": 'p = "gate-%s.json" % "policy"\nopen(p)\n',
        "alias_open": 'from builtins import open as o\no("gate-policy.json")\n',
        "format": 'p = "gate-{}.json".format("policy")\nopen(p)\n',
    }
    for name, src in cases.items():
        rec("mu6_%s_caught" % name, bool(chk_single.scan_source(src, "tools/gate/x.py")), name)
    td = tempfile.mkdtemp(prefix="gate_t4df2_")
    try:
        os.makedirs(os.path.join(td, "tools", "gate", "sub"), exist_ok=True)
        open(os.path.join(td, "tools", "gate", "sub", "policy.py"), "w").write('open("gate-policy.json")\n')
        hits = chk_single.scan(td)
        rec("mu6_subdir_policy_not_whitelisted", len(hits) == 1, hits)
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _mu7_cases(rec):
    r = chk_fields.run(REPO_ROOT)
    # T5c3：gate.env_policy 真实消费 8 字段后 MF-12 未消费剩 3（T6：provider/ratchet/remote_url）
    rec("mu7_real_repo_fields_0_all_consumed",
        (r["fields"] or []) == [], r["fields"])  # advisory T6a：MF-12 未消费字段清零
    td = tempfile.mkdtemp(prefix="gate_t4df2_f_")
    try:
        os.makedirs(os.path.join(td, "tools", "gate", "schema"), exist_ok=True)
        shutil.copy2(os.path.join(REPO_ROOT, "tools/gate/schema/policy-1.0.json"),
                     os.path.join(td, "tools/gate/schema/policy-1.0.json"))
        open(os.path.join(td, "tools", "gate", "evil.py"), "w", encoding="utf-8").write(
            'def f():\n    d = {"allow_dynamic": 1, "validation": "x"}\n    x = d.get("validation")\n'
            '    y = local.get("allow_dynamic")\n    return x, y, d\n')
        r2 = chk_fields.run(td)
        rec("mu7_plain_dict_key_not_consumed", "allow_dynamic" in r2["fields"] and "validation" in r2["fields"],
            r2["fields"][:4])
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _mu11_cases(rec):
    pol = {"governance": {"owners": ["owner1"]}, "repo": {"slug": "o/r"}}
    ev = {"pull_request": {"number": 3, "user": {"login": "owner1"}, "base": {"sha": "a" * 40, "ref": "refs/heads/main"},
                           "head": {"sha": "b" * 40}}}
    td = tempfile.mkdtemp(prefix="gate_t4df2_a_")
    try:
        _gok(td, "init", "-q", "-b", "main")
        _gok(td, "config", "user.name", "f")
        _gok(td, "config", "user.email", "f@x.invalid")
        open(os.path.join(td, "gate-policy.json"), "w").write("{}")
        _gok(td, "add", "-A")
        _gok(td, "commit", "-q", "-m", "base")
        base = _gok(td, "rev-parse", "HEAD")
        open(os.path.join(td, "gate-policy.json"), "w").write('{"x":1}')
        _gok(td, "add", "-A")
        _gok(td, "commit", "-q", "-m", "cand")
        head = _gok(td, "rev-parse", "HEAD")
        ev["pull_request"]["base"]["sha"] = base
        ev["pull_request"]["head"]["sha"] = head
        r = ap.decide_control_change(td, base, head, ev, pol)
        rec("mu11_author_is_owner_not_approved", r["status"] == "unverified" and r["source"] == "author-is-owner",
            r)
        ev2 = {"pull_request": {"number": 3, "user": {"login": "stranger"}, "base": {"sha": base, "ref": "refs/heads/main"},
                                "head": {"sha": head}}}
        revs = [{"state": "APPROVED", "user": {"login": "owner1"}, "commit_id": head},
                {"state": "CHANGES_REQUESTED", "user": {"login": "owner1"}, "commit_id": head}]
        r2 = ap.decide_control_change(td, base, head, ev2, pol, token="t",
                                      transport=lambda u, h, t: (200, __import__("json").dumps(revs).encode()))
        rec("mu11_changes_requested_overrides", r2["status"] == "unverified", r2["reasons"][:1])
        stale = [{"state": "APPROVED", "user": {"login": "owner1"}, "commit_id": "c" * 40}]
        r3 = ap.decide_control_change(td, base, head, ev2, pol, token="t",
                                      transport=lambda u, h, t: (200, __import__("json").dumps(stale).encode()))
        rec("mu11_stale_commit_not_approved", r3["status"] == "unverified", r3["reasons"][:1])
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _mu13_case(rec):
    wf = open(os.path.join(REPO_ROOT, ".github", "workflows", "gate.yml"), encoding="utf-8").read()
    ok = ("GATE_GH_TOKEN" in wf and "pull_request.number" in wf and "user.login" in wf
          and "pull-requests: read" in wf and not t4c1.audit_workflow(wf))
    rec("mu13_workflow_approval_reachable", ok, t4c1.audit_workflow(wf)[:2])


def _mu16_case(rec):
    td = tempfile.mkdtemp(prefix="gate_t4df2_r_")
    try:
        _gok(td, "init", "-q", "-b", "main")
        _gok(td, "config", "user.name", "f")
        _gok(td, "config", "user.email", "f@x.invalid")
        os.makedirs(os.path.join(td, "src"), exist_ok=True)
        os.makedirs(os.path.join(td, "tools", "gate"), exist_ok=True)
        open(os.path.join(td, "src", "app.py"), "w").write("print(1)\n")
        open(os.path.join(td, "tools", "gate", "keep.txt"), "w").write("k\n")
        _gok(td, "add", "-A")
        _gok(td, "commit", "-q", "-m", "base")
        base = _gok(td, "rev-parse", "HEAD")
        os.makedirs(os.path.join(td, "tools", "gate"), exist_ok=True)
        _gok(td, "mv", "src/app.py", "tools/gate/app.py")
        _gok(td, "add", "-A")
        _gok(td, "commit", "-q", "-m", "rename into control path")
        head = _gok(td, "rev-parse", "HEAD")
        files = ap.changed_files(td, base, head)
        ev = {"pull_request": {"number": 1, "user": {"login": "someone"}, "base": {"sha": base, "ref": "refs/heads/main"},
                               "head": {"sha": head}}}
        r = ap.decide_control_change(td, base, head, ev, {"governance": {"owners": ["o"]}})
        rec("mu16_rename_into_control_mixed_change", files is not None and "src/app.py" in files
            and r["mixed_change"] is True, (files, r["reasons"][:1]))
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _p2_cases(rec):
    s, rc, _ = run_mod._validate({"status": "pass", "rc": 2}, 2)
    rec("p23_pass_with_unverified_code_rejected", s == "error", (s, rc))
    td = tempfile.mkdtemp(prefix="gate_t4df2_reg_")
    try:
        open(os.path.join(td, "bad.py"), "w").write(
            'GATE_CONTRACT = {"id": 123, "consumes": "x", "requires": [], "selftest": '
            '"tools.gate.t4dfix2_selftest:main", "alive_probe": "p", "blocking": True, "profile_required": False}\n'
            'def run(repo_root="."):\n    return {}\n')
        d = registry_mod.discover(td)
        rec("p25_registry_id_consumes_types", any("consumes/requires" in e or "id" in e for e in d["errors"]),
            d["errors"][:1])
    finally:
        shutil.rmtree(td, ignore_errors=True)


def main():
    from tools.gate import _fixture_guard as FG
    FG.require([".github/workflows/gate.yml"], "T4DFIX2 需要 .github/workflows/gate.yml 夹具")
    cases = []

    def rec(name, ok, detail: object = ""):
        cases.append((name, bool(ok), str(detail)[:200]))

    _mu6_cases(rec)
    _mu7_cases(rec)
    _mu11_cases(rec)
    _mu13_case(rec)
    _mu16_case(rec)
    _p2_cases(rec)

    failed = [c for c in cases if not c[1]]
    for name, ok, detail in cases:
        print("CASE %-44s %s  %s" % (name, "PASS" if ok else "FAIL", detail))
    print("T4DFIX2_SELFTEST total=%d pass=%d fail=%d" % (len(cases), len(cases) - len(failed), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
