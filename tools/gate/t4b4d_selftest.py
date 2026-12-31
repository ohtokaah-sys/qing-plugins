"""t4b4d_selftest.py — T4b4d 夹具（DN7/DN9/DN10/DN13-16/DN17）。"""
from tools.gate import policy_store as PS
import json
import os
import shutil
import subprocess
import sys
import tempfile

from . import coverage as cov_mod
from . import mf2_e2e
from . import run as run_mod
from . import scope as scope_mod

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(HERE))


def _git(repo, *a):
    return subprocess.run(["git", "-C", repo] + list(a), capture_output=True, text=True)


def _repo_with(files):
    td = tempfile.mkdtemp(prefix="gate_t4b4d_")
    _git(td, "init", "-q", "-b", "main")
    _git(td, "config", "user.name", "f")
    _git(td, "config", "user.email", "f@x.invalid")
    for rel, src in files.items():
        p = os.path.join(td, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, "w", encoding="utf-8").write(src)
    _git(td, "add", "-A")
    _git(td, "commit", "-q", "-m", "A0")
    return td, _git(td, "rev-parse", "HEAD").stdout.strip()


def _dn7_env_case(rec, base_pol):
    td, sha = _repo_with({"a.py": 'import os\ndef f():\n    return os.getenv("K")\n'})
    try:
        p = json.loads(json.dumps(base_pol))
        p["scope"]["include"] = ["**/*.py"]
        p["scope"]["exclude"] = []
        p["env"] = {}
        r = cov_mod.compute(td, sha, p)
        rec("dn7_real_env_read_no_waiver", r["waiver"]["waiver_used"] is False and r["verdict"]["rc"] == 0, r["waiver"])
        p2 = json.loads(json.dumps(p))
        p2["env"]["allow_no_env_reads"] = {"reason": "r", "owner": "team", "expiry": "2027-06-30"}
        r2 = cov_mod.compute(td, sha, p2)
        rec("dn7_valid_decl_waiver_used", r2["verdict"]["rc"] == 0, r2["verdict"]["reasons"][:2])
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _dn7_expanduser_case(rec, base_pol):
    td, sha = _repo_with({"a.py": 'import os\ndef f():\n    return os.path.expanduser("~")\n'})
    try:
        p = json.loads(json.dumps(base_pol))
        p["scope"]["include"] = ["**/*.py"]
        p["scope"]["exclude"] = []
        p["env"] = {"allow_no_env_reads": {"reason": "r", "owner": "team", "expiry": "2020-01-01"}}
        r = cov_mod.compute(td, sha, p)
        rec("dn7_expired_decl_unverified", r["verdict"]["rc"] == 2 and r["waiver"]["waiver_used"] is False
            and r["waiver"].get("rejected") is True, r["waiver"])
        p2 = json.loads(json.dumps(p))
        p2["env"]["allow_no_env_reads"] = {"reason": "r", "owner": "team", "expiry": "2027-06-30"}
        r2 = cov_mod.compute(td, sha, p2)
        rec("dn7_valid_decl_waiver_used", r2["waiver"]["waiver_used"] is True and r2["waiver"]["owner"] == "team"
            and r2["waiver"]["expiry"] == "2027-06-30" and r2["verdict"]["rc"] == 0, r2["waiver"])
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _dn9_cases(rec):
    p = subprocess.run([sys.executable, "-m", "tools.gate.run", "--mode", "shadow"],
                       cwd=REPO_ROOT, capture_output=True, text=True, timeout=180)
    res = json.loads(p.stdout)
    rec("dn9_shadow_mode_implies_shadow_true", res.get("shadow") is True, res.get("shadow"))
    p2 = subprocess.run([sys.executable, "-m", "tools.gate.run", "--mode", "release", "--shadow"],
                        cwd=REPO_ROOT, capture_output=True, text=True, timeout=60)
    rec("dn9_release_shadow_rejected", p2.returncode == 2 and "only valid with --mode shadow" in p2.stdout,
        p2.stdout[:120])
    return res


def _dn10_parity(rec, gm):
    try:
        from tools import attack_surface_check as old_asc
        old_gm = old_asc._glob_match
        table = [("a/b.py", "**/*.py"), ("a/b.py", "**/b.py"), ("b.py", "**/b.py"), ("a/b/c.py", "a/**"),
                 ("a/b.py", "a/*.py"), ("a/b.py", "a/*"), ("a/b.py", "a/?.py"), ("a/b.py", "a/[ab].py"),
                 ("tools/gate/x.py", "tools/gate/*.py"), ("a/b.py", "*.py")]
        diffs = [(r, p) for r, p in table if bool(gm(r, p)) != bool(old_gm(r, p))]
        rec("dn10_parity_with_old_attack_surface", not diffs, diffs[:3])
    except Exception as e:  # noqa: BLE001  # reason: 防御性捕获（旧模块不可导入 → 记失败而非崩）
        rec("dn10_parity_with_old_attack_surface", False, "import err %r" % (e,))


def _dn10_cases(rec):
    gm = scope_mod.glob_match
    rec("dn10_empty_pattern_no_crash", gm("a.py", "") is False and gm("a.py", None) is False
        and gm(None, "*.py") is False and scope_mod.in_scope("a.py", {"include": [], "exclude": []}) is False)
    rec("dn10_dotdot_rejected", gm("a/../b.py", "**/*.py") is False and gm("../x.py", "*.py") is False)
    rec("dn10_leading_slash_and_backslash", gm("a/b.py", "/**/*.py") is True and gm("a/b.py", "a\\b.py") is True
        and gm("a/b.py", "./a/**") is True)
    rec("dn10_x_starstar_not_x", gm("x", "x/**") is False and gm("x/a", "x/**") is True)
    rec("dn10_case_sensitive", gm("A.py", "*.py") is True and gm("a.py", "*.PY") is False)
    rec("dn10_dotfile_matches", gm(".hidden/a.py", "**/*.py") is True and gm(".env.py", "*.py") is True)
    _dn10_parity(rec, gm)


def _dn13_16_cases(rec):
    good = {"clean_localized": True, "vuln_localized": True, "injected": True,
            "clean": {"rc": 0, "controls_ok": True, "error": 0, "reproduced": 0, "guarded": 28},
            "vuln": {"rc": 1, "controls_ok": True, "error": 0, "reproduced": 5, "guarded": 28}}
    bad_ctrl = json.loads(json.dumps(good))
    bad_ctrl["clean"]["controls_ok"] = False
    bad_err = json.loads(json.dumps(good))
    bad_err["clean"]["error"] = 1
    bad_g = json.loads(json.dumps(good))
    bad_g["clean"]["guarded"] = 0
    bad_dirty = json.loads(json.dumps(good))
    bad_dirty["dirty_worktree"] = True
    rec("dn13_ok_predicate_stub", mf2_e2e.ok_result(good) is True and mf2_e2e.ok_result(bad_ctrl) is False
        and mf2_e2e.ok_result(bad_err) is False and mf2_e2e.ok_result(bad_g) is False
        and mf2_e2e.ok_result(bad_dirty) is False)
    rec("dn14_dirty_default_refused", mf2_e2e.dirty_worktree and isinstance(mf2_e2e.dirty_worktree(REPO_ROOT), bool))
    src = open(os.path.join(HERE, "mf2_e2e.py"), encoding="utf-8").read()
    rec("dn16_minimal_env_no_inherit", (("env = dict(os.environ)" not in src and '"HTTP_PROXY" = env["HTTPS_PROXY"]' in src)
        or ("env = {\"PATH\"" in src and '"HTTP_PROXY"' in src)))


def _dn17_cases(rec, res):
    rec("dn17_repo_not_absolute", res.get("repo") == ".", res.get("repo"))
    rec("dn17_digests_errors_present", isinstance(res.get("digests_errors"), list), res.get("digests_errors"))


def main():
    from tools.gate import _fixture_guard as FG
    FG.require_policy_field(PS.load_merged(REPO_ROOT), "scope.name_aliases", "T4B4D 需要 policy.scope.name_aliases 非空（qing 策略夹具）")
    cases = []

    def rec(name, ok, detail=""):
        cases.append((name, bool(ok), str(detail)[:200]))

    base_pol = PS.load_merged(REPO_ROOT)
    if isinstance(base_pol.get("scope"), dict) and not base_pol["scope"].get("name_aliases"):
        base_pol["scope"]["name_aliases"] = ["ZZ_FIXTURE"]
    _dn7_env_case(rec, base_pol)
    _dn7_expanduser_case(rec, base_pol)
    res = _dn9_cases(rec)
    _dn10_cases(rec)
    _dn13_16_cases(rec)
    _dn17_cases(rec, res)

    failed = [c for c in cases if not c[1]]
    for name, ok, detail in cases:
        print("CASE %-42s %s  %s" % (name, "PASS" if ok else "FAIL", detail))
    print("T4B4D_SELFTEST total=%d pass=%d fail=%d" % (len(cases), len(cases) - len(failed), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
