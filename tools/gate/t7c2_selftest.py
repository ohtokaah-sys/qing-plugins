"""t7c2_selftest — T7c2：合成仓黑盒 ci_entry --repo --profile + 浅克隆 + providers 收口。"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
if REPO not in sys.path:
    sys.path.append(REPO)

from tools.gate import blackbox as BB  # noqa: E402

import importlib.util  # noqa: E402

from tools.gate import _fixture_guard as _FG  # noqa: E402

_FG.require(["tests/generalization/gen_blackbox_repos.py"],
            "T7C2 需要 tests/generalization/gen_blackbox_repos.py 夹具")

_spec = importlib.util.spec_from_file_location(
    "gen_blackbox_repos", os.path.join(REPO, "tests", "generalization", "gen_blackbox_repos.py"))
GEN = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(GEN)


def _git(root, *a, email="dev@alpha.example"):
    return subprocess.run(["git", "-C", root, "-c", "user.name=dev", "-c", "user.email=" + email] + list(a),
                          capture_output=True, text=True)


def _commit(root, rel, content, email):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    open(p, "wb").write(content if isinstance(content, bytes) else content.encode())
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "x", email=email)


def _clean_cases(rec, tmp):
    repos = GEN.generate(os.path.join(tmp, "clean"), seed=11)
    oks = [BB.run(r) for r in repos]
    rec("clean6_all_pass", len(oks) == 6 and all(o["rc"] == 0 and o["status"] == "pass" for o in oks),
        [(o["rc"], o["status"]) for o in oks])
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    cp = subprocess.run([sys.executable, "-B", os.path.join(REPO, "tools", "ci_entry.py"),
                         "--repo", repos[0], "--json"], capture_output=True, text=True, env=env, timeout=120)
    try:
        jd = json.loads(cp.stdout)
    except ValueError:
        jd = {}
    rec("ci_entry_repo_json_rc0", cp.returncode == 0 and jd.get("schema") == "gate-blackbox-1"
        and jd.get("status") == "pass", cp.stdout[:120])
    return repos


def _fail_case(rec, tmp, repos, tag, check_id, mutator):
    r = os.path.join(tmp, tag)
    shutil.copytree(repos[0], r)
    email = "dev@%s.example" % os.path.basename(repos[0])
    mutator(r, email)
    o = BB.run(r)
    hit = any(c["id"] == check_id and c["status"] == "fail" for c in o["checks"])
    rec(tag, o["rc"] == 1 and hit, (o["rc"], o["checks"]))


def _scope_mut(r, em):
    ovp = os.path.join(r, "profile", "qing", "policy_overlay.json")
    ov = json.load(open(ovp))
    del ov["scope"]["exclude"][0]["owner"]
    json.dump(ov, open(ovp, "w"))
    _commit(r, "src/noop.txt", "x\n", em)


def _violation_cases(rec, tmp, repos):
    _fail_case(rec, tmp, repos, "viol_env_undeclared_rc1", "env-declared",
               lambda r, em: _commit(r, "src/bad.py", 'import os\nX = os.environ["UNREG_VAR"]\n', em))
    _fail_case(rec, tmp, repos, "viol_alias_rc1", "name",
               lambda r, em: _commit(r, "src/al.py", 'S = "ZZ_ALIAS"\n', em))
    tok = "gh" + "p_" + "A" * 40
    _fail_case(rec, tmp, repos, "viol_secret_rc1", "secret-literal",
               lambda r, em: _commit(r, "src/sec.py", 'T = "%s"\n' % tok, em))
    _fail_case(rec, tmp, repos, "viol_scope_missing_owner_rc1", "scope", _scope_mut)


def _unverified_cases(rec, tmp, repos):
    email = "dev@%s.example" % os.path.basename(repos[0])
    r = os.path.join(tmp, "v_js")
    shutil.copytree(repos[0], r)
    ovp = os.path.join(r, "profile", "qing", "policy_overlay.json")
    ov = json.load(open(ovp))
    ov["scope"]["include"].append("**/*.js")
    json.dump(ov, open(ovp, "w"))
    _commit(r, "src/a.js", "const x = 1;\n", email)
    o = BB.run(r)
    rec("viol_js_no_adapter_rc2", o["rc"] == 2
        and any(c["id"] == "coverage" and c["status"] == "unverified" for c in o["checks"]), o["checks"][:2])
    r = os.path.join(tmp, "v_gbk")
    shutil.copytree(repos[0], r)
    _commit(r, "src/gbk.py", "x='中文'\n".encode("gbk"), email)
    rec("viol_gbk_rc2", BB.run(r)["rc"] == 2, "")
    r = os.path.join(tmp, "v_nopol")
    shutil.copytree(repos[0], r)
    os.unlink(os.path.join(r, "gate-policy.json"))
    o = BB.run(r)
    rec("no_policy_rc2", o["rc"] == 2 and any("policy-unverified" in p for p in o["problems"]), o["problems"][:1])
    r = os.path.join(tmp, "v_gitlab")
    shutil.copytree(repos[0], r)
    pp = os.path.join(r, "gate-policy.json")
    pol = json.load(open(pp))
    pol["repo"]["provider"] = "gitlab"
    json.dump(pol, open(pp, "w"))
    o = BB.run(r)
    rec("provider_gitlab_rc2", o["rc"] == 2
        and any("provider-unsupported" in p and "gitlab" in p for p in o["problems"]),
        o["problems"][:1])


def _clone_cases(rec, tmp, repos):
    sh = os.path.join(tmp, "shallow")
    subprocess.run(["git", "clone", "-q", "--depth", "1", "file://" + repos[1], sh], check=True)
    o = BB.run(sh)
    rec("shallow_rc2_no_false_pass", o["rc"] == 2 and any("ANCHOR_SHALLOW_DETECTED" in p for p in o["problems"]),
        (o["rc"], o["problems"][:1]))
    em = os.path.join(tmp, "empty")
    os.makedirs(em)
    subprocess.run(["git", "-C", em, "init", "-q"], check=True)
    rec("empty_rc2_clone_shape", BB.run(em)["rc"] == 2, "")
    bare = os.path.join(tmp, "bare.git")
    subprocess.run(["git", "clone", "-q", "--bare", repos[1], bare], check=True)
    rec("bare_rc2_clone_shape", BB.run(bare)["rc"] == 2, "")


def _shallow_subject(rec, tmp):
    sh = os.path.join(tmp, "gate_shallow")
    subprocess.run(["git", "clone", "-q", "--depth", "1", "file://" + REPO, sh], check=True)
    sj = os.path.join(tmp, "gate_shallow_subj")
    shutil.copytree(sh, sj)
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    sh_head = subprocess.run(["git", "-C", sh, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    rr = subprocess.run([sys.executable, "-B", "-m", "tools.gate.run", "--repo", ".", "--mode", "local-audit",
                         "--base", "HEAD", "--head", sh_head, "--subject", sj], capture_output=True, text=True,
                        cwd=sh, env=env, timeout=240)
    try:
        rj = json.loads(rr.stdout)
    except ValueError:
        rj = {}
    counts = rj.get("counts") or {}
    rec("shallow_subject_rc2_fail_closed",
        rr.returncode == 2 and counts.get("fail", 0) == 0 and counts.get("unverified", 0) > 0,
        (rr.returncode, counts, rr.stderr[-120:]))


def _providers_e2e(rec):
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    pe = subprocess.run([sys.executable, "-B", os.path.join(REPO, "tests", "generalization", "test_providers_e2e.py")],
                        capture_output=True, text=True, cwd=REPO, env=env, timeout=180)
    rec("providers_e2e_old_chain_rc0", pe.returncode == 0, (pe.stdout or pe.stderr)[-140:])


def main():
    from tools.gate import _fixture_guard as FG
    FG.require(["tests/generalization/gen_blackbox_repos.py"], "T7C2 需要 tests/generalization/gen_blackbox_repos.py 夹具")
    results = []

    def rec(name, ok, detail=""):
        results.append((name, bool(ok), detail))
        print("%s %s %s" % ("PASS" if ok else "FAIL", name, str(detail)[:170]))

    tmp = tempfile.mkdtemp(prefix="t7c2_")
    repos = _clean_cases(rec, tmp)
    _violation_cases(rec, tmp, repos)
    _unverified_cases(rec, tmp, repos)
    _clone_cases(rec, tmp, repos)
    _shallow_subject(rec, tmp)
    _providers_e2e(rec)
    shutil.rmtree(tmp, ignore_errors=True)
    npass = sum(1 for _n, ok, _d in results if ok)
    print("T7C2_SELFTEST total=%d pass=%d fail=%d" % (len(results), npass, len(results) - npass))
    return 0 if npass == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
