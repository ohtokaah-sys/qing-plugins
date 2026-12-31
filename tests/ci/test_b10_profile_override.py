"""B10：ci_entry --profile DIR 主链消费 + 不合法显式拒绝（rc2）+ 残余步骤显式 unverified。"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _env(**extra):
    env = dict(os.environ)
    env["PYTHONPATH"] = ROOT + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    env.update(extra)
    return env


def _run(args, timeout=180):
    return subprocess.run([sys.executable, "tools/ci_entry.py"] + args, cwd=ROOT,
                          capture_output=True, text=True, env=_env(), timeout=timeout)


def _fixture_overlay(**over):
    q = json.load(open(os.path.join(ROOT, "profile", "qing", "policy_overlay.json"), encoding="utf-8"))
    q.update(over)
    td = tempfile.mkdtemp(prefix="b10-prof-")
    with open(os.path.join(td, "policy_overlay.json"), "w", encoding="utf-8") as f:
        json.dump(q, f, ensure_ascii=False)
    return td


def test_missing_profile_dir_rc2():
    r = _run(["--only", "privacy_scan", "--profile", "/tmp/b10-no-such-profile", "--json"])
    assert r.returncode == 2 and "ERROR --profile" in r.stderr


def test_bad_overlay_rc2():
    td = tempfile.mkdtemp(prefix="b10-bad-")
    with open(os.path.join(td, "policy_overlay.json"), "w", encoding="utf-8") as f:
        json.dump({"identity": {}}, f)
    r = _run(["--only", "privacy_scan", "--profile", td, "--json"])
    assert r.returncode == 2 and "profile" in r.stderr


def test_ci_checks_consumes_profile_override():
    td = _fixture_overlay(contract={"ci_packages": "ci/fixture_packages.json"})
    try:
        r = _run(["--only", "ci_checks", "--profile", td, "--json"])
        assert "profile packages missing: ci/fixture_packages.json" in r.stdout, r.stdout[-500:]
    finally:
        shutil.rmtree(td, ignore_errors=True)


def test_slug_asset_threshold_via_unified_env_override():
    base = json.load(open(os.path.join(ROOT, "gate-policy.json"), encoding="utf-8"))
    td = _fixture_overlay(repo={"slug": "acme/widget"},
                          contract={"production_assets": ["fixture_asset.txt"]},
                          verdicts={"unverified_exit_code": 1})
    try:
        sys.path.append(ROOT)
        from tools import ci_entry
        path, err = ci_entry._prepare_profile_override(td)
        assert path and not err, err
        code = ("import json;"
                "from tools.gate.compiled_policy import compile_policy;"
                "from tools.gate import policy as pol;"
                "p=dict(compile_policy(repo_root='.'));"
                "q=pol.load_file('gate-policy.json');"
                "print(json.dumps({'slug':p['repo']['slug'],"
                "'assets':p['contract']['production_assets'],"
                "'thr':p['verdicts']['unverified_exit_code'],"
                "'lslug':q.get('repo')['slug']}))")
        r = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True,
                           env=_env(GATE_POLICY_OVERRIDE=path), timeout=60)
        assert r.returncode == 0, r.stderr[-400:]
        got = json.loads(r.stdout.strip().splitlines()[-1])
        assert got["slug"] == "acme/widget" and got["lslug"] == "acme/widget", got
        assert got["assets"] == ["fixture_asset.txt"], got
        assert got["thr"] == 1, got
        # 默认（无 env）不被污染
        r2 = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True,
                            env=_env(), timeout=60)
        d2 = json.loads(r2.stdout.strip().splitlines()[-1])
        assert d2["slug"] == base["repo"]["slug"] and d2["thr"] == base["verdicts"]["unverified_exit_code"], d2
        os.unlink(path)
        os.rmdir(os.path.dirname(path))
    finally:
        shutil.rmtree(td, ignore_errors=True)


def test_unconsumed_policy_step_alarms_unverified():
    td = _fixture_overlay()
    try:
        r = _run(["--only", "privacy_scan", "--profile", td, "--json"])
        d = json.loads(r.stdout)
        assert r.returncode == 2 and d["rc"] == 2
        recs = [c for c in d["checks"] if c["name"] == "privacy_scan.profile-unconsumed"]
        assert recs and recs[0]["status"] == "unverified"
    finally:
        shutil.rmtree(td, ignore_errors=True)


def test_default_qing_unchanged():
    r = _run(["--only", "privacy_scan", "--json"])
    d = json.loads(r.stdout)
    assert "profile" not in d
    assert not [c for c in d["checks"] if c["name"].endswith(".profile-unconsumed")]
