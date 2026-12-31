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


def _fixture_rich_overlay():
    """B12：最小 profile 覆盖 slug/name_aliases/scope/asset/verdicts + env 段（供 trustroot_gate 消费）。"""
    q = json.load(open(os.path.join(ROOT, "profile", "qing", "policy_overlay.json"), encoding="utf-8"))
    q.update(repo={"slug": "acme/widget"},
             contract={"production_assets": ["fixture_asset.txt"]},
             verdicts={"unverified_exit_code": 1})
    q["scope"] = dict(q.get("scope") or {})
    q["scope"]["name_aliases"] = ["fixture-alias-xyz"]
    q["scope"]["include"] = ["fixture_inc/**"]
    q["scope"]["exclude"] = [
        {"glob": "tests/**", "owner": "o", "reason": "r", "expiry": "2027-06-30"},
        {"glob": "fixture_excl/**", "owner": "o", "reason": "r", "expiry": "2027-06-30"},
    ]
    q["env"] = {
        "allow_passwd_files": [],
        "allow_dynamic": {"reason": "fixture", "validation": "fixture", "files": ["fixture_dyn.py"]},
        "env_policy": [{"name": "GATE_POLICY_OVERRIDE", "reason": "fixture", "validation": "fixture"}],
        "expanduser_policy": [],
    }
    td = tempfile.mkdtemp(prefix="b12-prof-")
    with open(os.path.join(td, "policy_overlay.json"), "w", encoding="utf-8") as f:
        json.dump(q, f, ensure_ascii=False)
    return td


def test_b12_policy_readers_consume_profile_override():
    """B12：6 个独立 policy 读取点（privacy_scan/declarations/attack_surface/portability_literals/
    trustroot_gate/meta_r3）在合法 --profile 下读物化 override，不再走默认 policy 文件。"""
    td = _fixture_rich_overlay()
    try:
        sys.path.append(ROOT)
        from tools import ci_entry
        path, err = ci_entry._prepare_profile_override(td)
        assert path and not err, err
        _ov = json.load(open(path, encoding="utf-8"))
        _ov["env"]["env_policy"].append({"name": "B12_FIXTURE_GUARD",
                                          "reason": "profile override reader test fixture",
                                          "validation": "unit-test only"})
        with open(path, "w", encoding="utf-8") as f:
            json.dump(_ov, f, ensure_ascii=False)
        code = (
            "import sys, os, json, importlib.util\n"
            "ROOT=os.getcwd(); sys.path.insert(0, ROOT); sys.path.insert(0, os.path.join(ROOT,'tools'))\n"
            "import privacy_scan, gen_declarations, attack_surface_check, check_portability_literals, trustroot_gate\n"
            "sp=importlib.util.spec_from_file_location('r3m', os.path.join(ROOT,'tests/meta/test_r3_invariants.py'))\n"
            "m=importlib.util.module_from_spec(sp); sp.loader.exec_module(m)\n"
            "sc,err=attack_surface_check._load_scope_policy(ROOT)\n"
            "lits,_=check_portability_literals._deploy_literals(ROOT)\n"
            "tr=trustroot_gate.load_policy(os.path.join(ROOT,'tools','trustroot_env_policy.yaml'))\n"
            "print(json.dumps({'priv':'acme' in privacy_scan._allow_literals(),\n"
            " 'decl':gen_declarations._policy_aliases(), 'att_inc':(sc or {}).get('include'),\n"
            " 'port':'acme' in (lits or []), 'tr_reg':sorted(tr[0].keys()), 'tr_rc':tr[3],\n"
            " 'r3':sorted(m._excluded_dirs(ROOT))}))\n")
        r = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True,
                           env=_env(GATE_POLICY_OVERRIDE=path), timeout=90)
        assert r.returncode == 0, r.stderr[-600:]
        got = json.loads(r.stdout.strip().splitlines()[-1])
        assert got["priv"] is True, got
        assert got["decl"] == ["fixture-alias-xyz"], got
        assert got["att_inc"] == ["fixture_inc/**"], got
        assert got["port"] is True, got
        assert got["tr_reg"] and got["tr_rc"] == 0 and "B12_FIXTURE_GUARD" in got["tr_reg"], got
        assert "fixture_excl" in got["r3"], got
        os.unlink(path)
        os.rmdir(os.path.dirname(path))
    finally:
        shutil.rmtree(td, ignore_errors=True)


def test_b12_ci_steps_no_longer_profile_unconsumed():
    """B12：PROFILE_AWARE 扩到 10 步；合法 profile 下不再出现 *.profile-unconsumed。
    (generalization/attack_battery 为夹具仓 runner，留作残余并在 R15-b12 报告列明)"""
    sys.path.append(ROOT)
    from tools import ci_entry
    assert set(ci_entry.PROFILE_AWARE) == {
        "ci_checks", "name_hygiene", "manifest_check", "privacy_scan", "declarations",
        "attack_surface", "trustroot_gate", "gate_selftests", "portability_literals", "meta_r3"}
    td = _fixture_rich_overlay()
    try:
        for step in ("privacy_scan", "declarations", "portability_literals"):
            r = _run(["--only", step, "--profile", td, "--json"], timeout=240)
            d = json.loads(r.stdout)
            assert not [c for c in d["checks"] if c["name"].endswith(".profile-unconsumed")], (step, d["checks"][:4])
            assert "profile" in d, (step, d.get("profile"))
    finally:
        shutil.rmtree(td, ignore_errors=True)


def test_default_qing_unchanged():
    r = _run(["--only", "privacy_scan", "--json"])
    d = json.loads(r.stdout)
    assert "profile" not in d
    assert not [c for c in d["checks"] if c["name"].endswith(".profile-unconsumed")]
