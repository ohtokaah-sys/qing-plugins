#!/usr/bin/env python3
"""t12fix6b_selftest.py — T12-6b 残余夹具：内核形状中立 / patterns 资产策略化 / gen_synthetic schema / stranger 整 gate。"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

from . import policy as policy_mod
from . import schema as schema_mod
from .checks import kernel_shape_neutral as KSN

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))


def _g(d, *a):
    return subprocess.run(["git", "-C", d] + list(a), capture_output=True, text=True, check=True).stdout.strip()


def _mini_root(tmp):
    root = os.path.join(tmp, "kernel")
    os.makedirs(os.path.join(root, "tools", "gate"), exist_ok=True)
    os.makedirs(os.path.join(root, "packages", "demo", "tests"), exist_ok=True)
    shutil.copy2(os.path.join(REPO, "gate-policy.json"), os.path.join(root, "gate-policy.json"))
    shutil.copytree(os.path.join(REPO, "profile"), os.path.join(root, "profile"))
    open(os.path.join(root, "tools", "gate", "core.py"), "w", encoding="utf-8").write("X = 1\n")
    open(os.path.join(root, "packages", "demo", "plugin.py"), "w", encoding="utf-8").write("Y = 2\n")
    return root


def _check_kernel(rec, tmp):
    root = _mini_root(tmp)
    r0 = KSN.run(root)
    rec("kernel_clean_pass", r0["status"] == "pass" and r0["rc"] == 0, r0["detail"])
    pol = json.loads(open(os.path.join(root, "gate-policy.json"), encoding="utf-8").read())
    prof = pol.get("profile")
    owner = (pol.get("repo") or {}).get("slug", "").split("/")[0]
    jobs = ((pol.get("contract") or {}).get("required_ci_jobs") or [])
    assets = ((pol.get("contract") or {}).get("production_assets") or [])
    # R15-B11：夹具自足——第三方策略的 contract 可能为空列表，测试自己补最小样本，避免 IndexError
    if not jobs or not assets:
        _ct = pol.setdefault("contract", {})
        if not jobs:
            _ct["required_ci_jobs"] = jobs = ["gate"]
        if not assets:
            _ct["production_assets"] = assets = ["app/main.py"]
        open(os.path.join(root, "gate-policy.json"), "w", encoding="utf-8").write(json.dumps(pol, ensure_ascii=False))
    core = os.path.join(root, "tools", "gate", "core.py")
    pkg = os.path.join(root, "packages", "demo", "plugin.py")
    cases = [
        ("kernel_profile_name_hit", core, "# %s\n" % prof),
        ("kernel_owner_slug_hit", pkg, "# %s\n" % owner),
        ("kernel_ci_job_hit", core, 'JOB = "%s"\n' % jobs[0]),
        ("kernel_production_asset_hit", core, 'ASSET = "%s"\n' % assets[0]),
    ]
    for name, path, payload in cases:
        orig = open(path, encoding="utf-8").read()
        open(path, "w", encoding="utf-8").write(orig + payload)
        r = KSN.run(root)
        rec(name, _red(r), r["detail"])
        open(path, "w", encoding="utf-8").write(orig)
    # 测试/夹具目录与 *_selftest.py 明确排除
    open(os.path.join(root, "tools", "gate", "x_selftest.py"), "w", encoding="utf-8").write("# %s\n" % prof)
    open(os.path.join(root, "packages", "demo", "tests", "test_fixture.py"), "w", encoding="utf-8").write("# %s\n" % prof)
    r_ex = KSN.run(root)
    rec("kernel_scope_excludes_tests_selftest", r_ex["status"] == "pass" and r_ex["rc"] == 0, r_ex["detail"])

    # 迭代14-B4（7-N03）：空集（0 文件被扫描）不得 pass rc0 假绿——必须 unverified rc2。
    empty = os.path.join(tmp, "kernel_empty")
    os.makedirs(os.path.join(empty, "tools", "gate"), exist_ok=True)
    os.makedirs(os.path.join(empty, "packages"), exist_ok=True)
    shutil.copy2(os.path.join(REPO, "gate-policy.json"), os.path.join(empty, "gate-policy.json"))
    shutil.copytree(os.path.join(REPO, "profile"), os.path.join(empty, "profile"))
    e0 = KSN.run(empty)
    rec("kernel_empty_set_unverified_not_green",
        e0["status"] == "unverified" and e0["rc"] == 2, e0["detail"])
    # 只有豁免文件（*_selftest.py / tests/）→ 有效扫描集为空 → 同样不得 pass。
    os.makedirs(os.path.join(empty, "tools", "gate"), exist_ok=True)
    os.makedirs(os.path.join(empty, "packages", "demo", "tests"), exist_ok=True)
    open(os.path.join(empty, "tools", "gate", "x_selftest.py"), "w", encoding="utf-8").write("X = 1\n")
    open(os.path.join(empty, "packages", "demo", "tests", "test_fixture.py"), "w", encoding="utf-8").write("Y = 2\n")
    e1 = KSN.run(empty)
    rec("kernel_only_skipped_files_unverified_not_green",
        e1["status"] == "unverified" and e1["rc"] == 2, e1["detail"])

    _check_kernel_t13b5(rec, root, prof, jobs, assets, core)
    _check_kernel_generic_slug(rec, tmp)


def _shape_root(tmp, name, slug, profile=None):
    """R15-B5b 夹具根：只改 gate-policy 的 repo.slug / profile（其余与真仓一致）。"""
    root = os.path.join(tmp, name)
    os.makedirs(os.path.join(root, "tools", "gate"), exist_ok=True)
    shutil.copytree(os.path.join(REPO, "profile"), os.path.join(root, "profile"))
    pol = json.loads(open(os.path.join(REPO, "gate-policy.json"), encoding="utf-8").read())
    pol.setdefault("repo", {})["slug"] = slug
    if profile is not None:
        src_prof = pol.get("profile")
        if not src_prof:
            _pdir = os.path.join(REPO, "profile")
            src_prof = (sorted(d for d in os.listdir(_pdir) if os.path.isdir(os.path.join(_pdir, d)))[0]
                        if os.path.isdir(_pdir) else "")
        pol["profile"] = profile
        # 换 profile 需同构 overlay（否则 policy 缺 identity/scope 判 policy-unreadable）
        dst = os.path.join(root, "profile", profile)
        if not os.path.isdir(dst) and src_prof:
            shutil.copytree(os.path.join(REPO, "profile", src_prof), dst)
        ovp = os.path.join(dst, "policy_overlay.json")
        if os.path.isfile(ovp):
            ov = json.loads(open(ovp, encoding="utf-8").read())
            ov["profile"] = profile
            open(ovp, "w", encoding="utf-8").write(json.dumps(ov))
    open(os.path.join(root, "gate-policy.json"), "w", encoding="utf-8").write(json.dumps(pol))
    open(os.path.join(root, "tools", "gate", "core.py"), "w", encoding="utf-8").write(
        "X = 1\n# acme widget policy core example demo build tools default\n")
    return root


def _check_kernel_generic_slug(rec, tmp):
    """R15-B5b（eval8 F-01 P1）：通用英文 slug/profile 分量不得当部署形状字面（假红）；
    真部署字面（owner/repo/profile 及其与通用词混搭）仍红。"""
    for slug in ("acme/widget", "policy/core", "example/demo", "build/tools", "qqq/zzz"):
        r = KSN.run(_shape_root(tmp, "r15_" + slug.replace("/", "_"), slug))
        rec("kernel_generic_slug_%s_green" % slug.replace("/", "_"), _green(r), r["detail"])
    # 整串占位 slug（acme/widget）写在核代码里也不算部署身份（通用占位，非真仓）
    root = _shape_root(tmp, "r15_full_placeholder", "acme/widget")
    open(os.path.join(root, "tools", "gate", "core.py"), "w", encoding="utf-8").write(
        'NS = "acme/widget"\n')
    r = KSN.run(root)
    rec("kernel_generic_full_placeholder_green", _green(r), r["detail"])
    # 通用 profile 词（default）不算部署形状
    root = _shape_root(tmp, "r15_generic_profile", "policy/core", profile="default")
    open(os.path.join(root, "tools", "gate", "core.py"), "w", encoding="utf-8").write(
        "# default acme widget policy core\n")
    r = KSN.run(root)
    rec("kernel_generic_profile_default_green", _green(r), r["detail"])
    # 反例：通用词 + 真部署字面混搭 → 仍红（不得为通过而放宽真本仓字面）
    # R15 portability：部署字面从 policy 派生，不把 owner/repo 硬编码进测试源码。
    _slug = str((json.load(open(os.path.join(REPO, "gate-policy.json"), encoding="utf-8")).get("repo") or {}).get("slug") or "")
    _owner, _, _repo = _slug.partition("/")
    for label, slug, literal in (
        ("kernel_mixed_slug_real_repo_still_red", "acme/" + _repo, _repo),
        ("kernel_mixed_slug_real_owner_still_red", _owner + "/widget", _owner),
    ):
        root = _shape_root(tmp, "r15_" + label, slug)
        open(os.path.join(root, "tools", "gate", "core.py"), "w", encoding="utf-8").write(
            'V = "%s"\n' % literal)
        r = KSN.run(root)
        rec(label, _red(r), r["detail"])



def _red(r):
    return r["status"] == "fail" and r["rc"] == 1


def _green(r):
    return r["status"] == "pass" and r["rc"] == 0


def _adv_ok(r):
    a = r.get("advisory")
    return isinstance(a, dict) and "files_scanned" in a and a.get("allowlist_token_hits") == 2


def _check_kernel_t13b5(rec, root, prof, jobs, assets, core):
    """T13-B5（5-N1）：原 SKIP_ORCH_FILES 整文件豁免关闭，改为 token 级窄 allowlist；
    夹具覆盖四类逃逸：编排文件注入 slug / 编排文件注入生产资产 / dict key job 名 / docstring job 名。"""
    # T13-B5（5-N1）：原 SKIP_ORCH_FILES 整文件豁免关闭，改为 token 级窄 allowlist。
    # 夹具覆盖四类逃逸：编排文件注入 slug / 编排文件注入生产资产 / dict key job 名 / docstring job 名。
    other_job = [j for j in jobs if j != "evidence"][0] if [j for j in jobs if j != "evidence"] else jobs[0]
    orch = os.path.join(root, "tools", "ci_contract.py")
    orch_ev = os.path.join(root, "tools", "evidence.py")
    # 允许：3 个编排文件里的领域词 evidence（token 级，不是整文件放过）
    open(orch, "w", encoding="utf-8").write('JOB = "evidence"\n')
    open(orch_ev, "w", encoding="utf-8").write('MAKEFILE_TARGETS = ("evidence",)\n')
    r_al = KSN.run(root)
    rec("kernel_orch_allow_tokens_pass", _green(r_al), r_al["detail"])
    rec("kernel_advisory_coverage_present", _adv_ok(r_al), r_al.get("advisory"))
    # N1：编排文件里注入 slug/profile → 必红
    open(orch, "w", encoding="utf-8").write('JOB = "evidence"\n# %s\n' % prof)
    r = KSN.run(root)
    rec("kernel_orch_slug_hit", _red(r), r["detail"])
    # N2：编排文件里注入生产资产 → 必红
    open(orch, "w", encoding="utf-8").write('JOB = "evidence"\nASSET = "%s"\n' % assets[0])
    r = KSN.run(root)
    rec("kernel_orch_asset_hit", _red(r), r["detail"])
    # 编排文件里注入其它 CI job 名 → 必红（allowlist 只管 evidence）
    open(orch, "w", encoding="utf-8").write('JOB = "evidence"\n')
    open(orch_ev, "w", encoding="utf-8").write('JOB = "%s"\n' % other_job)
    r = KSN.run(root)
    rec("kernel_orch_other_job_hit", _red(r), r["detail"])
    for p in (orch, orch_ev):
        os.remove(p)
    # N5：普通字符串注入 job 名（core.py 非 allowlist 文件）→ 必红
    orig_core = open(core, encoding="utf-8").read()
    open(core, "w", encoding="utf-8").write(orig_core + 'J = "%s"\n' % other_job)
    r = KSN.run(root)
    rec("kernel_string_job_hit", _red(r), r["detail"])
    # N3a：dict key 位置 job 名 → 必红（关闭 dict key 跳过）
    open(core, "w", encoding="utf-8").write(orig_core + 'D = {"%s": 1}\n' % other_job)
    r = KSN.run(root)
    rec("kernel_dict_key_job_hit", _red(r), r["detail"])
    # N3b：dict key 为 evidence 但在非 allowlist 文件 → 必红（allowlist 仅限指定文件）
    open(core, "w", encoding="utf-8").write(orig_core + 'D = {"evidence": 1}\n')
    r = KSN.run(root)
    rec("kernel_dict_key_evidence_other_file_hit", _red(r), r["detail"])
    # N3c：JSON key 位置 job 名 → 必红
    open(core, "w", encoding="utf-8").write(orig_core)
    cfgj = os.path.join(root, "tools", "gate", "cfg.json")
    open(cfgj, "w", encoding="utf-8").write(json.dumps({other_job: 1}))
    r = KSN.run(root)
    rec("kernel_json_key_job_hit", _red(r), r["detail"])
    os.remove(cfgj)
    # N4：docstring 位置 job 名 → 必红（关闭 docstring 跳过）
    open(core, "w", encoding="utf-8").write('"""%s"""\nX = 1\n' % other_job)
    r = KSN.run(root)
    rec("kernel_docstring_job_hit", _red(r), r["detail"])
    open(core, "w", encoding="utf-8").write(orig_core)
    # N6/N7：test_ 前缀 / *_selftest / 夹具目录注入 job 名与 slug → 按约定绿（文件豁免保留）
    open(os.path.join(root, "tools", "gate", "test_ok.py"), "w", encoding="utf-8").write(
        'J = "%s"\n# %s\n' % (other_job, prof))
    open(os.path.join(root, "tools", "gate", "y_selftest.py"), "w", encoding="utf-8").write(
        'J = "%s"\n' % other_job)
    os.makedirs(os.path.join(root, "packages", "demo", "fixtures"), exist_ok=True)
    open(os.path.join(root, "packages", "demo", "fixtures", "f.py"), "w", encoding="utf-8").write(
        '# %s\n' % prof)
    r = KSN.run(root)
    rec("kernel_scope_excludes_testprefix_selftest_fixture", _green(r), r["detail"])

def _check_pattern_assets(rec, tmp):
    raw = open(os.path.join(REPO, "packages", "destructive-gate", "patterns.json"), encoding="utf-8").read()
    raw_y = open(os.path.join(REPO, "packages", "destructive-gate", "patterns.yaml"), encoding="utf-8").read()
    pol = json.loads(open(os.path.join(REPO, "gate-policy.json"), encoding="utf-8").read())
    assets = ((pol.get("contract") or {}).get("production_assets") or [])
    generic = {"state", "metadata", "chunks", "results", "skills", "index", "faiss"}
    frags = []
    for a in assets:
        frags.append(a)
        stem = a.rsplit(".", 1)[0] if "." in a else a
        if len(stem) >= 5 and stem.lower() not in generic:
            frags.append(stem)
    leaked = sorted({f for f in frags if f in raw or f in raw_y})
    rec("patterns_no_hardcoded_assets", not leaked, leaked)
    # 自定义 contract 通过 HERMES_DG_REPO_ROOT 驱动渲染（真子进程，避免同进程缓存）
    cr = os.path.join(tmp, "custom_contract")
    os.makedirs(cr, exist_ok=True)
    open(os.path.join(cr, "gate-policy.json"), "w", encoding="utf-8").write(json.dumps(
        {"contract": {"production_assets": ["custom_vault.index", "custom_state.sqlite", "custom_meta.db"]}}))
    code = (
        "import importlib.util,os,sys;"
        "p=os.path.join(%r,'packages','destructive-gate');"
        "s=importlib.util.spec_from_file_location('dg_t126b',os.path.join(p,'__init__.py'),submodule_search_locations=[p]);"
        "m=importlib.util.module_from_spec(s);sys.modules['dg_t126b']=m;s.loader.exec_module(m);"
        "print([x['regex'] for x in m._patterns if x['id']=='REDIR-001'][0])" % REPO)
    env = dict(os.environ, HERMES_DG_REPO_ROOT=cr, HERMES_DG_HOST_RULES="1", PYTHONDONTWRITEBYTECODE="1")
    p = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True, text=True, env=env, timeout=60)
    rec("patterns_read_policy_contract", p.returncode == 0 and "custom_vault\\.index" in p.stdout
        and "custom_meta\\.db" in p.stdout, (p.stdout or p.stderr)[-160:])
    # 缺省通用占位（非部署资产名）
    code2 = ("import importlib.util,os,sys;"
             "p=os.path.join(%r,'packages','destructive-gate');"
             "s=importlib.util.spec_from_file_location('dg_t126b2',os.path.join(p,'__init__.py'),submodule_search_locations=[p]);"
             "m=importlib.util.module_from_spec(s);sys.modules['dg_t126b2']=m;s.loader.exec_module(m);"
             "print(m.rules.patterns.render_pattern_text('{{prod_asset:0}}$', assets=[]))" % REPO)
    p2 = subprocess.run([sys.executable, "-B", "-c", code2], capture_output=True, text=True, env=env, timeout=60)
    rec("patterns_default_placeholder", p2.returncode == 0 and "production\\.index$" in p2.stdout,
        (p2.stdout or p2.stderr)[-160:])


def _gen_synth(tmp):
    out = os.path.join(tmp, "synth")
    p = subprocess.run([sys.executable, "-B", os.path.join(REPO, "tests", "generalization", "gen_synthetic_repos.py"),
                        "--seed", "202", "--out", out], capture_output=True, text=True,
                       env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"), timeout=180)
    return p, out


def _load_rgp():
    import importlib.util
    sp = importlib.util.spec_from_file_location("_t126b_rgp", os.path.join(REPO, "tools", "release_gate_policy.py"))
    mod = importlib.util.module_from_spec(sp)
    sp.loader.exec_module(mod)
    return mod


def _validate_gen_policies(man):
    rgp = _load_rgp()
    sch = json.load(open(os.path.join(REPO, "tools", "gate", "schema", "policy-1.0.json"), encoding="utf-8"))
    verrs = []
    for r in man["repos"]:
        obj = rgp._ym_load(open(r["policy_path"], encoding="utf-8").read())
        errs, _w = schema_mod.validate(sch, obj)
        if errs or rgp.check_file(r["policy_path"], repo_root=r["repo_dir"])["rc"] != 0:
            verrs.append((r["slug"], errs[:1]))
    return verrs


def _ci_entry_repo_json(repo_dir):
    cp = subprocess.run([sys.executable, "-B", os.path.join(REPO, "tools", "ci_entry.py"),
                         "--repo", repo_dir, "--json"], capture_output=True, text=True,
                        env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"), timeout=120)
    try:
        jd = json.loads(cp.stdout)
    except ValueError:
        jd = {}
    return cp.returncode, jd


def _stranger_ok(rc, jd, want):
    no_unreadable = not any("policy-unreadable" in str(x) for x in (jd.get("problems") or []))
    if rc != want or not no_unreadable or jd.get("schema") != "gate-blackbox-1":
        return False
    if want == 2:
        return any("provider-unsupported" in str(x) for x in (jd.get("problems") or []))
    return True


def _check_gen_and_stranger(rec, tmp):
    p, out = _gen_synth(tmp)
    rec("gen_synthetic_rc0", p.returncode == 0, (p.stdout or p.stderr)[-160:])
    man = json.load(open(os.path.join(out, "manifest.json"), encoding="utf-8"))
    bad_enum = [r["provider"] for r in man["repos"] if r["provider"] not in ("github", "gitlab", "local")]
    rec("gen_policy_provider_enum", not bad_enum, bad_enum)
    rec("gen_policies_pass_gate_schema_and_rgp", not _validate_gen_policies(man),
        _validate_gen_policies(man)[:2])
    gh = [r for r in man["repos"] if r["provider"] == "github"][0]
    gl = [r for r in man["repos"] if r["provider"] == "gitlab"][0]
    rec("stranger_only_policy_no_profile",
        not os.path.isdir(os.path.join(gh["repo_dir"], "profile"))
        and not os.path.isfile(os.path.join(gh["repo_dir"], "gate-policy.json")), gh["repo_dir"])
    for label, repo, want in (("stranger_ci_entry_github_rc0", gh, 0), ("stranger_ci_entry_gitlab_rc2", gl, 2)):
        rc, jd = _ci_entry_repo_json(repo["repo_dir"])
        rec(label, _stranger_ok(rc, jd, want), (rc, jd.get("problems"), jd.get("status")))


def main():
    # R15-B11：gen_synthetic_repos.py 在 tests/ 下（不随 tools/ 交付），第三方仓库无此文件 → 结构化 unverified
    if not os.path.isfile(os.path.join(REPO, "tests", "generalization", "gen_synthetic_repos.py")):
        print("UNVERIFIED(fixture-missing): tests/generalization/gen_synthetic_repos.py 不存在（不随 tools/ 交付）")
        return 2
    cases = []

    def rec(name, ok, detail=""):
        cases.append((name, bool(ok), str(detail)[:180]))

    tmp = tempfile.mkdtemp(prefix="t12fix6b-")
    try:
        _check_kernel(rec, tmp)
        _check_pattern_assets(rec, tmp)
        _check_gen_and_stranger(rec, tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    failed = [c for c in cases if not c[1]]
    for n, ok, det in cases:
        print("CASE %-42s %s %s" % (n, "PASS" if ok else "FAIL", det))
    print("T12FIX6B_SELFTEST total=%d pass=%d fail=%d" % (len(cases), len(cases) - len(failed), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
