"""t13b3_yaml_only_selftest.py — R13-b3 自检夹具：YAML-only 合成仓 + --profile DIR 正/负例。

（迭代13 B3fix：由 t13b3_yaml_only_e2e.py 重命名——runner 只 glob *_selftest.py，
 同时满足 kernel_shape_neutral 的 test/fixture 豁免；并补 GITHUB_EVENT_NAME 显式设置。）

用法（repo 根目录）：
    python3 -B -m tools.gate.t13b3_yaml_only_selftest
"""
import copy
import json
import os
import shutil
import subprocess
import sys
import tempfile

from tools import yaml_mini
from . import checkpolicy as CP
from . import compiled_policy as CPOL
from . import context as context_mod
from . import manifest as MAN
from . import policy as policy_mod
from . import profile as profile_mod
from .checks import kernel_shape_neutral as K

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
LOCK = MAN.LOCK
WAIVER = "R13-B3-fixture"


def _g(repo, *a):
    return subprocess.run(["git", "-C", repo] + list(a), capture_output=True, text=True)


def _gok(repo, *a):
    r = _g(repo, *a)
    if r.returncode != 0:
        raise RuntimeError("git %r: %s" % (a, r.stderr[-300:]))
    return r.stdout.strip()


def _commit(repo, msg):
    _gok(repo, "add", "-A")
    _gok(repo, "commit", "-q", "-m", msg)
    return _gok(repo, "rev-parse", "HEAD")


def _fixture_policy():
    d = yaml_mini.load(open(os.path.join(ROOT, "release-gate.policy.yaml"), encoding="utf-8").read())
    d = copy.deepcopy(d)
    d["repo"].update({"slug": "acme/ydemo", "provider": "local", "remote_url": None})
    d["profile"] = "acme"
    d["contract"] = {"external_contexts": {}, "production_assets": [], "required_ci_jobs": [],
                     "required_make_targets": [], "ci_packages": ""}
    d["anchor"] = {"ledger_path": "approvals/ledger.jsonl", "provider": "api",
                   "ref": "refs/heads/main", "bootstrap_tag": None, "tag_prefix": None}
    d["identity"]["allowed_emails"] = ["fixture@example.invalid"]
    d["identity"]["allowed_email_domains"] = []
    d["identity"]["allowed_bot_idents"] = []
    d["scope"]["include"] = ["src/**"]
    d["scope"]["exclude"] = []
    d["scope"]["name_aliases"] = ["alias-" + "fx-" + "0001"]
    d["governance"]["owners"] = ["fixture-owner"]
    d["env"]["allow_no_env_reads"] = {"reason": "fixture: scoped files have no env reads",
                                      "owner": "fixture-owner", "expiry": "2027-12-31"}
    return d


def _write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


def _make_fixture():
    td = tempfile.mkdtemp(prefix="r13b3_yamloniy_")
    _gok(td, "init", "-q", "-b", "main")
    _gok(td, "config", "user.name", "fixture")
    _gok(td, "config", "user.email", "fixture@example.invalid")
    shutil.copytree(os.path.join(ROOT, "tools", "gate"), os.path.join(td, "tools", "gate"),
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.bak*"))
    pol = _fixture_policy()
    errs, _w = CPOL.compile_policy(pol).validate()
    if errs:
        raise RuntimeError("fixture policy invalid: %s" % (errs[:3],))
    _write(os.path.join(td, "release-gate.policy.yaml"), json.dumps(pol, ensure_ascii=False, indent=2) + "\n")
    led = {"id": WAIVER, "kind": "manifest-change", "owner": "fixture-owner", "expires": "2027-12-31",
           "reason": "R13-b3 fixture manifest regen", "targets": ["source_digest", "policy", "gate_source",
                                                                  "contracts", "schema", "ci", "makefile"]}
    _write(os.path.join(td, "approvals", "ledger.jsonl"), json.dumps(led, ensure_ascii=False) + "\n")
    _write(os.path.join(td, "README.md"), "yaml-only fixture\n")
    _write(os.path.join(td, "src", "app.py"), "VALUE = 1\n")
    _write(os.path.join(td, ".gitignore"), "gate-manifest.json\ngate-manifest.lock.json\n__pycache__/\n*.pyc\n")
    _write(os.path.join(td, ".github", "workflows", "ci.yml"),
           "name: ci\non: [push]\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n")
    _write(os.path.join(td, "tools", "quality_checks.py"), "# fixture quality checks\n")
    a0 = _commit(td, "A0 yaml-only base")
    return td, a0


def _cli(args, cwd=None):
    # 迭代16-B3：selftest 自己造 fixture 仓（cwd=fixture）时，ambient GATE_POLICY_OVERRIDE 会替换
    # 夹具仓的 YAML-only/坏 YAML/缺 policy（override 按 cwd==repo_root 命中），断言全部失真 → 显式清掉
    env = dict(os.environ)
    env.pop("GATE_POLICY_OVERRIDE", None)
    r = subprocess.run([sys.executable, "-B"] + args, cwd=cwd or ROOT, capture_output=True, text=True,
                       env=env)
    return r.returncode, (r.stdout or "") + (r.stderr or "")


def _rec(cases, name, ok, detail=""):
    cases.append((name, bool(ok), str(detail)[:240]))


def _case_policy(td, cases):
    p = CP.resolve(td)
    _rec(cases, "resolve_yaml_only", p.endswith("release-gate.policy.yaml"), p)
    pol, rc, errs = policy_mod.load_status(p)
    _rec(cases, "policy_load_status_yaml_rc0", rc == 0 and pol is not None and not errs, (rc, errs[:2]))
    _rec(cases, "policy_has_no_gate_policy_json", not os.path.exists(os.path.join(td, "gate-policy.json")), "")
    comp = CPOL.compile_policy(repo_root=td)
    _e2, _w2 = comp.validate()
    _rec(cases, "compile_policy_repo_yaml_valid", comp.fmt == "yaml" and not _e2, (comp.fmt, _e2[:2]))
    _sh, err = K._policy_shape(td)
    _rec(cases, "kernel_policy_shape_yaml_ok", _sh is not None and not err and _sh.get("profile") == "acme",
         (err, _sh and _sh.get("profile")))
    kr = K.run(td)
    # B3fix：不再只断言 detail 无 policy-unreadable——真失败（literals/异常）必须红
    _rec(cases, "kernel_run_yaml_only_policy_ok",
         kr.get("status") == "pass" and kr.get("rc") == 0,
         (kr.get("status"), kr.get("rc"), str(kr.get("detail"))[:120]))
    # R15-b9：YAML-only 无 gate-policy.json → env_policy / attack_surface 消费者走统一策略入口
    from .checks import env_policy as EP
    from tools import attack_surface_check as ASC
    epd = tempfile.mkdtemp(prefix="r13b3_envpol_")
    try:
        epol = _fixture_policy()
        epol["repo"]["provider"] = "local"
        epol["anchor"]["provider"] = "event"
        _write(os.path.join(epd, "release-gate.policy.yaml"), json.dumps(epol, ensure_ascii=False))
        _files = list(epol["env"]["allow_dynamic"]["files"])
        _files += [x["file"] for x in epol["env"]["allow_passwd_files"]]
        _files += [x["file"] for x in epol["env"].get("expanduser_policy", [])]
        for _f in _files:
            _write(os.path.join(epd, _f), "")
        er = EP.run(epd)
        _rec(cases, "env_policy_yaml_only_rc0",
             er.get("rc") == 0 and er.get("status") == "pass", (er.get("rc"), str(er.get("detail"))[:140]))
        _rec(cases, "env_policy_fixture_has_no_json", not os.path.exists(os.path.join(epd, "gate-policy.json")), "")
    finally:
        shutil.rmtree(epd, ignore_errors=True)
    _ed = ASC._policy_env_declared(td)
    _rec(cases, "attack_surface_env_declared_yaml_only_not_none",
         isinstance(_ed, tuple) and len(_ed) == 3, type(_ed).__name__)
    # 反例：JSON 缺 + YAML 坏 → fail-closed（rc2 / None），不放宽
    bad = tempfile.mkdtemp(prefix="r13b3_badpolicy_")
    try:
        _write(os.path.join(bad, "release-gate.policy.yaml"), "schema: [broken\n  env: :::\n")
        _rec(cases, "env_policy_no_json_bad_yaml_rc2", EP.run(bad).get("rc") == 2,
             str(EP.run(bad).get("detail"))[:120])
        _rec(cases, "attack_surface_no_json_bad_yaml_none", ASC._policy_env_declared(bad) is None, "")
        _rec(cases, "resolve_bad_yaml_points_yaml", CP.resolve(bad).endswith("release-gate.policy.yaml"),
             CP.resolve(bad))
    finally:
        shutil.rmtree(bad, ignore_errors=True)
    # 反例：JSON 缺 + YAML 也缺 → fail-closed
    empty = tempfile.mkdtemp(prefix="r13b3_nopolicy_")
    try:
        _rec(cases, "env_policy_no_policy_rc2", EP.run(empty).get("rc") == 2, "")
        _rec(cases, "attack_surface_no_policy_none", ASC._policy_env_declared(empty) is None, "")
    finally:
        shutil.rmtree(empty, ignore_errors=True)


def _case_manifest(td, cases):
    rc, out = _cli(["-m", "tools.gate.manifest", "--repo", td, "--generate"])
    _rec(cases, "manifest_generate_rc0", rc == 0 and os.path.isfile(os.path.join(td, LOCK)), (rc, out[-160:]))
    rc, out = _cli(["-m", "tools.gate.manifest", "--repo", td, "--check"])
    _rec(cases, "manifest_check_rc0", rc == 0 and "MANIFEST-CHECK OK" in out, (rc, out[-160:]))


class _event_name_env:
    """B2a 后 resolve_anchor 的事件名来源=GITHUB_EVENT_NAME（build_context 未透传 event_name）。
    按 mode 显式设值，退出时恢复原值；name=None → 临时移除。"""

    def __init__(self, name):
        self.name = name
        self.old = None

    def __enter__(self):
        self.old = os.environ.get("GITHUB_EVENT_NAME")
        if self.name is None:
            os.environ.pop("GITHUB_EVENT_NAME", None)
        else:
            os.environ["GITHUB_EVENT_NAME"] = self.name
        return self

    def __exit__(self, *exc):
        if self.old is None:
            os.environ.pop("GITHUB_EVENT_NAME", None)
        else:
            os.environ["GITHUB_EVENT_NAME"] = self.old
        return False


def _case_context(td, a0, cases):
    _gok(td, "checkout", "-q", "-b", "cand")
    _write(os.path.join(td, "src", "app.py"), "VALUE = 2\n")
    b = _commit(td, "B harmless change")
    ev_pr = {"pull_request": {"base": {"sha": a0, "ref": "refs/heads/main"}, "head": {"sha": b}}}
    with _event_name_env("pull_request"):
        c_pr = context_mod.build_context(td, mode="pr", event=ev_pr, ci_trusted=True)
    _rec(cases, "context_pr_yaml_only_built",
         c_pr.anchor_sha == a0 and c_pr.policy_path.endswith("release-gate.policy.yaml")
         and not c_pr.control_diff and c_pr.base_policy is not None,
         (c_pr.anchor_sha or "none", c_pr.policy_path, c_pr.control_diff, c_pr.errors))
    # 回归：缺 GITHUB_EVENT_NAME → pr 锚必须拒（error_rc=2，不得静默给锚）
    with _event_name_env(None):
        c_none = context_mod.build_context(td, mode="pr", event=ev_pr, ci_trusted=True)
    _rec(cases, "context_pr_missing_event_name_refused",
         c_none.anchor_sha is None and c_none.error_rc == 2 and bool(c_none.errors),
         (c_none.anchor_sha, c_none.error_rc, c_none.errors[:2]))
    _gok(td, "checkout", "-q", "main")
    _gok(td, "merge", "-q", "--ff-only", "cand")
    ev_push = {"before": a0, "after": _gok(td, "rev-parse", "HEAD"), "ref": "refs/heads/main"}
    with _event_name_env("push"):
        c_push = context_mod.build_context(td, mode="push-main", event=ev_push, ci_trusted=True)
    _rec(cases, "context_push_yaml_only_built",
         c_push.anchor_sha == a0 and not c_push.control_diff and c_push.base_policy is not None,
         (c_push.anchor_sha or "none", c_push.control_diff, c_push.errors))


def _case_waiver(td, a0, cases):
    _gok(td, "checkout", "-q", "-b", "wchange", a0)
    _write(os.path.join(td, "tools", "quality_checks.py"), "# fixture quality checks v2\n")
    _commit(td, "W gates change")
    rc_no, out_no = _cli(["-m", "tools.gate.manifest", "--repo", td, "--generate", "--base", a0, "--local-dev"])
    _rec(cases, "manifest_regen_no_waiver_refused_rc1", rc_no == 1 and "waiver" in out_no, (rc_no, out_no[-160:]))
    rc_w, out_w = _cli(["-m", "tools.gate.manifest", "--repo", td, "--generate",
                        "--waiver", WAIVER, "--base", a0, "--local-dev"])
    _rec(cases, "manifest_regen_with_yaml_waiver_rc0", rc_w == 0, (rc_w, out_w[-200:]))
    rc_c, out_c = _cli(["-m", "tools.gate.manifest", "--repo", td, "--check"])
    _rec(cases, "manifest_check_after_regen_rc0", rc_c == 0, (rc_c, out_c[-160:]))


def _case_profile(td, cases):
    rc_ci, out_ci = _cli([os.path.join(ROOT, "tools", "ci_entry.py"), "--repo", td, "--json"])
    try:
        _j = json.loads(out_ci)
        _shape_ok = isinstance(_j, dict) and "rc" in _j
    except Exception:  # noqa: BLE001  # reason: 非 JSON 输出即契约破坏，记录为失败
        _shape_ok = False
    _rec(cases, "ci_entry_yaml_only_repo_contract_json",
         rc_ci in (0, 1, 2) and _shape_ok and "IsADirectoryError" not in out_ci, (rc_ci, out_ci[:160]))
    ovdir = tempfile.mkdtemp(prefix="r13b3_ov_")
    ov = {"identity": _fixture_policy()["identity"], "scope": _fixture_policy()["scope"]}
    _write(os.path.join(ovdir, "policy_overlay.json"), json.dumps(ov, ensure_ascii=False, indent=2) + "\n")
    rc_p, out_p = _cli([os.path.join(ROOT, "tools", "ci_entry.py"), "--repo", td, "--profile", ovdir, "--json"])
    _rec(cases, "ci_entry_profile_dir_positive_no_crash",
         rc_p in (0, 1, 2) and "IsADirectoryError" not in out_p and "not a directory" not in out_p.lower(),
         (rc_p, out_p[:160]))
    _mp = profile_mod.load_merged_policy(td, profile=ovdir)
    _rec(cases, "profile_dir_overlay_merged", _mp.get("profile") == "acme", _mp.get("profile"))
    baddir = tempfile.mkdtemp(prefix="r13b3_bad_")
    rc_n1, out_n1 = _cli([os.path.join(ROOT, "tools", "ci_entry.py"), "--repo", ROOT,
                          "--profile", baddir, "--json"])
    _rec(cases, "ci_entry_profile_dir_missing_overlay_rc2",
         rc_n1 == 2 and "Traceback" not in out_n1 and "IsADirectoryError" not in out_n1, (rc_n1, out_n1[:160]))
    _write(os.path.join(baddir, "policy_overlay.json"), "{not json")
    rc_n2, out_n2 = _cli([os.path.join(ROOT, "tools", "ci_entry.py"), "--repo", ROOT,
                          "--profile", baddir, "--json"])
    _rec(cases, "ci_entry_profile_dir_bad_overlay_rc2",
         rc_n2 == 2 and "Traceback" not in out_n2, (rc_n2, out_n2[:160]))


def main():
    # 迭代16-B3：本 selftest 全部断言基于自造夹具仓的 YAML-only/坏 YAML/缺 policy；
    # ambient GATE_POLICY_OVERRIDE 会进程级替换夹具 policy（子进程 cwd=夹具也命中）→ 自清。
    os.environ.pop("GATE_POLICY_OVERRIDE", None)
    from tools.gate import _fixture_guard as FG
    FG.require(["release-gate.policy.yaml"], "T13B3 需要 release-gate.policy.yaml 夹具")
    cases = []
    td, a0 = _make_fixture()
    try:
        _case_policy(td, cases)
        _case_manifest(td, cases)
        _case_context(td, a0, cases)
        _case_waiver(td, a0, cases)
        _case_profile(td, cases)
    finally:
        shutil.rmtree(td, ignore_errors=True)
    failed = [c for c in cases if not c[1]]
    for name, ok, detail in cases:
        print("%s %s | %s" % ("PASS" if ok else "FAIL", name, detail))
    print("SUMMARY total=%d pass=%d fail=%d" % (len(cases), len(cases) - len(failed), len(failed)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
