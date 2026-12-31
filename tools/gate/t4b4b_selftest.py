"""t4b4b_selftest.py — T4b4b 夹具：AUD-02/03/07/08 + waiver 自批洞。"""
from tools.gate import policy_store as PS
import copy
import json
import os
import shutil
import subprocess
import sys
import tempfile

from . import context as context_mod
from . import coverage as cov_mod
from . import manifest as manifest_mod
from . import registry as registry_mod
from .checks import schema_single as chk_single
from .checks import schema_fields_consumed as chk_fields
_OWNER = PS.load_merged(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))["governance"]["owners"][0]

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(HERE))
# T5a2d：auto_discover / default 已按主控裁决从新 schema+gate-policy 删除（死字段，0 运行时消费）；
# 余 11 字段保留并外部账本跟踪：8 T5c 消费（allow_dynamic, allow_passwd_files, env_policy, expanduser_policy,
# file, files, name, validation）+ 3 T6 消费（provider, ratchet, remote_url）。
MF12_EXPECTED = []   # T6a：provider/remote_url/ratchet 已被 gate.env_policy(_routing_errs) 真实消费


def git(repo, *args):
    return subprocess.run(["git", "-C", repo] + list(args), capture_output=True, text=True)


def git_ok(repo, *args):
    r = git(repo, *args)
    if r.returncode != 0:
        raise RuntimeError("git %r: %s" % (args, r.stderr[-160:]))
    return r.stdout.strip()


def copy_repo():
    td = tempfile.mkdtemp(prefix="gate_t4b4b_")
    shutil.copytree(os.path.join(REPO_ROOT, "tools", "gate"), os.path.join(td, "tools", "gate"),
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    os.makedirs(os.path.join(td, ".github", "workflows"), exist_ok=True)
    os.makedirs(os.path.join(td, "approvals"), exist_ok=True)
    os.makedirs(os.path.join(td, "tests", "meta"), exist_ok=True)
    for rel in ("gate-policy.json", "gate-manifest.json", "gate-manifest.lock.json", "Makefile",
                ".github/workflows/ci.yml", "approvals/ledger.jsonl", "tests/meta/test_r3_invariants.py"):
        shutil.copy2(os.path.join(REPO_ROOT, rel), os.path.join(td, rel))
    PS.copy_policy(REPO_ROOT, td)   # T6b2c2：policy+overlay split 布局
    return td


def _git_init_commit(td, msg="A0"):
    git_ok(td, "init", "-q", "-b", "main")
    git_ok(td, "config", "user.name", "fixture")
    git_ok(td, "config", "user.email", "fixture@example.invalid")
    git_ok(td, "add", "-A")
    git_ok(td, "commit", "-q", "-m", msg)
    return git_ok(td, "rev-parse", "HEAD")


def _single_case(rec, name, files, expect_hits):
    td = tempfile.mkdtemp(prefix="gate_t4b4b_s_")
    try:
        gd = os.path.join(td, "tools", "gate")
        os.makedirs(gd, exist_ok=True)
        for fn, src in files.items():
            open(os.path.join(gd, fn), "w", encoding="utf-8").write(src)
        h = chk_single.scan(td)
        rec(name, (len(h) > 0) == expect_hits, h[:2])
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _aud02_cases(rec):
    _single_case(rec, "aud02_plain_open", {"a.py": 'open("gate-policy.json")\n'}, True)
    _single_case(rec, "aud02_90_spaces", {"b.py": " " * 90 + 'x = open("gate-policy.json")\n'}, True)
    _single_case(rec, "aud02_var_split", {"c.py": 'import os\np = os.path.join(".", "gate" + "-policy.json")\n'
                                                  'import json\njson.load(open(p))\n'}, True)
    _single_case(rec, "aud02_multiline", {"d.py": 'import io\nio.open(\n    "gate-policy.json"\n)\n'}, True)
    _single_case(rec, "aud02_path_read_text", {"e.py": 'from pathlib import Path\nPath("gate-policy.json").read_text()\n'}, True)
    _single_case(rec, "aud02_evil_selftest", {"evil_x_selftest.py": 'open("gate-policy.json")\n'}, True)
    _single_case(rec, "aud02_clean_file", {"ok.py": 'import os\nopen("other.json")\n'}, False)
    _single_case(rec, "aud02_loader_whitelist", {"policy.py": 'open("gate-policy.json")\n'}, False)


def _aud03_cases(rec):
    fc = chk_fields.run(REPO_ROOT)
    rec("aud03_mf12_exact_match", sorted(MF12_EXPECTED) == sorted(fc["fields"]),  # advisory: T5a2d 精确匹配 11 字段
        (len(fc["fields"]), sorted(fc["fields"])))
    td = copy_repo()
    try:
        with open(os.path.join(td, "tools", "gate", "doc_comment.py"), "w", encoding="utf-8") as f:
            f.write('"""validation ratchet verdicts"""\n# tag_prefix slug remote_url ledger_path\n'
                    'x = "bootstrap_tag"\n')
        fc2 = chk_fields.run(td)
        rec("aud03_comment_string_does_not_fake_green",
            # T5c3：validation 已被 gate.env_policy 真实消费 → 用仍未消费的 ratchet/remote_url 验注释字符串不假绿
            # T6a：MF-12 未消费清单已清零 → 注释/字符串不得让 fields 变非空（仍为空列表才说明没假绿）
            (fc2.get("fields") or []) == [] and fc2["status"] == "pass",   # 全字段已消费 → fields=[] 时 status=pass；注释不得让 fields/verdict 假变化
            fc2["fields"][:5])
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _reg_case(rec, name, files, need_err):
    td = tempfile.mkdtemp(prefix="gate_t4b4b_r_")
    try:
        for fn, src in files.items():
            open(os.path.join(td, fn), "w", encoding="utf-8").write(src)
        d = registry_mod.discover(td)
        ok = (not d["errors"]) if need_err == "" else any(need_err in e for e in d["errors"])
        rec(name, ok, d["errors"][:2])
    finally:
        shutil.rmtree(td, ignore_errors=True)


BASE_CONTRACT = ('GATE_CONTRACT = {"id": "%s", "consumes": [], "requires": [], "selftest": "%s", '
                 '"alive_probe": "probe", "blocking": %s, "profile_required": False}\n'
                 'def run(repo_root="."):\n    return {}\n')


def _aud07_cases(rec):
    _reg_case(rec, "aud07_blocking_must_be_bool",
              {"x.py": BASE_CONTRACT % ("x", "tools.gate.t4b4b_selftest:main", '"false"')},
              "blocking must be bool")
    _reg_case(rec, "aud07_selftest_pointer_unresolvable",
              {"x.py": BASE_CONTRACT % ("x", "nope.mod:fn", "True")},
              "selftest pointer unresolvable")
    _reg_case(rec, "aud07_underscore_module_not_skipped", {"_hidden.py": "x = 1\n"},
              "underscore-prefixed module not allowed")
    _reg_case(rec, "aud07_run_signature",
              {"x.py": 'GATE_CONTRACT = {"id": "x", "consumes": [], "requires": [], '
                       '"selftest": "tools.gate.t4b4b_selftest:main", "alive_probe": "p", '
                       '"blocking": True, "profile_required": False}\ndef run():\n    return {}\n'},
              "run(repo_root) missing/bad signature")
    _reg_case(rec, "aud07_ok_module", {"x.py": BASE_CONTRACT % ("x", "tools.gate.t4b4b_selftest:main", "True")}, "")
    d0 = registry_mod.discover()
    rec("registry_clean_no_errors", not d0["errors"], d0["errors"][:2])


def _r16_s1_cases(rec):
    """R16-S1：候选检查器提前退出（SystemExit/KeyboardInterrupt）必须记为 error、不逃逸、不留 sys.modules。"""
    shell = 'print("MANIFEST-CHECK OK")\nraise SystemExit(0)\n'
    td = tempfile.mkdtemp(prefix="gate_r16s1_")
    try:
        open(os.path.join(td, "shell_ok.py"), "w", encoding="utf-8").write(shell)
        d = registry_mod.discover(td)
        rec("r16s1_systemexit0_recorded_as_error",
            bool(d["errors"]) and not d["checks"]
            and any("import error" in e and "SystemExit" in e for e in d["errors"]),
            d["errors"][:2])
        rec("r16s1_systemexit_no_sys_modules_residue",
            "tools.gate.checks.shell_ok" not in sys.modules,
            "tools.gate.checks.shell_ok" in sys.modules)
    finally:
        shutil.rmtree(td, ignore_errors=True)
    td = tempfile.mkdtemp(prefix="gate_r16s1_mix_")
    try:
        open(os.path.join(td, "good.py"), "w", encoding="utf-8").write(
            BASE_CONTRACT % ("r16good", "tools.gate.t4b4b_selftest:main", "True"))
        open(os.path.join(td, "shell_ok.py"), "w", encoding="utf-8").write(shell)
        d = registry_mod.discover(td)
        rec("r16s1_shell_does_not_shadow_good_module",
            len(d["checks"]) == 1 and d["checks"][0]["contract"]["id"] == "r16good"
            and any("SystemExit" in e for e in d["errors"]),
            (len(d["checks"]), d["errors"][:2]))
    finally:
        shutil.rmtree(td, ignore_errors=True)
        sys.modules.pop("tools.gate.checks.good", None)
        sys.modules.pop("tools.gate.checks.shell_ok", None)
    _reg_case(rec, "r16s1_systemexit3_recorded_as_error",
              {"x.py": "raise SystemExit(3)\n"}, "SystemExit")
    _reg_case(rec, "r16s1_keyboardinterrupt_recorded_as_error",
              {"x.py": "raise KeyboardInterrupt()\n"}, "KeyboardInterrupt")
    # 指针模块 import 期 SystemExit：必须判「指针不可解析」而非逃逸
    td2 = tempfile.mkdtemp(prefix="gate_r16s1_ptr_")
    tdx = tempfile.mkdtemp(prefix="gate_r16s1_ptx_")
    try:
        open(os.path.join(td2, "r16_ptr_shell_mod.py"), "w", encoding="utf-8").write("raise SystemExit(0)\n")
        open(os.path.join(tdx, "x.py"), "w", encoding="utf-8").write(
            BASE_CONTRACT % ("xptr", "r16_ptr_shell_mod:fn", "True"))
        sys.path.append(td2)
        try:
            d = registry_mod.discover(tdx)
        finally:
            sys.path.remove(td2)
            sys.modules.pop("r16_ptr_shell_mod", None)
        rec("r16s1_selftest_pointer_systemexit_unresolvable",
            any("selftest pointer unresolvable" in e for e in d["errors"]), d["errors"][:2])
    finally:
        shutil.rmtree(td2, ignore_errors=True)
        shutil.rmtree(tdx, ignore_errors=True)
        sys.modules.pop("tools.gate.checks.x", None)
    # 端到端：空壳 data_subject.py 下 manifest --check 必须非 0 且报出 SystemExit
    td3 = copy_repo()
    try:
        shutil.copy2(os.path.join(REPO_ROOT, "tools", "yaml_mini.py"),
                     os.path.join(td3, "tools", "yaml_mini.py"))
        open(os.path.join(td3, "tools", "gate", "checks", "data_subject.py"), "w", encoding="utf-8").write(shell)
        r = subprocess.run([sys.executable, "-m", "tools.gate.manifest", "--check"], cwd=td3,
                           capture_output=True, text=True, timeout=120)
        out = (r.stdout or "") + (r.stderr or "")
        rec("r16s1_manifest_check_nonzero_on_shell",
            r.returncode != 0 and "SystemExit" in out, (r.returncode, out[-160:]))
    finally:
        shutil.rmtree(td3, ignore_errors=True)


def _aud08_cases(rec):
    td = copy_repo()
    try:
        a0 = _git_init_commit(td)
        for label, rel, append in (("ci", ".github/workflows/ci.yml", "\n# edit\n"),
                                   ("r3meta", "tests/meta/test_r3_invariants.py", "\n# edit\n"),
                                   ("ledger", "approvals/ledger.jsonl",
                                    '\n{"id": "W-self", "kind": "manifest-change", "reason": "self", "owner": _OWNER, "expires": "2030-01-01", "targets": ["gate_source","source_digest","contracts","policy","schema","ci","makefile"]}\n')):
            git_ok(td, "checkout", "-q", "-b", "c-" + label, a0)
            with open(os.path.join(td, rel), "a", encoding="utf-8") as f:
                f.write(append)
            git_ok(td, "add", "-A")
            git_ok(td, "commit", "-q", "-m", "change " + label)
            h = git_ok(td, "rev-parse", "HEAD")
            ev = {"pull_request": {"base": {"sha": a0, "ref": "refs/heads/main"}, "head": {"sha": h}}}
            old_ev = os.environ.get("GITHUB_EVENT_NAME")
            os.environ["GITHUB_EVENT_NAME"] = "pull_request"
            try:
                ctx = context_mod.build_context(td, mode="pr", event=ev, ci_trusted=True)
            finally:
                if old_ev is None:
                    os.environ.pop("GITHUB_EVENT_NAME", None)
                else:
                    os.environ["GITHUB_EVENT_NAME"] = old_ev
            rec("aud08_control_diff_on_%s" % label, ctx.control_diff is True and ctx.error_rc == 0,
                (ctx.error_rc, ctx.control_diff, ctx.errors[:1]))
    finally:
        shutil.rmtree(td, ignore_errors=True)
    _aud08_cov_case(rec)


def _aud08_cov_case(rec):
    td = tempfile.mkdtemp(prefix="gate_t4b4b_cov_")
    try:
        git_ok(td, "init", "-q", "-b", "main")
        git_ok(td, "config", "user.name", "f")
        git_ok(td, "config", "user.email", "f@x.invalid")
        open(os.path.join(td, "a.py"), "w", encoding="utf-8").write('import os\nos.getenv("K")\n')
        git_ok(td, "add", "-A")
        git_ok(td, "commit", "-q", "-m", "A0")
        tsha = git_ok(td, "rev-parse", "HEAD")
        pol = PS.load_merged(REPO_ROOT)
        pol["scope"]["include"] = ["**/*.py"]
        # T5c4：tests/meta 哨兵已按裁决移除（tests/** 排除声明属合法；控制面保护交 control_diff）→ 用 tools/** 验 protected
        pol["scope"]["exclude"] = [{"glob": "tools/**", "reason": "x", "owner": "y", "expiry": "2099-01-01"}]
        r = cov_mod.compute(td, tsha, pol)
        rec("aud08_protected_path_excluded_unverified", r["verdict"]["rc"] == 2
            and any("protected-path-excluded" in x for x in r["verdict"]["reasons"]), r["verdict"]["reasons"][:2])
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _waiver_cases(rec):
    td = copy_repo()
    try:
        with open(os.path.join(td, "approvals", "ledger.jsonl"), "w", encoding="utf-8") as f:
            f.write(json.dumps({"id": "W-BASE", "kind": "manifest-change", "reason": "base approved",
                                "owner": _OWNER, "expires": "2030-01-01", "targets": ["gate_source","source_digest","contracts","policy","schema","ci","makefile"]}) + "\n")
        a0 = _git_init_commit(td, "base with ledger")
        with open(os.path.join(td, "approvals", "ledger.jsonl"), "a", encoding="utf-8") as f:
            f.write(json.dumps({"id": "W-SELF", "kind": "manifest-change", "reason": "self approved",
                                "owner": "attacker", "expires": "2030-01-01", "targets": ["gate_source","source_digest","contracts","policy","schema","ci","makefile"]}) + "\n")
        with open(os.path.join(td, "tools/gate/checks/policy_schema.py"), "a", encoding="utf-8") as f:
            f.write("\n# candidate change\n")
        git_ok(td, "add", "-A")
        git_ok(td, "commit", "-q", "-m", "candidate self waiver")
        _cm, _cl, rc_self, errs_self = manifest_mod.generate(td, waiver="W-SELF", base=a0, local_dev=True)
        rec("waiver_self_approval_refused", rc_self == 1, errs_self[:1])
        h = git_ok(td, "rev-parse", "HEAD")
        _cm3, _cl3, rc_head, errs_head = manifest_mod.generate(td, waiver="W-BASE", base=h, local_dev=True)
        rec("waiver_base_eq_head_refused", rc_head == 1, errs_head[:1])
        _cm2, _cl2, rc_base, errs_base = manifest_mod.generate(td, waiver="W-BASE", base=a0, local_dev=True)
        rec("waiver_from_base_allowed", rc_base == 0, errs_base[:1])
    finally:
        shutil.rmtree(td, ignore_errors=True)


def main():
    from tools.gate import _fixture_guard as FG
    FG.require(["gate-manifest.json"], "T4B4B 需要 gate-manifest.json 夹具")
    cases = []

    def rec(name, ok, detail=""):
        cases.append((name, bool(ok), str(detail)[:200]))

    _aud02_cases(rec)
    _aud03_cases(rec)
    _aud07_cases(rec)
    _r16_s1_cases(rec)
    _aud08_cases(rec)
    _waiver_cases(rec)

    failed = [c for c in cases if not c[1]]
    for name, ok, detail in cases:
        print("CASE %-42s %s  %s" % (name, "PASS" if ok else "FAIL", detail))
    print("T4B4B_SELFTEST total=%d pass=%d fail=%d" % (len(cases), len(cases) - len(failed), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())