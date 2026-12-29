"""t5c1_selftest — T5c1：--subject 只读数据面 + gate.data_subject check 夹具。

用例：clean subject pass；subject 加未登记 env → fail；subject 放 evil.py/json.py/坏 Makefile 不执行；
缺/坏 subject → unverified rc2；token 不进 probe env；端到端 runner --subject shadow 含
check:gate.data_subject 且 pass。
"""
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

from tools.gate.checks import data_subject as DS  # noqa: E402


def _copy_subject(dst):
    shutil.copytree(REPO, dst, ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc"), dirs_exist_ok=True)
    return dst


def _put_evils(subj, marker):
    # 未跟踪文件（真实 git archive 快照不含）→ 会被裁剪；若实现误把 subject 当控制树/执行环境则会触发
    open(os.path.join(subj, "evil.py"), "w").write("open(%r,'w').write('x')\n" % marker)
    open(os.path.join(subj, "json.py"), "w").write("open(%r,'w').write('x')\n" % marker)


def _runner_e2e(subj, marker):
    env = {"PATH": os.environ.get("PATH") or os.defpath,
           "GATE_NAME_ALIAS_KEY": os.environ.get("GATE_NAME_ALIAS_KEY", "")}
    _h = subprocess.run(["git", "-C", REPO, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    p = subprocess.run([sys.executable, "-B", "-m", "tools.gate.run", "--repo", REPO,
                        "--mode", "shadow", "--head", _h, "--subject", subj, "--shadow"],
                       capture_output=True, text=True, timeout=300, env=env, cwd=REPO)
    try:
        res = json.loads(p.stdout)
    except ValueError as e:  # noqa: BLE001  # reason: 夹具报告 runner 输出坏 JSON 的真实细节，不掩盖
        return False, "%r rc=%s %s" % (e, p.returncode, (p.stdout + p.stderr)[-200:])
    item = [x for x in res.get("items", []) if x.get("id") == "check:gate.data_subject"]
    ok = bool(item) and item[0].get("status") == "pass" and (not os.path.exists(marker))
    return ok, item[0] if item else "no check:gate.data_subject item"


def main():
    if not os.environ.get("GATE_NAME_ALIAS_KEY"):
        print("UNVERIFIED(name-key)：本套需 GATE_NAME_ALIAS_KEY 才能判定 pass/红（不装绿）")
        return 2
    results = []

    def rec(name, ok, detail=""):
        results.append((name, bool(ok), detail))
        print("%s %s %s" % ("PASS" if ok else "FAIL", name, str(detail)[:200]))

    tmp = tempfile.mkdtemp(prefix="t5c1_")
    subj = _copy_subject(os.path.join(tmp, "subj"))
    os.environ["GATE_SUBJECT"] = subj
    r = DS.run(REPO)
    rec("clean_subject_pass", r["status"] == "pass" and r["rc"] == 0, r)

    # 2a) subject 改数据面 → 树哈希与 control head^{tree} 不一致 → UNVERIFIED（subject-tree-mismatch）
    tracked = os.path.join(subj, "tools", "gate", "registry.py")
    orig = open(tracked).read()
    open(tracked, "w").write(orig + '\n# T5C1_FIXTURE: X = os.environ["T5C1_UNREGISTERED_ENV"]\n' + 'import os\nY = os.environ["T5C1_UNREGISTERED_ENV"]\n')
    r2 = DS.run(REPO)
    rec("subject_modified_unverified",
        r2["status"] == "unverified" and r2["rc"] == 2 and "subject-tree-mismatch" in r2["detail"], r2)
    open(tracked, "w").write(orig)
    rec("clean_again_pass", DS.run(REPO)["status"] == "pass", "")
    # 2b) judge view 内注入未登记 env 读取 + 坏 Makefile/evil（验证数据违规检测且不执行候选）
    from tools.gate import subject as SB
    import tempfile as _tf
    judge = SB.materialize(REPO, subj, work_root=_tf.gettempdir())
    open(os.path.join(judge, "tools", "_t5c1_bad_env.py"), "w").write('import os\nX = os.environ["T5C1_UNREG_ENV"]\n')
    open(os.path.join(judge, "Makefile"), "w").write("$(shell touch %s)\n" % os.path.join(_tf.gettempdir(), "t5c1_mk_marker"))
    subj_head = subprocess.check_output(["git", "-C", REPO, "rev-parse", "HEAD"], text=True).strip()
    rc_b, tail_b = DS._probe(REPO, "tools.attack_surface_check", ["--check", "--root", judge, "--anchor-sha", subj_head])
    rec("judge_data_violation_fail", rc_b == 1, tail_b)

    marker = os.path.join(tmp, "marker_should_not_exist")
    _put_evils(subj, marker)
    r3 = DS.run(REPO)
    rec("evil_not_executed", (not os.path.exists(marker)) and r3["status"] == "pass", r3)

    os.environ.pop("GATE_SUBJECT", None)
    r4 = DS.run(REPO)
    os.environ["GATE_SUBJECT"] = os.path.join(tmp, "no_such_dir")
    r4b = DS.run(REPO)
    rec("subject_missing_unverified",
        all(x["status"] == "unverified" and x["rc"] == 2 for x in (r4, r4b)), [r4["rc"], r4b["rc"]])

    os.environ["GATE_GH_TOKEN"] = "placeholder-not-a-real-token"
    e5 = DS._child_env()
    os.environ.pop("GATE_GH_TOKEN", None)
    rec("token_isolated_from_probe_env", ("GATE_GH_TOKEN" not in e5) and ("GH_TOKEN" not in e5), sorted(e5))

    os.environ["GATE_SUBJECT"] = subj
    ok6, det6 = _runner_e2e(subj, marker)
    rec("runner_subject_e2e_pass", ok6, det6)

    npass = sum(1 for _n, ok, _d in results if ok)
    print("T5C1_SELFTEST total=%d pass=%d fail=%d" % (len(results), npass, len(results) - npass))
    return 0 if npass == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
