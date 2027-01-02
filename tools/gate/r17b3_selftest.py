"""r17b3_selftest.py — R17-B3：发现期 os._exit(0)/零输出不得判 pass 的负例+正控。

运行：cd <repo> && python3 -m tools.gate.r17b3_selftest
"""
import json
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile

from tools.gate import registry as registry_mod
from tools.gate import _fixture_guard as FG

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(HERE))

cases = []


def rec(name, ok, detail=""):
    cases.append((name, bool(ok), str(detail)[:200]))


def _copy_repo(td):
    dst = os.path.join(td, "repo")
    shutil.copytree(REPO_ROOT, dst, ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc"))
    return dst


def _run(cmd, cwd, timeout=180):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)


def _disc_cases(rec):
    td = tempfile.mkdtemp()
    try:
        with open(os.path.join(td, "zz_osexit.py"), "w", encoding="utf-8") as f:
            f.write("import os\nos._exit(0)\n")
        r = registry_mod.discover(td)
        rec("os_exit0_shell_discovery_error",
            len(r["checks"]) == 0 and any("no valid JSON" in e for e in r["errors"]),
            r["errors"])
    finally:
        shutil.rmtree(td, ignore_errors=True)
    td = tempfile.mkdtemp()
    try:
        with open(os.path.join(td, "zz_sysexit.py"), "w", encoding="utf-8") as f:
            f.write("import sys\nsys.exit(0)\n")
        r = registry_mod.discover(td)
        rec("sys_exit0_shell_discovery_error",
            len(r["checks"]) == 0 and any("import error" in e and "SystemExit" in e
                                          for e in r["errors"]),
            r["errors"])
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _manifest_cases(rec):
    td = tempfile.mkdtemp()
    try:
        repo = _copy_repo(td)
        with open(os.path.join(repo, "tools", "gate", "checks", "zz_osexit_shell.py"),
                  "w", encoding="utf-8") as f:
            f.write("import os\nos._exit(0)\n")
        p = _run([sys.executable, "-m", "tools.gate.manifest", "--check"], repo)
        rec("os_exit0_manifest_check_nonzero",
            p.returncode != 0 and "zz_osexit_shell" in (p.stdout + p.stderr)
            and "no valid JSON" in (p.stdout + p.stderr),
            "rc=%s out=%s" % (p.returncode, (p.stdout + p.stderr).strip()[-160:]))
    finally:
        shutil.rmtree(td, ignore_errors=True)


def _result_line(step):
    body = {"schema": "gate-step-result-1", "step": step, "total": 1, "pass": 1, "fail": 0,
            "unverified": 0, "rc": 0, "status": "pass", "complete": True, "extra": {}, "reason": ""}
    body["digest"] = hashlib.sha256(
        json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest()
    return "GATE_STEP_RESULT " + json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _plain_cases(rec):
    import tools.ci_entry as ci
    r, rc = ci._plain("manifest_check", ["-c", "pass"], False, 30)
    rec("plain_manifest_zero_output_unverified",
        rc == 2 and r[0]["status"] == "unverified" and "缺完成标记" in r[0]["detail"],
        "rc=%s %s" % (rc, r))
    # 迭代19-R19-B3：仅打印 marker 不再 pass（须有机读结果行 GATE_STEP_RESULT）；marker+合规结果行才 pass
    r, rc = ci._plain("manifest_check", ["-c", "print('MANIFEST-CHECK OK')"], False, 30)
    rec("plain_manifest_marker_only_fail",
        rc == 1 and r[0]["status"] == "fail" and "缺机读结果行" in r[0]["detail"],
        "rc=%s %s" % (rc, r))
    code = "print('MANIFEST-CHECK OK'); print(%r)" % _result_line("manifest_check")
    r, rc = ci._plain("manifest_check", ["-c", code], False, 30)
    rec("plain_manifest_marker_plus_result_pass",
        rc == 0 and r[0]["status"] == "pass", "rc=%s %s" % (rc, r))
    # 迭代17-Fix4：其余 plain 权威步骤零输出也必须 unverified（不再 pass）
    plain_steps = [s[0] for s in ci.ALL_STEPS if not s[2]]
    missing_marker = [n for n in plain_steps if n not in ci._PLAIN_REQUIRED_MARKERS]
    rec("plain_markers_cover_all_plain_steps", not missing_marker, missing_marker)
    for name in ("attack_surface", "baseline_check", "test"):
        r, rc = ci._plain(name, ["-c", "pass"], False, 30)
        rec("plain_zero_output_unverified_" + name,
            rc == 2 and r[0]["status"] == "unverified",
            "rc=%s %s" % (rc, r))
    # 正控：打印该步第一个 marker + 合规机读结果行 → pass；仅 marker → 不得 pass
    for name in ("attack_surface", "baseline_check", "trustroot_gate", "test"):
        marker = ci._PLAIN_REQUIRED_MARKERS[name][0]
        r, rc = ci._plain(name, ["-c", "print(%r)" % marker], False, 30)
        rec("plain_marker_only_not_pass_" + name,
            rc != 0 and r[0]["status"] != "pass", "rc=%s %s" % (rc, r))
        code = "print(%r); print(%r)" % (marker, _result_line(name))
        r, rc = ci._plain(name, ["-c", code], False, 30)
        rec("plain_marker_plus_result_pass_" + name,
            rc == 0 and r[0]["status"] == "pass", "rc=%s %s" % (rc, r))


def _e2e_cases(rec):
    td = tempfile.mkdtemp()
    try:
        repo = _copy_repo(td)
        with open(os.path.join(repo, "tools", "gate", "manifest.py"), "w",
                  encoding="utf-8") as f:
            f.write("import sys\nsys.exit(0)\n")
        p = _run([sys.executable, "tools/ci_entry.py", "--only", "manifest_check", "--json"], repo)
        doc = json.loads(p.stdout.strip().splitlines()[-1])
        mc = [c for c in doc.get("checks", []) if c.get("name") == "manifest_check"]
        rec("ci_entry_zero_output_manifest_unverified_not_pass",
            p.returncode == 2 and mc and mc[0].get("status") == "unverified",
            "rc=%s %s" % (p.returncode, mc))
    finally:
        shutil.rmtree(td, ignore_errors=True)
    td = tempfile.mkdtemp()
    try:
        repo = _copy_repo(td)
        # 正控：在副本里重建 manifest 达成一致 → manifest --check OK + ci_entry pass
        code = ("from tools.gate import manifest as m\n"
                "cm, cl = m.build('.')\n"
                "open(m.MANIFEST,'w',encoding='utf-8').write("
                "__import__('json').dumps(cm,ensure_ascii=True,indent=1,sort_keys=True)+'\\n')\n"
                "open(m.LOCK,'w',encoding='utf-8').write("
                "__import__('json').dumps(cl,ensure_ascii=True,indent=1,sort_keys=True)+'\\n')\n")
        g = _run([sys.executable, "-c", code], repo)
        if g.returncode != 0:
            rec("positive_manifest_rebuilt", False, g.stderr[-160:])
        else:
            p = _run([sys.executable, "-m", "tools.gate.manifest", "--check"], repo)
            rec("positive_manifest_check_ok",
                p.returncode == 0 and "MANIFEST-CHECK OK" in p.stdout,
                "rc=%s out=%s" % (p.returncode, p.stdout.strip()[-80:]))
            p2 = _run([sys.executable, "tools/ci_entry.py", "--only", "manifest_check",
                       "--json"], repo)
            doc = json.loads(p2.stdout.strip().splitlines()[-1])
            mc = [c for c in doc.get("checks", []) if c.get("name") == "manifest_check"]
            # 副本无 .git → anchor 步骤 unverified → 总 rc=2 属预期；断言 manifest_check 本身 pass 且带标记
            rec("positive_ci_entry_manifest_check_pass",
                mc and mc[0].get("status") == "pass" and "MANIFEST-CHECK OK" in mc[0].get("detail", ""),
                "rc=%s %s" % (p2.returncode, mc))
    finally:
        shutil.rmtree(td, ignore_errors=True)


def main():
    FG.require([".github/workflows/ci.yml"], "R17B3 需要仓库级 CI 夹具 .github/workflows/ci.yml")
    _disc_cases(rec)
    _manifest_cases(rec)
    _plain_cases(rec)
    _e2e_cases(rec)
    failed = [c for c in cases if not c[1]]
    for name, ok, detail in cases:
        print("CASE %-48s %s  %s" % (name, "PASS" if ok else "FAIL", detail))
    print("R17B3_SELFTEST total=%d pass=%d fail=%d"
          % (len(cases), len(cases) - len(failed), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
