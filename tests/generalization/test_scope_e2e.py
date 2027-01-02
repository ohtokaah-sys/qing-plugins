#!/usr/bin/env python3
"""迭代10-T5：在 T1 合成第三方仓（6 个）上跑 scope 自动发现 / 名称卫生（HEAD）端到端。

对每个合成仓：
  A. release-gate.policy.yaml 的 scope 能加载（_load_scope_policy 非 None）
  B. 仓内注入 `os.getenv("ACME_SYNTH_TOKEN")` 到 include 文件 → discover_env_reads 必须发现；
     exclude 目录（tests/，若 policy exclude 含它）内的 env 读取不得被发现
  C. 名称卫生：policy.name_aliases 非空时，注入 UTF-16BE 无 BOM 别名文件并 commit → _scan 必 rc=1
     （别名表为空则记 SKIP/rc2 断言，不假绿）
"""
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
TOOLS = os.path.join(REPO, "tools")
if TOOLS not in sys.path:
    sys.path.append(TOOLS)
import attack_surface_check as asc  # noqa: E402
import check_name_hygiene as nh  # noqa: E402


def _repos(out_dir):
    man = json.load(open(os.path.join(out_dir, "manifest.json"), encoding="utf-8"))
    rs = man.get("repos") if isinstance(man, dict) else man
    paths = []
    for r in rs:
        if isinstance(r, dict):
            p = r.get("path") or r.get("dir") or r.get("root")
            if p and not os.path.isabs(p):
                p = os.path.join(out_dir, p)
            paths.append(p)
        else:
            paths.append(str(r) if os.path.isabs(str(r)) else os.path.join(out_dir, str(r)))
    if not paths or not all(paths):
        paths = []
        for dp, dn, fn in os.walk(out_dir):
            if "release-gate.policy.yaml" in fn and ".git" in dn:
                paths.append(dp)
    return sorted(set(paths))


def _cp(src, dst):
    subprocess.run(["cp", "-a", src, dst], check=True)


def _git_commit(d, msg="t5"):
    subprocess.run(["git", "-C", d, "add", "-A"], check=True)
    subprocess.run(["git", "-C", d, "-c", "user.name=ci", "-c", "user.email=ci@acme.example",
                    "commit", "-q", "-m", msg], check=True)


def main():
    out_dir = sys.argv[1] if len(sys.argv) > 1 else tempfile.mkdtemp(prefix="t5_synth_")
    if not os.path.isdir(out_dir) or not os.listdir(out_dir):
        os.makedirs(out_dir, exist_ok=True)
        subprocess.run([sys.executable, os.path.join(HERE, "gen_synthetic_repos.py"),
                        "--seed", "202", "--out", out_dir], check=True, capture_output=True)
    repos = _repos(out_dir)
    base = tempfile.mkdtemp(prefix="t5-e2e-")
    ok = True
    n = 0

    def rec(name, cond, detail=None):
        nonlocal ok, n
        n += 1
        print(("PASS " if cond else "FAIL ") + name + ((" " + str(detail)) if detail is not None else ""))
        ok = ok and cond

    for i, r in enumerate(repos):
        sc, err = asc._load_scope_policy(r)
        rec("scope-policy-loads[%s]" % os.path.basename(r), sc is not None, err)
        if sc is None:
            continue
        d = os.path.join(base, "r%d" % i)
        _cp(r, d)
        inc = sc.get("include") or []
        exc = [e.get("glob") for e in (sc.get("exclude") or []) if isinstance(e, dict) and e.get("glob")]
        touched = 0
        for dp, dn, fn in os.walk(d):
            if ".git" in dn:
                dn.remove(".git")
            for f in fn:
                if f.endswith(".py"):
                    rel = os.path.relpath(os.path.join(dp, f), d).replace(os.sep, "/")
                    if any(asc._glob_match(rel, g) for g in inc) and \
                            not any(asc._glob_match(rel, g) for g in exc):
                        p = os.path.join(dp, f)
                        with open(p, "a", encoding="utf-8") as fh:
                            fh.write('\nimport os as _t5os\n_x = _t5os.getenv("ACME_SYNTH_TOKEN")\n')
                        touched += 1
        if touched == 0:
            os.makedirs(os.path.join(d, "appmod"), exist_ok=True)
            with open(os.path.join(d, "appmod", "a.py"), "w", encoding="utf-8") as fh:
                fh.write('import os\nX = os.getenv("ACME_SYNTH_TOKEN")\n')
            touched = 1
        excl_probe = None
        if any(g.startswith("tests") for g in exc):
            os.makedirs(os.path.join(d, "tests"), exist_ok=True)
            with open(os.path.join(d, "tests", "probe.py"), "w", encoding="utf-8") as fh:
                fh.write('import os\nY = os.getenv("ACME_EXCLUDED_TOKEN")\n')
            excl_probe = "ACME_EXCLUDED_TOKEN"
        got = asc.discover_env_reads(d, sc)
        rec("discovered-planted-env[%s]" % os.path.basename(r),
            "ACME_SYNTH_TOKEN" in got and len(got.get("ACME_SYNTH_TOKEN", [])) >= touched, sorted(got)[:6])
        # 迭代10-T6-fix：expanduser / getpwuid / Path.home 跨包发现（注入到 include 文件）
        _hp = os.path.join(d, "appmod")
        os.makedirs(_hp, exist_ok=True)
        with open(os.path.join(_hp, "home_probe.py"), "w", encoding="utf-8") as fh:
            fh.write('import os, pwd\n'
                     'from pathlib import Path\n'
                     'H1 = os.path.expanduser("~/.hermes")\n'
                     'H2 = Path.home()\n'
                     'H3 = pwd.getpwuid(os.getuid()).pw_dir\n')
        _hs = asc.discover_home_reads(d, sc)
        rec("discovered-home-reads[%s]" % os.path.basename(r),
            "appmod/home_probe.py" in _hs and len(_hs["appmod/home_probe.py"]) >= 3, sorted(_hs)[:4])
        if excl_probe:
            rec("excluded-dir-not-discovered[%s]" % os.path.basename(r),
                excl_probe not in got, sorted(got)[:6])
        al, aerr = nh._aliases_from_policy(r)
        if not al:
            rc_n, _ = nh._scan(r)
            rec("empty-alias-policy-rc2[%s]" % os.path.basename(r), rc_n == 2, aerr or rc_n)
        else:
            with open(os.path.join(d, "alias_utf16be.txt"), "wb") as fh:
                fh.write(("x " + al[0] + "\n").encode("utf-16-be"))
            _git_commit(d)
            rc_n, lines = nh._scan(d)
            rec("name-hygiene-utf16be-hit[%s]" % os.path.basename(r),
                rc_n == 1 and any("alias_utf16be.txt" in x for x in lines), (rc_n, lines[:1]))
    print("SUMMARY scope-e2e ok=%s repos=%d cases=%d" % (ok, len(repos), n))
    return 0 if ok else 1


if __name__ == "__main__":
    import pathlib as _pl
    _d = _pl.Path(__file__).resolve().parent
    while not (_d / "tools" / "gate" / "step_result.py").exists() and _d != _d.parent:
        _d = _d.parent
    _tp = str(_d / "tools")
    if _tp not in sys.path:
        sys.path.append(_tp)
    from gate.step_result import emit_step_from_rc
    sys.exit(emit_step_from_rc("generalization", main(), total=1))
