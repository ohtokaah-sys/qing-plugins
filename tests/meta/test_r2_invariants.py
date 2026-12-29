"""迭代7-R2 · 规范数据化 + 前置条件三态：类夹具（stdlib-only）。

跑法：python3 tests/meta/test_r2_invariants.py
覆盖：refs_guard schema（合成 PR namespace vs 真实分支）、metrics_expect schema（未知键/null/缺键/顺序）、
前置条件三态（非 git / 空 git 仓 / 浅克隆 / 正常仓；claims 非 git → UNVERIFIED rc=2，claims 仅需 HEAD~1：depth=2 rc=0、depth=1 rc=2）。
"""
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise SystemExit("无法构造 spec: " + path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _git(repo, *args, env=None):
    e = dict(os.environ)
    e.update({"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@users.noreply.github.com",
              "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@users.noreply.github.com"})
    if env:
        e.update(env)
    return subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True, env=e, timeout=60)


def _wpol(repo, emails=("t@users.noreply.github.com", "ci-bot@acme.example"),
          bots=("GitHub <noreply@github.com>",)):
    """迭代10-T4：身份名单只在 policy 里 —— 给合成仓写合法 release-gate.policy.yaml 并 stage。"""
    pol = {
        "version": 1,
        "repo": {"provider": "local-git", "slug": "acme-a/widget",
                 "protected_refs": ["refs/heads/main"], "remote_url": None},
        "anchor": {"provider": "event", "ref": "refs/heads/main", "tag_prefix": None,
                   "ledger_path": None, "bootstrap_tag": "v0"},
        "identity": {"default": "deny", "allowed_emails": list(emails), "allowed_email_domains": [],
                     "allowed_bot_idents": list(bots), "allowed_sha_exceptions": [],
                     "signed_commits": "off", "allowed_signing_keys": []},
        "scope": {"auto_discover": True, "include": ["**/*.py"], "exclude": [], "name_aliases": []},
        "ratchet": {"source": "anchor"},
        "verdicts": {"unverified_exit_code": 2},
    }
    open(os.path.join(repo, "release-gate.policy.yaml"), "w", encoding="utf-8").write(
        json.dumps(pol, indent=1))
    _git(repo, "add", "release-gate.policy.yaml")


def main():
    checks = []
    pgc = _load("pgc_r2", os.path.join(REPO, "tools", "pr_gate_checks.py"))
    m = _load("metrics_r2", os.path.join(REPO, "examples", "governed-agent-30min", "metrics.py"))

    # 1) refs_guard schema：单一来源正则
    spec = json.loads(open(os.path.join(REPO, "tools", "schemas", "refs_guard.json"), encoding="utf-8").read())
    checks.append(("refs_guard schema 有 regex", bool(spec.get("synthetic_pr_ref_regex")), spec))
    # 迭代9-R2a：合成 PR ref 只排除 GitHub 自有命名空间 refs/pull/<N>/(head|merge)；
    # refs/remotes/<remote>/pull/<N>/(head|merge) 是真实远端跟踪分支命名空间 → 一律照扫（不得遮罩）
    cases = [("refs/pull/21/merge", True), ("refs/pull/21/head", True),
             ("refs/remotes/origin/pull/21/merge", False), ("refs/remotes/origin/pull/21/head", False),
             ("refs/remotes/pull/21/merge", False), ("refs/remotes/origin/pull/real", False),
             ("refs/remotes/pull/main", False), ("refs/heads/feature/pull/real", False),
             ("refs/heads/pull/evil", False), ("refs/tags/release/pull/1", False),
             ("refs/heads/main", False)]
    for ref, want in cases:
        got = pgc._is_synthetic_pr_ref(ref)
        checks.append((f"synth({ref})={want}", got is want, {"got": got}))
    checks.append(("pr_gate_checks 有 INPUT_BOUNDARY", bool(pgc.INPUT_BOUNDARY.get("untrusted")), None))
    checks.append(("pr_gate_checks 有 PRECONDITIONS", len(pgc.PRECONDITIONS) >= 2, None))

    # 2) metrics_expect schema
    sch = m.load_expect_schema()
    checks.append(("metrics schema required_keys 非空", len(sch.get("required_keys", [])) >= 10, None))
    # 用真实 expect.json + --check 走一遍（schema 生效）→ run.py 自己返回 0
    r = subprocess.run([sys.executable, os.path.join(REPO, "examples", "governed-agent-30min", "run.py"), "--check"],
                       capture_output=True, text=True, timeout=120)
    checks.append(("run.py --check（带 schema）rc=0", r.returncode == 0, r.stdout[-200:] + r.stderr[-200:]))
    full_actual = {k: 1 for k in sch["required_keys"]}
    full_expect = {k: 1 for k in sch["required_keys"]}
    cs = m.compare(full_actual, full_expect, schema=sch)
    checks.append(("schema: 全键匹配全过", all(c.ok for c in cs), [(c.name, c.ok) for c in cs if not c.ok][:3]))
    cs = m.compare(full_actual, dict(full_expect, unknown_key=1), schema=sch)
    checks.append(("schema: 未知键必红", any((not c.ok) and c.name.startswith("schema_unknown") for c in cs), None))
    cs = m.compare(full_actual, dict(full_expect, constraints_total=None), schema=sch)
    checks.append(("schema: null 必红", any((not c.ok) and c.name.startswith("schema_null") for c in cs), None))
    cs = m.compare(full_actual, {"constraints_total": 1}, schema=sch)
    checks.append(("schema: 缺 required 必红", any((not c.ok) and c.name == "schema_missing" for c in cs), None))
    cs = m.compare(full_actual, full_expect, schema=sch)
    names = [c.name for c in cs if not c.name.startswith("schema_")]
    checks.append(("schema: 比对顺序=expect 顺序", names == list(full_expect), None))

    # 3) 前置条件三态（identity + claims）
    tmp = tempfile.mkdtemp(prefix="r2-pre-", dir="/tmp")
    try:
        # 3a 非 git 目录
        nongit = os.path.join(tmp, "nongit")
        os.makedirs(nongit)
        fails, rc = pgc.check_identity(__import__("pathlib").Path(nongit))
        checks.append(("identity 非 git → rc=2 + UNVERIFIED", rc == 2 and any("UNVERIFIED" in f for f in fails), fails))
        # 3b 空 git 仓（git init 无提交）
        empty = os.path.join(tmp, "empty")
        os.makedirs(empty)
        _git(empty, "init", "-q")
        fails, rc = pgc.check_identity(empty)
        checks.append(("identity 空仓 → rc!=0 不假绿", rc != 0, {"rc": rc, "fails": fails[:2]}))
        # 3c 浅克隆
        src = os.path.join(tmp, "src")
        os.makedirs(src)
        _git(src, "init", "-q")
        _wpol(src)
        open(os.path.join(src, "a"), "w").write("a\n")
        _git(src, "add", "a")
        _git(src, "commit", "-q", "-m", "c1")
        sh = os.path.join(tmp, "shallow")
        subprocess.run(["git", "clone", "-q", "--depth", "1", "file://" + src, sh],
                       capture_output=True, text=True, timeout=60)
        fails, rc = pgc.check_identity(sh)
        checks.append(("identity 浅克隆 → rc=2 + UNVERIFIED/PARTIAL", rc == 2 and any("UNVERIFIED" in f for f in fails), fails))
        # 3d 正常仓（noreply）→ 绿
        full = os.path.join(tmp, "full")
        os.makedirs(full)
        _git(full, "init", "-q")
        _wpol(full)
        open(os.path.join(full, "b"), "w").write("b\n")
        _git(full, "add", "b")
        _git(full, "commit", "-q", "-m", "c1")
        fails, rc = pgc.check_identity(full)
        checks.append(("identity 正常仓 → rc=0 绿", rc == 0 and not fails, fails))
        # 3d-2 迭代8-R2a：浅克隆里 HEAD 是 gmail 提交 ⇒ FAIL rc=1（洗红测试：红不得被 rc=2 掩盖）
        gsrc = os.path.join(tmp, "gsrc")
        os.makedirs(gsrc)
        _git(gsrc, "init", "-q")
        _wpol(gsrc)
        open(os.path.join(gsrc, "g"), "w").write("g\n")
        _git(gsrc, "add", "g")
        _git(gsrc, "commit", "-q", "-m", "gmail-head",
             env={"GIT_AUTHOR_EMAIL": "outside@example.com", "GIT_COMMITTER_EMAIL": "outside@example.com"})
        gsh = os.path.join(tmp, "gshallow")
        subprocess.run(["git", "clone", "-q", "--depth", "1", "file://" + gsrc, gsh],
                       capture_output=True, text=True, timeout=60)
        fails_g, rc_g = pgc.check_identity(gsh)
        checks.append(("洗红: 浅克隆+gmail → rc=1 FAIL 且含 outside@example.com",
                       rc_g == 1 and any("outside@example.com" in f for f in fails_g), fails_g[:2]))
        # 3d-3 真实远端 pull 分支（形似合成）gmail → FAIL rc=1
        rsrc = os.path.join(tmp, "rsrc")
        os.makedirs(rsrc)
        _git(rsrc, "init", "-q")
        _wpol(rsrc)
        open(os.path.join(rsrc, "r"), "w").write("r\n")
        _git(rsrc, "add", "r")
        _git(rsrc, "commit", "-q", "-m", "ok")
        open(os.path.join(rsrc, "r2"), "w").write("r2\n")
        _git(rsrc, "add", "r2")
        _git(rsrc, "commit", "-q", "-m", "bad",
             env={"GIT_AUTHOR_EMAIL": "outside@example.com", "GIT_COMMITTER_EMAIL": "outside@example.com"})
        bad_sha = _git(rsrc, "rev-parse", "HEAD").stdout.strip()
        _git(rsrc, "reset", "-q", "--hard", "HEAD~1")
        _git(rsrc, "update-ref", "refs/remotes/origin/pull/real", bad_sha)
        fails_r, rc_r = pgc.check_identity(rsrc)
        checks.append(("真实远端 origin/pull/real gmail → FAIL rc=1",
                       rc_r == 1 and any("outside@example.com" in f for f in fails_r), fails_r[:2]))
        _git(rsrc, "update-ref", "-d", "refs/remotes/origin/pull/real")
        _git(rsrc, "update-ref", "refs/remotes/origin/pull/21/merge", bad_sha)
        fails_s, rc_s = pgc.check_identity(rsrc)
        checks.append(("远端 origin/pull/21/merge gmail → 照扫 FAIL rc=1（迭代9-R2a：不再遮罩）",
                       rc_s == 1 and any("outside@example.com" in f for f in fails_s), fails_s[:2]))
        _git(rsrc, "update-ref", "-d", "refs/remotes/origin/pull/21/merge")
        _git(rsrc, "update-ref", "refs/pull/21/merge", bad_sha)
        fails_s2, rc_s2 = pgc.check_identity(rsrc)
        checks.append(("合成 refs/pull/21/merge gmail → 不误红 PASS rc=0",
                       rc_s2 == 0 and not fails_s2, fails_s2[:2]))
        _git(rsrc, "update-ref", "-d", "refs/pull/21/merge")
        # 3d-4 evidence：白名单静态（GIT_CONFIG_GLOBAL 指向 outside@example.com 也不被收进白名单）
        gcfg = os.path.join(tmp, "gitconfig_outside")
        open(gcfg, "w").write("[user]\n\temail = outside@example.com\n\tname = Outsider\n")
        old_gcfg = os.environ.get("GIT_CONFIG_GLOBAL")
        os.environ["GIT_CONFIG_GLOBAL"] = gcfg
        try:
            ev2 = _load("ev_r2b", os.path.join(REPO, "tools", "evidence.py"))
            _cfg, _perr = ev2.identity_policy(REPO)
            ev_allow = list((_cfg or {}).get("allowed_emails") or [])
            checks.append(("evidence 身份名单来自 policy（GIT_CONFIG_GLOBAL=outside 不进名单）",
                           _cfg is not None and not any("outside@example.com" in x for x in ev_allow), ev_allow))
        finally:
            if old_gcfg is None:
                os.environ.pop("GIT_CONFIG_GLOBAL", None)
            else:
                os.environ["GIT_CONFIG_GLOBAL"] = old_gcfg
        ev = _load("ev_r2c", os.path.join(REPO, "tools", "evidence.py"))
        rc_ng, out_ng = ev.git_identity_log(nongit)
        checks.append(("evidence 非 git → rc=2 UNVERIFIED",
                       rc_ng == 2 and (out_ng or "").startswith("UNVERIFIED"), out_ng))
        rc_e, out_e = ev.git_identity_log(empty)
        checks.append(("evidence 空仓 → rc=2 UNVERIFIED",
                       rc_e == 2 and (out_e or "").startswith("UNVERIFIED"), out_e))
        rc_eg, out_eg = ev.git_identity_log(gsh)
        ok_eg, msg_eg = ev.evaluate_identity(rc_eg, out_eg, gsh)
        checks.append(("evidence 浅克隆+gmail → rc=1 FAIL 且 msg 含 outside",
                       rc_eg == 1 and (not ok_eg) and "outside@example.com" in msg_eg, msg_eg[:200]))
        csrc = os.path.join(tmp, "csrc")
        os.makedirs(csrc)
        _git(csrc, "init", "-q")
        _wpol(csrc)
        open(os.path.join(csrc, "c"), "w").write("c\n")
        _git(csrc, "add", "c")
        _git(csrc, "commit", "-q", "-m", "c1",
             env={"GIT_AUTHOR_NAME": "ci-bot", "GIT_AUTHOR_EMAIL": "ci-bot@acme.example",
                  "GIT_COMMITTER_NAME": "ci-bot",
                  "GIT_COMMITTER_EMAIL": "ci-bot@acme.example"})
        csh = os.path.join(tmp, "cshallow")
        subprocess.run(["git", "clone", "-q", "--depth", "1", "file://" + csrc, csh],
                       capture_output=True, text=True, timeout=60)
        rc_sh, out_sh = ev.git_identity_log(csh)
        ok_sh, msg_sh = ev.evaluate_identity(rc_sh, out_sh, csh)
        checks.append(("evidence 浅克隆干净 → rc=2 UNVERIFIED/PARTIAL",
                       rc_sh == 2 and (not ok_sh) and "UNVERIFIED/PARTIAL" in msg_sh, msg_sh[:200]))
        # 3e claims 前置：ROOT 指向非 git 目录 → precondition 不过、main 返回 2
        claims = _load("claims_r2", os.path.join(REPO, "tools", "check_declaration_consistency.py"))
        checks.append(("claims 有 INPUT_BOUNDARY/PRECONDITIONS",
                       bool(claims.INPUT_BOUNDARY.get("untrusted")) and len(claims.PRECONDITIONS) >= 2, None))
        setattr(claims, "ROOT", __import__("pathlib").Path(nongit))
        unmet = claims.precondition_failures()
        checks.append(("claims 非 git → unmet 含 no-git-worktree", "no-git-worktree" in unmet, unmet))
        rc_claims = claims.main()
        checks.append(("claims 非 git → main rc=2", rc_claims == 2, rc_claims))
        # 3f claims 只需要 HEAD~1（不要求全历史）：depth=2 可过、depth=1 仍非 0
        src2 = os.path.join(tmp, "src2")
        os.makedirs(os.path.join(src2, "tools"))
        _git(src2, "init", "-q")
        open(os.path.join(src2, "README.md"), "w").write("# t\n")
        open(os.path.join(src2, "tools", "declaration_grandfather.txt"), "w").write("# ENTRY_CAP=0\n")
        open(os.path.join(src2, "tools", "entry_cap_baseline.json"), "w").write('{"min_entry_cap": 0}\n')
        _git(src2, "add", "README.md", "tools/declaration_grandfather.txt", "tools/entry_cap_baseline.json")
        _git(src2, "commit", "-q", "-m", "c1")
        open(os.path.join(src2, "README.md"), "a").write("ok\n")
        _git(src2, "add", "README.md")
        _git(src2, "commit", "-q", "-m", "c2")
        d2 = os.path.join(tmp, "depth2")
        subprocess.run(["git", "clone", "-q", "--depth", "2", "file://" + src2, d2],
                       capture_output=True, text=True, timeout=60)
        setattr(claims, "ROOT", __import__("pathlib").Path(d2))
        setattr(claims, "GRANDFATHER", __import__("pathlib").Path(d2) / "tools" / "declaration_grandfather.txt")
        unmet_d2 = claims.precondition_failures()
        rc_d2 = claims.main()
        checks.append(("claims 浅克隆 depth=2（本地无 policy.anchor，迭代10-T3 不再接受 HEAD~1）→ unmet 含 no-base-anchor 且 main rc=2（不假绿）",
                       "no-base-anchor" in unmet_d2 and rc_d2 == 2, {"unmet": unmet_d2, "rc": rc_d2}))
        d1 = os.path.join(tmp, "depth1")
        subprocess.run(["git", "clone", "-q", "--depth", "1", "file://" + src2, d1],
                       capture_output=True, text=True, timeout=60)
        setattr(claims, "ROOT", __import__("pathlib").Path(d1))
        setattr(claims, "GRANDFATHER", __import__("pathlib").Path(d1) / "tools" / "declaration_grandfather.txt")
        unmet_d1 = claims.precondition_failures()
        rc_d1 = claims.main()
        checks.append(("claims 浅克隆 depth=1 → 无 base 锚（unmet 含 no-base-anchor）且 main rc=2（迭代9-R1：不给绿）",
                       "no-base-anchor" in unmet_d1 and rc_d1 == 2, {"unmet": unmet_d1, "rc": rc_d1}))

        # 4) 迭代8-P：patterns-mirror 空集合必须红（旧实现 --no-selftest 空==空 假绿）
        mir_script = os.path.join(REPO, "tools", "check_patterns_mirror.py")
        y_empty = os.path.join(tmp, "p_empty.yaml")
        j_empty = os.path.join(tmp, "p_empty.json")
        open(y_empty, "w").write("")
        open(j_empty, "w").write("{}")
        r_empty = subprocess.run([sys.executable, mir_script, "--yaml", y_empty, "--json", j_empty,
                                  "--no-selftest"], capture_output=True, text=True, timeout=60)
        checks.append(("patterns-mirror 空 yaml + 空 json（--no-selftest）→ rc≠0",
                       r_empty.returncode != 0, {"rc": r_empty.returncode, "out": r_empty.stdout[-200:]}))
        y_zero = os.path.join(tmp, "p_zero.yaml")
        j_zero = os.path.join(tmp, "p_zero.json")
        open(y_zero, "w").write("patterns: []\n")
        open(j_zero, "w").write('{"patterns": []}')
        r_zero = subprocess.run([sys.executable, mir_script, "--yaml", y_zero, "--json", j_zero,
                                 "--no-selftest"], capture_output=True, text=True, timeout=60)
        checks.append(("patterns-mirror 两边空 patterns 列表（--no-selftest）→ rc≠0",
                       r_zero.returncode != 0, {"rc": r_zero.returncode, "out": r_zero.stdout[-200:]}))
        y_one = os.path.join(tmp, "p_one.yaml")
        j_one = os.path.join(tmp, "p_one.json")
        open(y_one, "w").write("patterns: []\n")
        open(j_one, "w").write('{"patterns": [{"id": "A", "block": true}]}')
        r_one = subprocess.run([sys.executable, mir_script, "--yaml", y_one, "--json", j_one,
                                "--no-selftest"], capture_output=True, text=True, timeout=60)
        checks.append(("patterns-mirror 单边空（yaml 0 / json 1）→ rc≠0",
                       r_one.returncode != 0, {"rc": r_one.returncode, "out": r_one.stdout[-200:]}))
        y_none = os.path.join(tmp, "p_none.yaml")
        j_none = os.path.join(tmp, "p_none.json")
        open(y_none, "w").write("version: 1\n")
        open(j_none, "w").write('{"version": 1}')
        r_none = subprocess.run([sys.executable, mir_script, "--yaml", y_none, "--json", j_none,
                                 "--no-selftest"], capture_output=True, text=True, timeout=60)
        checks.append(("patterns-mirror 两边缺 patterns 字段 → rc≠0",
                       r_none.returncode != 0, {"rc": r_none.returncode, "out": r_none.stdout[-200:]}))
        r_ok = subprocess.run([sys.executable, mir_script, "--no-selftest"],
                              capture_output=True, text=True, timeout=60, cwd=REPO)
        checks.append(("patterns-mirror 正常 33 条基线（--no-selftest）→ rc=0",
                       r_ok.returncode == 0, {"rc": r_ok.returncode, "out": r_ok.stdout[-200:]}))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    failed = [c for c in checks if not c[1]]
    for name, ok, data in checks:
        print(("PASS " if ok else "FAIL ") + name if ok else "FAIL " + name + "  data=" + json.dumps(data, default=str)[:300])
    print(f"CASES pass={len(checks) - len(failed)} fail={len(failed)} of {len(checks)}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
