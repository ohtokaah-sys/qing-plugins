"""迭代7-R1 · A 类输入信任边界：类变体夹具（stdlib-only，无网络）。

跑法：python3 packages/destructive-gate/tests/test_input_trust_boundary.py
覆盖三类（都是"审计给的样本之外的同族变体"）：
  1) /tmp 目标仓（插件在 HOME）：目标仓内文件不被 /tmp 豁免、不被 helper ephemeral 豁免、
     不进批量缓存；仓外 /tmp 语义保持（不误伤）。
  2) env 覆盖：HERMES_DG_REPO_ROOT 指不存在/无关目录 → 被忽略、不能打穿边界；
     HERMES_S2D_EXEMPT_EXTRA=/tmp/ → 仓内文件仍不豁免。
  3) 浅克隆：迭代8-R2a 改为「先扫可见范围再叠 UNVERIFIED」——干净浅克隆 rc=2 + UNVERIFIED/PARTIAL，
     浅克隆里可见违规仍 FAIL rc=1；非 git/空仓 → rc=2 UNVERIFIED。
"""
import importlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PKG_DIR = os.path.dirname(HERE)
REPO = os.path.dirname(os.path.dirname(PKG_DIR))
NS = "dg_r1_tib"
# T12-3 收尾：stub 放 /tmp（按 PID 隔离），不写进真仓；写仓会被本地备份钩子捕获成
# 未跟踪 .bak，污染后续 selftest 的临时仓副本（git add -A 后 manifest 摘要失配）。
STUB_GATE = os.path.join(tempfile.gettempdir(), "_r1_stub_s2d_gate_%d.py" % os.getpid())

STUB_SRC = '''import sys
if sys.argv[1] == "is-ephemeral":
    print("S2D-EPHEMERAL %s 判定依据：stub 一律说 ephemeral" % sys.argv[2]); sys.exit(0)
if sys.argv[1] == "is-ephemeral-many":
    for p in sys.argv[2:]:
        print("0\\t%s\\tstub\\t" % p)
    sys.exit(0)
sys.exit(2)
'''


def _load_pkg():
    spec = importlib.util.spec_from_file_location(
        NS, os.path.join(PKG_DIR, "__init__.py"), submodule_search_locations=[PKG_DIR])
    mod = importlib.util.module_from_spec(spec)
    sys.modules[NS] = mod
    spec.loader.exec_module(mod)
    return mod


def _child(mode, *args):
    p = subprocess.run([sys.executable, os.path.abspath(__file__), "--child", mode, *args],
                       capture_output=True, text=True, timeout=120)
    if p.returncode != 0:
        raise AssertionError(f"child {mode} rc={p.returncode}: {p.stdout[-500:]} {p.stderr[-700:]}")
    return json.loads(p.stdout.strip().splitlines()[-1])


def _child_s2d(repo_file, other_tmp):
    _load_pkg()
    rep = importlib.import_module(NS + ".rules.repotree")
    s2d = importlib.import_module(NS + ".state.s2d")
    eph = importlib.import_module(NS + ".state.eph")
    res = {
        "in_repo": rep.in_repo_tree(repo_file),
        "exempt_repo_file": s2d._s2d_exempt(repo_file),
        "eph_check": eph._s2d_ephemeral_check(repo_file)[0],
        "other_tmp_exempt": s2d._s2d_exempt(other_tmp),
    }
    eph._s2d_prefetch_exempt([repo_file, other_tmp])
    res["cached_repo_file"] = repo_file in eph._EPH_STATE["cache"]
    res["exempt_after_prefetch"] = s2d._s2d_exempt(repo_file)
    print(json.dumps(res))
    return res


def _child_env_root(target):
    _load_pkg()
    rep = importlib.import_module(NS + ".rules.repotree")
    print(json.dumps({"root": rep.REPO_TREE, "in_repo": rep.in_repo_tree(target)}))
    return None


def _child_probe(json_path):
    _load_pkg()
    rep = importlib.import_module(NS + ".rules.repotree")
    s2d = importlib.import_module(NS + ".state.s2d")
    targets = json.load(open(json_path))
    out = {}
    for name, p in targets.items():
        out[name] = {"in_repo": rep.in_repo_tree(p), "exempt": s2d._s2d_exempt(p)}
    out["_root"] = {"root": rep.REPO_TREE, "hermes": rep._hermes_root(),
                    # 迭代9-R3c-fix：暴露可信根/账号锚定值，供 TMPDIR / HOME 夹具断言
                    "trusted": sorted(rep._trusted_runtime_roots()),
                    "acct": rep._account_home(),
                    "hermes_tree": rep._account_hermes_tree()}
    print(json.dumps(out))


def _child_evidence(repo_dir):
    ev_path = os.path.join(REPO, "tools", "evidence.py")
    spec = importlib.util.spec_from_file_location("ev_r1_tib", ev_path)
    ev = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ev)
    rc, out = ev.git_identity_log(repo_dir)
    ok, msg = ev.evaluate_identity(rc, out, repo_dir)
    print(json.dumps({"rc": rc, "out": out[:80], "ok": ok, "msg": msg}))
    return None


def _wpol(repo):
    """迭代10-T4：身份名单只在 policy 里 —— 合成仓写合法 release-gate.policy.yaml 并 stage。"""
    pol = {
        "version": 1,
        "repo": {"provider": "local-git", "slug": "acme-a/widget",
                 "protected_refs": ["refs/heads/main"], "remote_url": None},
        "anchor": {"provider": "event", "ref": "refs/heads/main", "tag_prefix": None,
                   "ledger_path": None, "bootstrap_tag": "v0"},
        "identity": {"default": "deny", "allowed_emails": ["ci-bot@acme.example"],
                     "allowed_email_domains": [], "allowed_bot_idents": ["GitHub <noreply@github.com>"],
                     "allowed_sha_exceptions": [], "signed_commits": "off", "allowed_signing_keys": []},
        "scope": {"auto_discover": True, "include": ["**/*.py"], "exclude": [], "name_aliases": []},
        "ratchet": {"source": "anchor"},
        "verdicts": {"unverified_exit_code": 2},
    }
    open(os.path.join(repo, "release-gate.policy.yaml"), "w", encoding="utf-8").write(
        json.dumps(pol, indent=1))
    _git(repo, "add", "release-gate.policy.yaml")


def _git(repo, *args, env=None):
    e = dict(os.environ)
    e.update({"GIT_AUTHOR_NAME": "ci-bot", "GIT_AUTHOR_EMAIL": "ci-bot@acme.example",
              "GIT_COMMITTER_NAME": "ci-bot", "GIT_COMMITTER_EMAIL": "ci-bot@acme.example"})
    if env:
        e.update(env)
    return subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True, env=e, timeout=60)


def _checks_tmp_repo(f, other_tmp, checks):
    """1) /tmp 目标仓 + helper 一律 ephemeral（6 条）。"""
    os.environ.update({"HERMES_DG_S2D": "on", "HERMES_DG_S2D_GATE": STUB_GATE})
    r1 = _child("s2d", f, other_tmp)
    checks.append(("tmp-repo in_repo_tree=True", r1["in_repo"] is True, r1))
    checks.append(("tmp-repo s2d 不豁免（/tmp 前缀）", r1["exempt_repo_file"] is False, r1))
    checks.append(("tmp-repo helper 单次说 ephemeral 也不豁免", r1["eph_check"] is False, r1))
    checks.append(("tmp-repo 不进批量缓存", r1["cached_repo_file"] is False, r1))
    checks.append(("tmp-repo prefetch 后仍不豁免", r1["exempt_after_prefetch"] is False, r1))
    checks.append(("仓外 /tmp 原语义保持（不误伤）", r1["other_tmp_exempt"] is True, r1))


def _checks_env_override(tmp, f, other_tmp, checks):
    """2) env 覆盖：不存在路径 / 无关目录 / extra 前缀（4 条）。"""
    r2a = _child_env_root_with_env("/nonexistent-r1-root", tmp)
    checks.append(("HERMES_DG_REPO_ROOT=/nonexistent 被忽略",
                   r2a["in_repo"] is False and r2a["root"] == os.path.realpath(REPO), r2a))
    r2b = _child_env_root_with_env(tmp, tmp)
    checks.append(("HERMES_DG_REPO_ROOT=无关目录 被忽略", r2b["in_repo"] is False, r2b))
    r2c = _child_env_root_with_env(REPO, os.path.join(REPO, "README.md"))
    checks.append(("HERMES_DG_REPO_ROOT=本仓 接受",
                   r2c["in_repo"] is True and r2c["root"] == os.path.realpath(REPO), r2c))
    r1b = _child_s2d_with_env({"HERMES_S2D_EXEMPT_EXTRA": "/tmp/"}, f, other_tmp)
    checks.append(("HERMES_S2D_EXEMPT_EXTRA=/tmp 打不穿仓内", r1b["exempt_repo_file"] is False, r1b))


def _mk_exemption_fixture(tmp, repo):
    """2b) 豁免链夹具（仓内 .md/.gitignore/符号链接/否决目录/可信缓存）。返回 (targets_json, env, fake_home)。"""
    readme = os.path.join(repo, "README.md")
    open(readme, "w").write("# r\n")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-q", "-m", "readme")
    open(os.path.join(repo, ".gitignore"), "w").write("*.md\n")
    _git(repo, "add", ".gitignore")
    _git(repo, "commit", "-q", "-m", "ignore-md")
    bak = os.path.join(repo, "README.md.bak")
    open(bak, "w").write("# b\n")
    orig = os.path.join(repo, "README.md.orig")
    open(orig, "w").write("# o\n")
    tilde = os.path.join(repo, "README.md~")
    open(tilde, "w").write("# t\n")
    outside_target = os.path.join(tmp, "outside.txt")
    open(outside_target, "w").write("o\n")
    link_out = os.path.join(repo, "link-to-outside")
    os.symlink(outside_target, link_out)
    link_in_dir = os.path.join(tmp, "link-to-repo")
    os.symlink(repo, link_in_dir)
    fake_home = os.path.join(tmp, "fake_hermes")
    os.makedirs(os.path.join(fake_home, "cache", "scratch"))
    os.makedirs(os.path.join(fake_home, "memories"))
    os.makedirs(os.path.join(fake_home, "state"))
    cache_file = os.path.join(fake_home, "cache", "scratch", "tmp.txt")
    open(cache_file, "w").write("t\n")
    mem_file = os.path.join(fake_home, "memories", "MEMORY.md")
    open(mem_file, "w").write("m\n")
    st_file = os.path.join(fake_home, "state", "x.json")
    open(st_file, "w").write("{}\n")
    targets = {"readme": readme, "bak": bak, "orig": orig, "tilde": tilde,
               "link_out": link_out, "link_in": os.path.join(link_in_dir, "README.md"),
               "cache": cache_file, "mem": mem_file, "state": st_file}
    tj = os.path.join(tmp, "targets.json")
    json.dump(targets, open(tj, "w"))
    base_r2b = {"HERMES_DG_S2D": "on", "HERMES_DG_S2D_GATE": STUB_GATE, "HERMES_HOME": fake_home}
    return tj, base_r2b, fake_home


def _checks_exemption_shapes(r8, checks):
    """2b-1) 本质属性边界：仓内 .bak/.orig/~、.gitignore 代理、符号链接两向、可信根（7 条）。"""
    checks.append(("仓内 README.md.bak 不豁免",
                   r8["bak"]["in_repo"] is True and r8["bak"]["exempt"] is False, r8["bak"]))
    checks.append(("仓内 README.md.orig 不豁免",
                   r8["orig"]["in_repo"] is True and r8["orig"]["exempt"] is False, r8["orig"]))
    checks.append(("仓内 README.md~ 不豁免",
                   r8["tilde"]["in_repo"] is True and r8["tilde"]["exempt"] is False, r8["tilde"]))
    checks.append((".gitignore 写 *.md 后 README.md 仍仓内不豁免",
                   r8["readme"]["in_repo"] is True and r8["readme"]["exempt"] is False, r8["readme"]))
    checks.append(("仓内符号链接指向仓外仍保护",
                   r8["link_out"]["in_repo"] is True and r8["link_out"]["exempt"] is False, r8["link_out"]))
    checks.append(("仓外符号链接指向仓内仍保护",
                   r8["link_in"]["in_repo"] is True and r8["link_in"]["exempt"] is False, r8["link_in"]))
    checks.append(("静态可信临时根 cache/scratch 仍豁免",
                   r8["cache"]["in_repo"] is False and r8["cache"]["exempt"] is True, r8["cache"]))


def _checks_exemption_env(tmp, f, fake_home, tj, base_r2b, checks):
    """2b-2) 否决层 / EXEMPT_EXTRA / DG_REPO_ROOT 严格校验（4 条）。"""
    b4 = dict(base_r2b)
    import pwd as _pwd
    _acct = _pwd.getpwuid(os.getuid()).pw_dir
    _veto_paths = [os.path.join(_acct, ".hermes", "memories", "MEMORY.md"),
                   os.path.join(_acct, ".hermes", "state", "x.json")]
    b4["HERMES_S2D_EXEMPT_EXTRA"] = os.pathsep.join(_veto_paths)
    tj2 = os.path.join(tmp, "targets_veto.json")
    json.dump({"mem": _veto_paths[0], "state": _veto_paths[1]}, open(tj2, "w"))
    r9 = _run_child_env(b4, "probe", tj2)
    checks.append(("EXEMPT_EXTRA=memories|state 仍不豁免",
                   r9["mem"]["exempt"] is False and r9["state"]["exempt"] is False, r9))
    r10 = _child_env_root_with_env(os.path.join(REPO, "packages"), f)
    checks.append(("DG_REPO_ROOT=子目录 → 回落真根", r10["root"] == os.path.realpath(REPO), r10))
    link_repo = os.path.join(tmp, "lnk-repo")
    os.symlink(REPO, link_repo)
    r10b = _child_env_root_with_env(os.path.join(link_repo, "packages"), f)
    checks.append(("DG_REPO_ROOT=经符号链接的子目录 → 回落真根", r10b["root"] == os.path.realpath(REPO), r10b))
    r10c = _child_env_root_with_env("/nonexistent-xyz-r2b", f)
    checks.append(("DG_REPO_ROOT=不存在 → 回落真根", r10c["root"] == os.path.realpath(REPO), r10c))


def _checks_identity(tmp, checks):
    """3) 浅克隆 identity 三态 / 洗红 / 非 git / 空仓（8 条）。"""
    src = os.path.join(tmp, "src")
    os.makedirs(src)
    _git(src, "init", "-q")
    _wpol(src)
    open(os.path.join(src, "a.txt"), "w").write("a\n")
    _git(src, "add", "a.txt")
    _git(src, "commit", "-q", "-m", "c1")
    shallow = os.path.join(tmp, "shallow")
    subprocess.run(["git", "clone", "-q", "--depth", "1", "file://" + src, shallow],
                   capture_output=True, text=True, timeout=60)
    r3 = _child("evidence", shallow)
    checks.append(("浅克隆 identity rc=2", r3["rc"] == 2, r3))
    checks.append(("浅克隆 identity UNVERIFIED/PARTIAL（非假绿）",
                   r3["ok"] is False and "UNVERIFIED" in r3["msg"], r3))
    # 对照组：全量仓 + gmail 提交 → 必红（不是一概 UNVERIFIED）
    full = os.path.join(tmp, "full")
    os.makedirs(full)
    _git(full, "init", "-q")
    _wpol(full)
    open(os.path.join(full, "b.txt"), "w").write("b\n")
    _git(full, "add", "b.txt")
    _git(full, "commit", "-q", "-m", "c1", env={"GIT_AUTHOR_EMAIL": "outsider@example.com",
                                               "GIT_COMMITTER_EMAIL": "outsider@example.com"})
    r4 = _child("evidence", full)
    checks.append(("对照：全量仓 gmail 提交必红", r4["ok"] is False and r4["rc"] == 1, r4))
    # 迭代8-R2a 洗红：浅克隆里 HEAD 是 gmail 提交 → FAIL rc=1 且 msg 含违规身份（不得被 rc=2 掩盖）
    bad_src = os.path.join(tmp, "bad_src")
    os.makedirs(bad_src)
    _git(bad_src, "init", "-q")
    _wpol(bad_src)
    open(os.path.join(bad_src, "x.txt"), "w").write("x\n")
    _git(bad_src, "add", "x.txt")
    _git(bad_src, "commit", "-q", "-m", "gmail-head",
         env={"GIT_AUTHOR_EMAIL": "outside@example.com", "GIT_COMMITTER_EMAIL": "outside@example.com"})
    bad_sh = os.path.join(tmp, "bad_shallow")
    subprocess.run(["git", "clone", "-q", "--depth", "2", "file://" + bad_src, bad_sh],
                   capture_output=True, text=True, timeout=60)
    r5 = _child("evidence", bad_sh)
    checks.append(("浅克隆+HEAD gmail → rc=1 FAIL 且 msg 含 outside@example.com",
                   r5["rc"] == 1 and r5["ok"] is False and "outside@example.com" in r5["msg"], r5))
    # 迭代8-R2a 三态：非 git / 空仓 → rc=2 UNVERIFIED（不是 rc=1 冒充）
    not_repo = os.path.join(tmp, "not-a-repo-dir")
    os.makedirs(not_repo)
    r6 = _child("evidence", not_repo)
    checks.append(("evidence 非 git → rc=2 UNVERIFIED",
                   r6["rc"] == 2 and "UNVERIFIED" in r6["msg"], r6))
    empty = os.path.join(tmp, "empty")
    os.makedirs(empty)
    _git(empty, "init", "-q")
    r7 = _child("evidence", empty)
    checks.append(("evidence 空仓 → rc=2 UNVERIFIED", r7["rc"] == 2 and "UNVERIFIED" in r7["msg"], r7))


def main():
    tmp = tempfile.mkdtemp(prefix="r1-tib-", dir="/tmp")
    checks = []
    try:
        # 夹具：/tmp 下的目标 git 仓（=E2 B1 形态）
        repo = os.path.join(tmp, "target-repo")
        os.makedirs(repo)
        _git(repo, "init", "-q")
        f = os.path.join(repo, "notes.txt")
        open(f, "w").write("hi\n")
        _git(repo, "add", "notes.txt")
        _git(repo, "commit", "-q", "-m", "init")
        other_tmp = os.path.join(tmp, "not-a-repo", "x.txt")

        open(STUB_GATE, "w").write(STUB_SRC)
        base_env = {"HERMES_DG_S2D": "on", "HERMES_DG_S2D_GATE": STUB_GATE}

        # 1) /tmp 目标仓 + helper 一律 ephemeral；2) env 覆盖（拆成 helper，quality 阈值内）
        _checks_tmp_repo(f, other_tmp, checks)
        _checks_env_override(tmp, f, other_tmp, checks)

        # 2b) 豁免链：夹具 + 形状断言 + 否决层/env（拆成 helper，保 27 条全在）
        tj, base_r2b, fake_home = _mk_exemption_fixture(tmp, repo)
        r8 = _run_child_env(base_r2b, "probe", tj)
        _checks_exemption_shapes(r8, checks)
        _checks_exemption_env(tmp, f, fake_home, tj, base_r2b, checks)
        _checks_t1_anchor(tmp, repo, checks)
        _checks_r3c_fix(tmp, repo, checks)
        _checks_r4a_fix(tmp, repo, checks)
        # 3) 浅克隆 identity 三态 / 洗红 / 非 git / 空仓
        _checks_identity(tmp, checks)

        failed = [c for c in checks if not c[1]]
        for name, ok, data in checks:
            if ok:
                print("PASS " + name)
            else:
                print("FAIL " + name + "  data=" + json.dumps(data)[:300])
        print(f"CASES pass={len(checks) - len(failed)} fail={len(failed)} of {len(checks)}")
        return 1 if failed else 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        if os.path.exists(STUB_GATE):
            os.remove(STUB_GATE)


def _checks_t1_anchor(tmp, repo, checks):
    """迭代9-R1：可信根外锚 —— HERMES_HOME 指仓内不再变可信；否决表补全；INPUT_BOUNDARY 不冒充 static。"""
    _load_pkg()
    rep = importlib.import_module(NS + ".rules.repotree")
    s2d = importlib.import_module(NS + ".state.s2d")
    jp = os.path.join(tmp, "t1_probe.json")
    tgt = os.path.join(repo, "cache", "x.txt")
    os.makedirs(os.path.dirname(tgt), exist_ok=True)
    open(tgt, "w").write("x\n")
    json.dump({"cache_in_repo": tgt}, open(jp, "w"))
    before = os.environ.get("HERMES_HOME")
    try:
        # ① HERMES_HOME 指到仓内 → 仓内 cache 仍算仓内（旧实现：被当静态可信根 → 变豁免）
        out1 = _run_child_env({"HERMES_HOME": repo, "HERMES_DG_S2D": "on",
                               "HERMES_DG_S2D_GATE": STUB_GATE}, "probe", jp)
        checks.append(("T1 HERMES_HOME=仓内 → 仓内 cache 仍 in_repo 且不豁免（旧实现会假绿）",
                       out1["cache_in_repo"]["in_repo"] is True
                       and out1["cache_in_repo"]["exempt"] is False, out1["cache_in_repo"]))
        # ② HERMES_HOME=指向仓的符号链接 → 同样不算可信根
        lnk = os.path.join(tmp, "t1_lnk_home")
        if not os.path.lexists(lnk):
            os.symlink(repo, lnk)
        out2 = _run_child_env({"HERMES_HOME": lnk, "HERMES_DG_S2D": "on",
                               "HERMES_DG_S2D_GATE": STUB_GATE}, "probe", jp)
        checks.append(("T1 HERMES_HOME=符号链接到仓 → 仍 in_repo 且不豁免",
                       out2["cache_in_repo"]["in_repo"] is True
                       and out2["cache_in_repo"]["exempt"] is False, out2["cache_in_repo"]))
        # ③ 显式 register_trusted_root(仓) → 拒绝（双向包含）
        _c, ok = rep.register_trusted_root(repo, "t1-fixture")
        checks.append(("T1 register_trusted_root(仓内) → 拒绝", ok is False, ok))
        # ④ 否决表补全：~/kaah、restic 名、passwd 锚定 memories（改 env HERMES_HOME 也挡得住）
        os.environ["HERMES_HOME"] = os.path.join(tmp, "t1_other_home")
        checks.append(("T1 veto 命中 ~/kaah", s2d._s2d_hits_veto(
            os.path.join(rep._account_home(), "kaah", "a.md")) is True, None))
        checks.append(("T1 veto 命中 restic 仓名（任意位置）",
                       s2d._s2d_hits_veto("/data/restic-kaah-repo/objects/x") is True, None))
        checks.append(("T1 veto passwd 锚定 memories（env HERMES_HOME 改了也挡）",
                       s2d._s2d_hits_veto(os.path.join(rep._account_home(), ".hermes",
                                                       "memories", "MEMORY.md")) is True, None))
        # ⑤ INPUT_BOUNDARY：env 派生不得标 static/trusted
        tb = " ".join(rep.INPUT_BOUNDARY.get("trusted", []))
        ub = " ".join(rep.INPUT_BOUNDARY.get("untrusted", []))
        checks.append(("T1 INPUT_BOUNDARY trusted 不含 $HERMES_HOME 静态措辞",
                       "$HERMES_HOME" not in tb and "HERMES_HOME" in ub, tb[:60]))
    finally:
        if before is None:
            os.environ.pop("HERMES_HOME", None)
        else:
            os.environ["HERMES_HOME"] = before


def _checks_r3c_fix(tmp, repo, checks):
    """迭代9-R3c-fix：把攻击面表 AS-11 TMPDIR / AS-12 HOME 补成 tested（真能红 + 真能绿）。"""
    _load_pkg()
    rep = importlib.import_module(NS + ".rules.repotree")
    s2d = importlib.import_module(NS + ".state.s2d")
    jp = os.path.join(tmp, "r3c_probe.json")
    tgt = os.path.join(repo, "cache", "y.txt")
    os.makedirs(os.path.dirname(tgt), exist_ok=True)
    open(tgt, "w").write("y\n")
    json.dump({"cache_in_repo": tgt}, open(jp, "w"))
    acct = rep._account_home()
    acct_cache_scratch = os.path.join(acct, ".hermes", "cache", "scratch", "r3c_tmp_probe")
    fake_home = os.path.join(tmp, "r3c_fakehome")
    os.makedirs(os.path.join(fake_home, ".hermes", "cache"), exist_ok=True)
    ext_tmp = os.path.join(tmp, "r3c_ext_tmp")
    os.makedirs(ext_tmp, exist_ok=True)
    base_on = {"HERMES_DG_S2D": "on", "HERMES_DG_S2D_GATE": STUB_GATE}

    # ① TMPDIR=仓内 → 不得当可信临时根；仓内 cache 仍 in_repo 且不豁免
    e1 = dict(base_on); e1["TMPDIR"] = repo
    o1 = _run_child_env(e1, "probe", jp)
    tr1 = o1["_root"]["trusted"]
    checks.append(("R3c TMPDIR=仓内 → 不进可信根（trusted 无 repo 前缀根）",
                   not any(p == repo or p.startswith(repo + os.sep) for p in tr1), tr1[-3:]))
    checks.append(("R3c TMPDIR=仓内 → 仓内 cache 仍 in_repo 且不豁免",
                   o1["cache_in_repo"]["in_repo"] is True and o1["cache_in_repo"]["exempt"] is False,
                   o1["cache_in_repo"]))
    # ② TMPDIR=外部非 cache 目录 → 不信任
    e2 = dict(base_on); e2["TMPDIR"] = ext_tmp
    o2 = _run_child_env(e2, "probe", jp)
    checks.append(("R3c TMPDIR=外部非 cache 目录 → 不进可信根",
                   not any(p == ext_tmp or p.startswith(ext_tmp + os.sep) for p in o2["_root"]["trusted"]),
                   ext_tmp))
    # ③ TMPDIR 在可信 cache 根下 → 可信（正向）
    e3 = dict(base_on); e3["TMPDIR"] = acct_cache_scratch
    o3 = _run_child_env(e3, "probe", jp)
    checks.append(("R3c TMPDIR=passwd 账号 cache 下 → 进可信根（正向）",
                   acct_cache_scratch in o3["_root"]["trusted"], o3["_root"]["trusted"][-3:]))
    # ④ HOME=伪造目录（含 .hermes/cache）→ 账号锚定仍是 passwd，伪造 .hermes 不进可信根
    e4 = dict(base_on); e4["HOME"] = fake_home
    o4 = _run_child_env(e4, "probe", jp)
    tr4 = o4["_root"]["trusted"]
    checks.append(("R3c HOME=伪造目录 → 可信根仍 passwd 锚定（无 fakehome 根）且 acct==passwd",
                   o4["_root"]["acct"] == acct
                   and not any(p.startswith(fake_home + os.sep) or p == fake_home for p in tr4),
                   o4["_root"]["acct"]))
    # ⑤ HOME=仓内 → 仍不把仓内当可信根；否决区（passwd 锚定 memories）仍拦
    e5 = dict(base_on); e5["HOME"] = repo
    o5 = _run_child_env(e5, "probe", jp)
    tr5 = o5["_root"]["trusted"]
    before_home = os.environ.get("HOME")
    try:
        os.environ["HOME"] = repo
        veto_ok = s2d._s2d_hits_veto(os.path.join(acct, ".hermes", "memories", "MEMORY.md")) is True
    finally:
        if before_home is None:
            os.environ.pop("HOME", None)
        else:
            os.environ["HOME"] = before_home
    checks.append(("R3c HOME=仓内 → 仓内不进可信根 且 passwd 锚定 memories 仍被 veto 拦",
                   not any(p == repo or p.startswith(repo + os.sep) for p in tr5) and veto_ok,
                   {"veto": veto_ok, "trusted_tail": tr5[-2:]}))
    # ⑥ 事实：~ 展开仍读 HOME（passwd 只用于可信根/否决锚定，不替代 expanduser）—— 如实断言
    before_home = os.environ.get("HOME")
    try:
        os.environ["HOME"] = fake_home
        expanded = rep._safe_abspath("~/r3c_x")
    finally:
        if before_home is None:
            os.environ.pop("HOME", None)
        else:
            os.environ["HOME"] = before_home
    checks.append(("R3c 事实记录：~ 展开仍读 HOME（HOME=fake → safepath('~/x') 在 fake 下）",
                   expanded == os.path.join(fake_home, "r3c_x"), expanded))


def _checks_r4a_fix(tmp, repo, checks):
    """迭代9-R4a-fix：仓在可信根下（cache/scratch clone）→ 根保留 + 仓内路径仍受保护；root 在仓内 → 拒绝。"""
    _load_pkg()
    rep = importlib.import_module(NS + ".rules.repotree")
    acct = rep._account_home()
    cache_root = os.path.join(acct, ".hermes", "cache")
    scratch = os.path.join(cache_root, "scratch")
    os.makedirs(scratch, exist_ok=True)
    inner = tempfile.mkdtemp(prefix="r4a_fix_repo_", dir=scratch)
    subprocess.run(["git", "-C", inner, "init", "-q", "-b", "main"], check=False)
    inner_file = os.path.join(inner, "cache", "x.txt")
    os.makedirs(os.path.dirname(inner_file), exist_ok=True)
    open(inner_file, "w").write("x\n")
    sib = tempfile.mkdtemp(prefix="r4a_fix_sib_", dir=scratch)
    sib_file = os.path.join(sib, "t.txt")
    open(sib_file, "w").write("t\n")
    old_tree = rep.REPO_TREE
    try:
        # ① 仓在可信根下：根仍保留（旧 R1 双向包含会整条丢弃）
        rep.REPO_TREE = rep._safe_abspath(inner)
        roots = rep._trusted_runtime_roots()
        checks.append(("R4a-fix 仓在可信根下（cache/scratch clone）→ 可信根仍保留（含 ~/.hermes/cache）",
                       cache_root in roots, roots[:2]))
        # ② 该仓内路径仍 in_repo=True / 不豁免（repo 优先）
        checks.append(("R4a-fix 仓在可信根下 → 仓内路径仍 in_repo 且不 trusted_tmp",
                       rep.in_repo_tree(inner_file) is True
                       and rep._is_trusted_tmp(inner_file) is False, None))
        # ③ 同 cache 下、仓外的兄弟临时目录 → 仍 trusted / in_repo False
        checks.append(("R4a-fix 同 cache 下兄弟临时目录（仓外）→ 仍 trusted 且 in_repo False",
                       rep._is_trusted_tmp(sib_file) is True and rep.in_repo_tree(sib_file) is False, None))
        # ④ root 落在仓内（或 == 仓）→ 拒绝
        _c1, ok1 = rep.register_trusted_root(os.path.join(rep.REPO_TREE, "sub"), "r4a-fixture")
        _c2, ok2 = rep.register_trusted_root(rep.REPO_TREE, "r4a-fixture")
        checks.append(("R4a-fix register_trusted_root(根在仓内 或 == 仓) → 拒绝",
                       ok1 is False and ok2 is False, (ok1, ok2)))
    finally:
        rep.REPO_TREE = old_tree
    # ⑤ HERMES_HOME 指到仓内 → 仍拒（不放松）
    before = os.environ.get("HERMES_HOME")
    try:
        os.environ["HERMES_HOME"] = inner
        checks.append(("R4a-fix HERMES_HOME=仓内 → 仍被拒（_validated_env_hermes_home == 空）",
                       rep._validated_env_hermes_home() == "", None))
    finally:
        if before is None:
            os.environ.pop("HERMES_HOME", None)
        else:
            os.environ["HERMES_HOME"] = before


def _run_child_env(env_extra, mode, *args):
    e = dict(os.environ)
    e.update(env_extra)
    p = subprocess.run([sys.executable, os.path.abspath(__file__), "--child", mode, *args],
                       capture_output=True, text=True, timeout=120, env=e)
    if p.returncode != 0:
        raise AssertionError(f"child {mode} rc={p.returncode}: {p.stdout[-500:]} {p.stderr[-700:]}")
    return json.loads(p.stdout.strip().splitlines()[-1])


def _child_env_root_with_env(env_root, target):
    return _run_child_env({"HERMES_DG_REPO_ROOT": env_root}, "env_root", target)


def _child_s2d_with_env(env_extra, repo_file, other_tmp):
    extra = dict(env_extra)
    extra.update({"HERMES_DG_S2D": "on", "HERMES_DG_S2D_GATE": STUB_GATE})
    return _run_child_env(extra, "s2d", repo_file, other_tmp)


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "--child":
        mode = sys.argv[2]
        if mode == "s2d":
            _child_s2d(sys.argv[3], sys.argv[4])
        elif mode == "env_root":
            _child_env_root(sys.argv[3])
        elif mode == "evidence":
            _child_evidence(sys.argv[3])
        elif mode == "probe":
            _child_probe(sys.argv[3])
        else:
            sys.exit(3)
    else:
        sys.exit(main())
