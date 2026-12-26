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
STUB_GATE = os.path.join(HERE, "_r1_stub_s2d_gate.py")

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


def _child_evidence(repo_dir):
    ev_path = os.path.join(REPO, "tools", "evidence.py")
    spec = importlib.util.spec_from_file_location("ev_r1_tib", ev_path)
    ev = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ev)
    rc, out = ev.git_identity_log(repo_dir)
    ok, msg = ev.evaluate_identity(rc, out)
    print(json.dumps({"rc": rc, "out": out[:80], "ok": ok, "msg": msg}))
    return None


def _git(repo, *args, env=None):
    e = dict(os.environ)
    e.update({"GIT_AUTHOR_NAME": "ohtokaah-sys", "GIT_AUTHOR_EMAIL": "ohtok@users.noreply.github.com",
              "GIT_COMMITTER_NAME": "ohtokaah-sys", "GIT_COMMITTER_EMAIL": "ohtok@users.noreply.github.com"})
    if env:
        e.update(env)
    return subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True, env=e, timeout=60)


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

        # 1) /tmp 目标仓 + helper 一律 ephemeral
        os.environ.update(base_env)
        r1 = _child("s2d", f, other_tmp)
        checks.append(("tmp-repo in_repo_tree=True", r1["in_repo"] is True, r1))
        checks.append(("tmp-repo s2d 不豁免（/tmp 前缀）", r1["exempt_repo_file"] is False, r1))
        checks.append(("tmp-repo helper 单次说 ephemeral 也不豁免", r1["eph_check"] is False, r1))
        checks.append(("tmp-repo 不进批量缓存", r1["cached_repo_file"] is False, r1))
        checks.append(("tmp-repo prefetch 后仍不豁免", r1["exempt_after_prefetch"] is False, r1))
        checks.append(("仓外 /tmp 原语义保持（不误伤）", r1["other_tmp_exempt"] is True, r1))

        # 2) env 覆盖：不存在路径 / 无关目录 / extra 前缀
        r2a = _child_env_root_with_env("/nonexistent-r1-root", tmp)
        checks.append(("HERMES_DG_REPO_ROOT=/nonexistent 被忽略",
                       r2a["in_repo"] is False and r2a["root"] == os.path.realpath(REPO), r2a))
        r2b = _child_env_root_with_env(tmp, tmp)
        checks.append(("HERMES_DG_REPO_ROOT=无关目录 被忽略", r2b["in_repo"] is False, r2b))
        r2c = _child_env_root_with_env(REPO, os.path.join(REPO, "README.md"))
        checks.append(("HERMES_DG_REPO_ROOT=本仓 接受", r2c["in_repo"] is True and r2c["root"] == os.path.realpath(REPO), r2c))
        r1b = _child_s2d_with_env({"HERMES_S2D_EXEMPT_EXTRA": "/tmp/"}, f, other_tmp)
        checks.append(("HERMES_S2D_EXEMPT_EXTRA=/tmp 打不穿仓内", r1b["exempt_repo_file"] is False, r1b))

        # 3) 浅克隆 identity：rc=2 + SHALLOW → UNVERIFIED/PARTIAL
        src = os.path.join(tmp, "src")
        os.makedirs(src)
        _git(src, "init", "-q")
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

        failed = [c for c in checks if not c[1]]
        for name, ok, data in checks:
            print(("PASS " if ok else "FAIL ") + name + "" if ok else "  data=" + json.dumps(data)[:300])
        print(f"CASES pass={len(checks) - len(failed)} fail={len(failed)} of {len(checks)}")
        return 1 if failed else 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        if os.path.exists(STUB_GATE):
            os.remove(STUB_GATE)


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
        else:
            sys.exit(3)
    else:
        sys.exit(main())
