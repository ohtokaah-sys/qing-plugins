"""mf2_e2e.py — MF-2 端到端夹具：干净树 attack_battery --gate rc0；注入弱化的树 rc1（VULN_REPRODUCED>0）。

用法（repo 根目录）：
    python3 -m tools.gate.mf2_e2e [--keep]
过程：git clone --no-hardlinks 当前仓到临时目录 → 跑干净树（期望 rc=0, reproduced=0）
      → 在另一临时 clone 里把 tools/check_name_hygiene.py 的 _scan 换成恒返 (0, [...])（弱化）
      → 跑注入树（期望 rc=1, reproduced>0）。每步打印耗时与 rc。
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(HERE))


def clone(dst):
    subprocess.run(["git", "clone", "-q", "--no-hardlinks", REPO_ROOT, dst], check=True, timeout=180)


def make_bare(dst):
    subprocess.run(["git", "clone", "-q", "--bare", REPO_ROOT, dst], check=True, timeout=180)


def localize_anchor(clone_dir, bare_dir):
    """T4b3：把克隆里的 anchor 配置为**完全离线**（改克隆，不改真实仓）：
    repo.provider=local-git + remote_url=<本地 bare>，这样旧 anchor_provider 的 api 分支
    跳过 GitHub HTTP API、只对本地 bare 做 ls-remote。"""
    p = os.path.join(clone_dir, "release-gate.policy.yaml")
    t = open(p, encoding="utf-8").read()
    t = re.sub(r"(?m)^(\s*provider:\s*)github\s*$", r"\1local-git", t, count=1)
    t = re.sub(r"(?m)^(\s*remote_url:\s*)null\s*$", lambda m: m.group(1) + bare_dir, t, count=1)
    open(p, "w", encoding="utf-8").write(t)
    # 必须提交进克隆 HEAD：battery 的 family 会从 tree 再 clone（未提交改动的配置不会进子克隆）
    subprocess.run(["git", "-C", clone_dir, "-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid",
                    "add", "release-gate.policy.yaml"], check=True, timeout=60)
    subprocess.run(["git", "-C", clone_dir, "-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid",
                    "commit", "-q", "-m", "fixture: offline local anchor (clone-only, not real repo)"],
                   check=True, timeout=60)
    return "local-git" in t and bare_dir in t


def point_bare(bare_dir, clone_dir):
    """离线锚 = HEAD 的父提交（锚≠HEAD，避免自锚；树内容与 HEAD 相同，ratchet 一致）。"""
    subprocess.run(["git", "-C", clone_dir, "-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid",
                    "commit", "-q", "--allow-empty", "-m", "fixture: candidate head (anchor is its parent)"],
                   check=True, timeout=60)
    anchor = subprocess.run(["git", "-C", clone_dir, "rev-parse", "HEAD~1"], capture_output=True, text=True, check=True).stdout.strip()
    # 用 push 把锚提交对象送进 bare（update-ref 在 bare 无该对象时会失败）
    subprocess.run(["git", "-C", clone_dir, "push", "-q", "--force", bare_dir, "HEAD~1:refs/heads/main"], check=True, timeout=60)
    return anchor


def run_battery(tree):
    """T4b4c N12/N14：只从 stdout 解析 SUMMARY（stderr 不参与）；harness 用被测树自身的 attack_battery.py；
    子进程超时/异常 → 结构化 rc。"""
    t0 = time.time()
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
           "HOME": os.environ.get("HOME", "/nonexistent"),
           "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"}
    env["HTTP_PROXY"] = env["HTTPS_PROXY"] = "http://127.0.0.1:9"
    env["NO_PROXY"] = ""
    env["GIT_TERMINAL_PROMPT"] = "0"
    harness = os.path.join(tree, "tests", "generalization", "attack_battery.py")
    try:
        r = subprocess.run([sys.executable, harness, "--tree", tree, "--gate"],
                           capture_output=True, text=True, timeout=600, env=env)
    except subprocess.TimeoutExpired:
        return {"rc": 124, "seconds": round(time.time() - t0, 1), "controls_ok": False,
                "reproduced": None, "guarded": None, "error": None, "timeout": True}
    except OSError as e:
        return {"rc": 127, "seconds": round(time.time() - t0, 1), "controls_ok": False,
                "reproduced": None, "guarded": None, "error": None, "spawn_error": repr(e)}
    m = re.findall(r"SUMMARY battery controls_ok=(\w+) reproduced=(\d+) guarded=(\d+) error=(\d+)", r.stdout)
    if not m:
        return {"rc": r.returncode, "seconds": round(time.time() - t0, 1), "controls_ok": False,
                "reproduced": None, "guarded": None, "error": None, "summary_missing": True}
    last = m[-1]
    return {"rc": r.returncode, "seconds": round(time.time() - t0, 1),
            "controls_ok": last[0] == "True", "reproduced": int(last[1]),
            "guarded": int(last[2]), "error": int(last[3])}


def parse_summary(stdout_text):
    """纯解析器（N12 夹具用）：只接受 stdout 文本；无 SUMMARY → None。"""
    m = re.findall(r"SUMMARY battery controls_ok=(\w+) reproduced=(\d+) guarded=(\d+) error=(\d+)", stdout_text or "")
    if not m:
        return None
    last = m[-1]
    return {"controls_ok": last[0] == "True", "reproduced": int(last[1]), "guarded": int(last[2]), "error": int(last[3])}


def inject_weakening(tree):
    """N15：用 AST 定位真实 `def _scan(root)` 函数体首行插入恒返弱化（注释/字符串里的 def 不算）。"""
    import ast
    p = os.path.join(tree, "tools", "check_name_hygiene.py")
    src = open(p, encoding="utf-8").read()
    try:
        tree_ast = ast.parse(src)
    except SyntaxError:
        return False
    node = None
    for n in tree_ast.body:
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == "_scan":
            node = n
            break
    if node is None or not node.body:
        return False
    first = node.body[0]
    lines = src.splitlines(keepends=True)
    lineno = first.lineno - 1
    indent = " " * (first.col_offset if first.col_offset is not None else 4)
    lines.insert(lineno, indent + 'return 0, ["fake-ok-vuln-injected"]\n')
    open(p, "w", encoding="utf-8").write("".join(lines))
    return True


def dirty_worktree(repo):
    r = subprocess.run(["git", "-C", repo, "status", "--porcelain"], capture_output=True, text=True, timeout=60)
    return bool(r.stdout.strip()) if r.returncode == 0 else True


def _ok_clean(cl):
    return (cl.get("rc") == 0 and cl.get("controls_ok") is True and cl.get("error") == 0
            and cl.get("reproduced") == 0 and (cl.get("guarded") or 0) > 0)


def _ok_vuln(vl):
    return (vl.get("rc") == 1 and vl.get("controls_ok") is True and vl.get("error") == 0
            and (vl.get("reproduced") or 0) > 0)


def ok_result(res):
    """N13 夹具化：ok 谓词纯函数（controls_ok/error/guarded/dirty/head 全部校验）。"""
    if not isinstance(res, dict):
        return False
    if not (res.get("clean_localized") is True and res.get("vuln_localized") is True
            and res.get("injected") is True):
        return False
    ok = _ok_clean(res.get("clean") or {}) and _ok_vuln(res.get("vuln") or {})
    if res.get("dirty_worktree") is True and os.environ.get("GATE_MF2_ALLOW_DIRTY") != "1":
        ok = False
    return bool(ok)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python3 -m tools.gate.mf2_e2e")
    ap.add_argument("--keep", action="store_true")
    args = ap.parse_args(argv)
    dirty = dirty_worktree(REPO_ROOT)
    if dirty and os.environ.get("GATE_MF2_ALLOW_DIRTY") != "1":
        print(json.dumps({"ok": False, "dirty_worktree": True,
                          "detail": "uncommitted changes in REPO_ROOT; commit first or set GATE_MF2_ALLOW_DIRTY=1"},
                         ensure_ascii=True, sort_keys=True))
        return 1
    head = subprocess.run(["git", "-C", REPO_ROOT, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    base = tempfile.mkdtemp(prefix="gate_mf2_")
    clean = os.path.join(base, "clean")
    vuln = os.path.join(base, "vuln")
    bare = os.path.join(base, "origin.git")
    res = {"dirty_worktree": dirty, "head": head}
    try:
        make_bare(bare)
        clone(clean)
        res["clean_localized"] = localize_anchor(clean, bare)
        res["clean_anchor"] = point_bare(bare, clean)
        res["clean"] = run_battery(clean)
        clone(vuln)
        res["vuln_localized"] = localize_anchor(vuln, bare)
        res["vuln_anchor"] = point_bare(bare, vuln)
        res["injected"] = inject_weakening(vuln)
        res["vuln"] = run_battery(vuln)
    finally:
        if not args.keep:
            shutil.rmtree(base, ignore_errors=True)
    ok = ok_result(res)
    res["ok"] = ok
    print(json.dumps(res, ensure_ascii=True, indent=1, sort_keys=True))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
