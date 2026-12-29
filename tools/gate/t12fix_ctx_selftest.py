#!/usr/bin/env python3
"""t12fix_ctx_selftest.py — T12-2 Batch1 A：控制面平面摘要 @dir 键碰撞负向夹具。

回归点：_plane_digest 对不同 CONTROL_DIRS 下同名相对路径必须生成互不覆盖的键，
否则候选只改 tools/x.py 时会被同名 tests/x.py 覆盖导致 control_diff 漏报（P1-2）。
"""
import os
import subprocess
import sys
import tempfile

from . import context as C


def _git(d, *args):
    return subprocess.run(["git", "-C", d] + list(args), capture_output=True, text=True, check=True).stdout.strip()


def _mk_repo(dirpath, files):
    os.makedirs(dirpath, exist_ok=True)
    _git(dirpath, "init", "-q", "-b", "main")
    for rel, content in files.items():
        p = os.path.join(dirpath, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(content)
    _git(dirpath, "add", "-A")
    _git(dirpath, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "base")
    return _git(dirpath, "rev-parse", "HEAD")


def _commit_change(dirpath, rel, content, msg):
    p = os.path.join(dirpath, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(content)
    _git(dirpath, "add", "-A")
    _git(dirpath, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", msg)
    return _git(dirpath, "rev-parse", "HEAD")


def main():
    tmp = tempfile.mkdtemp(prefix="t12fix-ctx-")
    cases = []

    def rec(name, ok, detail=""):
        cases.append((name, bool(ok), str(detail)[:200]))

    base_files = {
        "gate-policy.json": "{}\n",
        "tools/gate/ctx_probe.py": "# probe\n",
        "tools/x.py": "a = 1\n",
        "tests/x.py": "b = 2\n",
        "profile/qing/policy_overlay.json": "{}\n",
    }
    repo = os.path.join(tmp, "r1")
    base = _mk_repo(repo, base_files)
    cand_tools = _commit_change(repo, "tools/x.py", "a = 999\n", "change tools/x.py")
    d_base = C._plane_digest(repo, base, "tools/gate", "gate-policy.json")
    d_tools = C._plane_digest(repo, cand_tools, "tools/gate", "gate-policy.json")
    rec("tools_x_change_digest_differs", d_base != d_tools, (d_base[:12], d_tools[:12]))

    cand_tests = _commit_change(repo, "tests/x.py", "b = 999\n", "change tests/x.py")
    d_tests = C._plane_digest(repo, cand_tests, "tools/gate", "gate-policy.json")
    rec("tests_x_change_digest_differs", d_tools != d_tests, (d_tools[:12], d_tests[:12]))

    # 同路径两目录都在时，键必须都出现在摘要计算里：仅改 tests/x.py 而 tools/x.py 回到候选态
    cand_both = _commit_change(repo, "tools/x.py", "a = 1\n", "revert tools/x.py")
    d_both = C._plane_digest(repo, cand_both, "tools/gate", "gate-policy.json")
    rec("same_relpath_two_dirs_both_hashed", d_both != d_base, (d_base[:12], d_both[:12]))

    failed = [c for c in cases if not c[1]]
    for name, ok, detail in cases:
        print("CASE %-42s %s %s" % (name, "PASS" if ok else "FAIL", detail))
    print("T12FIX_CTX_SELFTEST total=%d pass=%d fail=%d" % (len(cases), len(cases) - len(failed), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
