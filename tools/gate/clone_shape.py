"""clone_shape.py — T7b：仓库/克隆形态探测（只读；fail-closed 返回结构，不崩）。

probe(root) -> {"bare","shallow","worktree","commits","head","problems"}
base_reachable(root, base) -> bool（`git cat-file -e <base>^{commit}`；浅克隆/非祖先对象不可达 → False）
is_ancestor(root, a, b) -> bool | None（None=git 报错）
"""
import os
import subprocess


def _g(root, *args):
    # B7：禁止 git 向上发现外层仓（如 TMPDIR 落在 ~/.hermes git 树内），否则 plain 目录被误判为 git 仓
    env = dict(os.environ)
    rp = os.path.realpath(os.path.abspath(root))
    parent = os.path.dirname(rp)
    if parent and parent != rp:
        env["GIT_CEILING_DIRECTORIES"] = parent
    return subprocess.run(["git", "-C", root] + list(args), capture_output=True, text=True,
                          timeout=60, env=env)


def probe(root):
    root = os.path.abspath(root)
    out = {"bare": False, "shallow": False, "worktree": False, "commits": 0, "head": None, "problems": []}
    r = _g(root, "rev-parse", "--is-bare-repository")
    if r.returncode != 0:
        out["problems"].append("not-a-git-repo")
        return out
    out["bare"] = r.stdout.strip() == "true"
    r = _g(root, "rev-parse", "--is-shallow-repository")
    out["shallow"] = r.returncode == 0 and r.stdout.strip() == "true"
    r = _g(root, "rev-parse", "--git-dir")
    r2 = _g(root, "rev-parse", "--git-common-dir")
    if r.returncode == 0 and r2.returncode == 0 and os.path.abspath(r.stdout.strip()) != os.path.abspath(r2.stdout.strip()):
        # worktree 的 git-dir 在 .git/worktrees/<name>，common-dir 是主 .git
        out["worktree"] = ".git/worktrees" in r.stdout.strip().replace(os.sep, "/")
    r = _g(root, "rev-parse", "HEAD")
    if r.returncode != 0:
        out["problems"].append("no-commits")
        return out
    out["head"] = r.stdout.strip()
    r = _g(root, "rev-list", "--count", "HEAD")
    if r.returncode == 0 and r.stdout.strip().isdigit():
        out["commits"] = int(r.stdout.strip())
    return out


def base_reachable(root, base):
    if not base:
        return False
    return _g(root, "cat-file", "-e", "%s^{commit}" % base).returncode == 0


def is_ancestor(root, a, b):
    r = _g(root, "merge-base", "--is-ancestor", a, b)
    if r.returncode == 0:
        return True
    if r.returncode == 1:
        return False
    return None
