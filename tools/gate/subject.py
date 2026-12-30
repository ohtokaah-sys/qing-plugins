"""subject.py — T5c1b：subject 只读快照 → 校验 → judge view（control overlay）。

流水线（对应 T5c_meta_plan.md §2.3，本轮先落最小可用版）：
1. raw 目录校验（不执行任何候选代码，只做文件/元数据检查）：
   - 拒绝 symlink / 特殊文件（os.lstat S_ISLNK / 非普通文件）；文件数 ≤ 20000、总字节 ≤ 200MB；
   - 拒绝路径逃逸（文件相对路径含 `..` 或绝对路径）。
2. raw → 临时 git 仓 commit → `HEAD^{tree}` 必须等于 control 仓 `GATE_HEAD_SHA^{tree}`（默认 control HEAD）；
   不一致 → SubjectError("subject-tree-mismatch")（调用方 UNVERIFIED rc2）。
3. judge view = raw 拷贝 + control overlay：`gate-policy.json`、`release-gate.policy.yaml`、
   `tools/gate/**`、`tools/*.py` 从 control 仓覆盖；逐文件 sha256 与 control 对比一致才返回。
   judge 自建 git 仓（commit judge），objects/info/alternates 指向 control 仓 objects（只读对象可达）。
4. 调用方只能 import control 仓里的 tools（sys.path 只放 control_root）；judge 永不上 sys.path。

纯 stdlib；不修改 subject（只读）。
"""
import hashlib
import os
import shutil
import stat
import subprocess
import tempfile

MAX_FILES = 20000
MAX_BYTES = 200 * 1024 * 1024
CONTROL_TOP_FILES = ("gate-policy.json", "release-gate.policy.yaml")


class SubjectError(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def _git(cwd, args, input_text=None):
    return subprocess.run(["git", "-C", cwd] + list(args), capture_output=True, text=True,
                          input=input_text, timeout=120)


def _validate_raw(raw):
    """拒绝 symlink/特殊项/路径逃逸/超限。返回 (n_files, total_bytes)。"""
    n, total = 0, 0
    for dirpath, dirnames, filenames in os.walk(raw):
        for name in list(dirnames) + list(filenames):
            p = os.path.join(dirpath, name)
            rel = os.path.relpath(p, raw)
            if rel.startswith("..") or os.path.isabs(rel) or "/.." in ("/" + rel):
                raise SubjectError("subject-path-escape")
            st = os.lstat(p)
            if stat.S_ISLNK(st.st_mode):
                raise SubjectError("subject-special-entry")
            if stat.S_ISDIR(st.st_mode):
                continue
            if not stat.S_ISREG(st.st_mode):
                raise SubjectError("subject-special-entry")
            n += 1
            total += st.st_size
            if n > MAX_FILES or total > MAX_BYTES:
                raise SubjectError("subject-too-large")
    return n, total


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _init_git_commit(tree_dir, msg):
    r = _git(tree_dir, ["init", "-q"])
    if r.returncode != 0:
        raise SubjectError("git-init-failed")
    r = _git(tree_dir, ["add", "-A", "-f", "."])
    if r.returncode != 0:
        raise SubjectError("git-add-failed")
    r = _git(tree_dir, ["-c", "user.name=g", "-c", "user.email=g@invalid", "commit", "-qm", msg,
                        "--allow-empty"])
    if r.returncode != 0:
        raise SubjectError("git-commit-failed")
    r = _git(tree_dir, ["rev-parse", "HEAD^{tree}"])
    return r.stdout.strip()


def _overlay_control(control_root, judge):
    """从 control 覆盖控制面文件到 judge；逐文件 sha256 对比，任何不一致 → SubjectError。"""
    pairs = []
    for f in CONTROL_TOP_FILES:
        src = os.path.join(control_root, f)
        if os.path.isfile(src):
            pairs.append((src, os.path.join(judge, f)))
    gdir = os.path.join(control_root, "tools", "gate")
    for dirpath, dirnames, filenames in os.walk(gdir):
        dirnames[:] = [d for d in dirnames if d != "__pycache__"]
        for fn in filenames:
            if fn.endswith(".pyc"):
                continue
            src = os.path.join(dirpath, fn)
            rel = os.path.relpath(src, control_root)
            pairs.append((src, os.path.join(judge, rel)))
    tdir = os.path.join(control_root, "tools")
    for fn in os.listdir(tdir):
        if fn.endswith(".py") and os.path.isfile(os.path.join(tdir, fn)):
            pairs.append((os.path.join(tdir, fn), os.path.join(judge, "tools", fn)))
    for src, dst in pairs:
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copy2(src, dst)
        if os.path.exists(src) and _sha256(src) != _sha256(dst):
            raise SubjectError("judge-overlay-sha-mismatch")
    return len(pairs)


def _prune_to_tracked(control_root, head, tree_dir):
    """T8-fix1 F11：subject 目录按【候选 head】的 git 跟踪清单裁剪（不再用 control HEAD；候选新增文件必须保留，否则「只新增文件」会被裁成 base 逃逸）。"""
    r = _git(control_root, ["ls-tree", "-r", "-z", "--name-only", head])
    if r.returncode != 0:
        raise SubjectError("tree-list-failed")
    tracked = set(x for x in r.stdout.split("\0") if x)
    for dirpath, dirnames, filenames in os.walk(tree_dir):
        dirnames[:] = [d for d in dirnames if d != ".git"]
        for name in filenames:
            p = os.path.join(dirpath, name)
            rel = os.path.relpath(p, tree_dir).replace(os.sep, "/")
            if rel not in tracked:
                os.unlink(p)


def materialize(control_root, subject_dir, head_sha=None, work_root=None):
    """subject_dir → judge view 目录（含 git 仓 + alternates）。失败抛 SubjectError(reason)。"""
    control_root = os.path.abspath(control_root)
    if not subject_dir or not os.path.isdir(subject_dir):
        raise SubjectError("subject-missing")
    subj = os.path.abspath(subject_dir)
    raw = subj
    _validate_raw(raw)
    head = head_sha or _git(control_root, ["rev-parse", "HEAD"]).stdout.strip()
    if not head:
        raise SubjectError("control-head-unknown")
    tmp = tempfile.mkdtemp(prefix="gate_judge_", dir=work_root)
    raw_git = os.path.join(tmp, "raw_git")
    shutil.copytree(raw, raw_git, symlinks=True, ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc"))
    _prune_to_tracked(control_root, head, raw_git)  # T8-fix1 F11：head=候选 head（head_sha 传入）
    t_raw = _init_git_commit(raw_git, "raw")
    t_ctrl = _git(control_root, ["rev-parse", "%s^{tree}" % head]).stdout.strip()
    if t_raw != t_ctrl:
        raise SubjectError("subject-tree-mismatch")
    judge = os.path.join(tmp, "judge")
    # 从已裁剪、已校验的 raw_git 拷（不含 .git；保证 judge 树 = head 树 + control overlay）
    shutil.copytree(raw_git, judge, symlinks=True, ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc"))
    _overlay_control(control_root, judge)
    _init_git_commit(judge, "judge")
    # R14 integration: judge 是合成单提交树（无祖先链）；标记它，让 anchor_provider 使用 view 模式（保留 SELF/REACHABLE/PROTECTED_REF，跳过 STRICT_ANCESTOR 比较），
    # 避免材料化 judge 的 declaration 探针因 base 非合成 HEAD 祖先而 no-base-anchor 回归。
    with open(os.path.join(judge, ".git", "GATE_JUDGE_VIEW"), "w", encoding="utf-8") as _jv:
        _jv.write("1\n")
    alt = os.path.join(judge, ".git", "objects", "info", "alternates")
    os.makedirs(os.path.dirname(alt), exist_ok=True)
    # control 可能是 git linked worktree（.git 是 gitdir 指针文件）→ 用 rev-parse --git-path objects 取真实对象库
    objdir = _git(control_root, ["rev-parse", "--git-path", "objects"]).stdout.strip()
    if not os.path.isabs(objdir):
        objdir = os.path.abspath(os.path.join(control_root, objdir))
    with open(alt, "w") as fh:
        fh.write(objdir + "\n")
    return judge
