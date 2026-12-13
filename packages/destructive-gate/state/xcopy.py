"""跨盘副本发现（形态/挂载/搜索；自 __init__.py 按符号名无损搬移）。

判据：内容级证明见 xcopy_verify；本模块只负责「找出候选 + 给出形状/挂载/易失性事实」。
"""
import os
import re
import shlex
import subprocess
import time


# ─────────────────────────────────────────────────────────────────────────────
# 跨盘副本 = 合格备份（v15，2026-11-22 / 卡 t_d2936be5 / pending 第 70 行）
#
# 病象：`_has_recent_backup` 只认「目标旁边 / state/s2d_bak 镜像目录」里的 .bak*。
#   把目标先 cp 到外挂盘（<external-disk>、U 盘 /media/*）再删源 ⇒ 门禁报「无最近备份」
#   硬拦（2026-11-19 实测被误拦两次，卡 t_d2936be5）。
#
# 口径（卡面红线，改动时逐条对照）：
#   ① 放宽的唯一依据是**内容级证明**，不是路径假设：
#        文件 → 大小一致 + sha256 逐字节一致（两侧 sha 都进日志/文案）
#        目录 → 文件数与总字节数一致（两个数都打印）+ s2d_gate is-valid-backup 二次判定
#   ② 校验不一致 ⇒ 照旧 block（fail-closed，不 fall-through）；文案必须与「没找到副本」分开
#   ③ `rm -rf` 拦截规则本身一个字不动，只改「是否已有合格备份」这一条判据
#   ④ 文件名只用于**找候选**，绝不用来放行
#
# 候选来源：命令文本里的 cp/rsync 声明 + HERMES_DG_XCOPY_ROOTS（冒号分隔）
#           + 自动发现的其它块设备挂载点（/proc/mounts，与目标不同 st_dev）。
#   自动发现可用 HERMES_DG_XCOPY_AUTOROOTS=0 关掉——只会更严，不会放水。
#   网络盘（cifs/nfs）不进自动发现（扫一次几十秒），要认就显式写进 HERMES_DG_XCOPY_ROOTS。
# ─────────────────────────────────────────────────────────────────────────────
_XCOPY_SHALLOW_DEPTH = 2      # 浅层搜索深度（外挂盘根下新建目录复制是常态）
_XCOPY_MAX_DEPTH = 4          # 名字搜索深度（往外挂盘 cp 到 1–2 层是常态）
_XCOPY_FIND_TIMEOUT = 6       # 单根 find 超时（秒）
_XCOPY_SEARCH_BUDGET = 18.0   # 整轮候选搜索墙钟上限（秒）
_XCOPY_VERIFY_BUDGET = 120.0  # 单次内容校验墙钟上限（秒）
_XCOPY_AUTO_FSTYPES = {
    "ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs", "vfat", "exfat", "ntfs",
    "ntfs3", "fuseblk", "msdos", "hfsplus", "zfs", "jfs", "reiserfs",
    # 2026-11-23（t_c9e9f463）：tmpfs 系也算跨盘。实测里「先把副本落到 /dev/shm 再删」
    # 是常规操作，旧表把它们整族排除 ⇒ 已建好的副本永远不被认，正常命令被拦死。
    "tmpfs", "ramfs", "devtmpfs",
}
# 易失挂载点：算跨盘（能放行），但文案必须标注「重启即失」，别让人把 tmpfs 当长期备份。
_XCOPY_VOLATILE_FSTYPES = {"tmpfs", "ramfs", "devtmpfs"}
# 特例放行：/dev 整体是设备树、不能当搜索根，但 /dev/shm 是可用内存盘。
_XCOPY_SKIP_PREFIX_EXCEPTIONS = ("/dev/shm",)
_XCOPY_AUTO_SKIP_PREFIX = (
    "/proc", "/sys", "/dev", "/boot", "/run", "/snap", "/usr", "/etc",
    "/var/lib", "/var/snap", "/var/cache", "/opt",
)


def _xcopy_kind(p: str) -> str:
    if os.path.isdir(p):
        return '目录'
    if os.path.isfile(p):
        return '文件'
    return '不存在'


def _xcopy_shape(root: str, deadline: float):
    """(文件数, 总字节)；超时/读不动 → None。不跟随符号链接。"""
    n = 0
    total = 0
    stack = [root]
    while stack:
        cur = stack.pop()
        try:
            it = os.scandir(cur)
        except OSError:
            return None
        with it:
            res = _xcopy_shape_entries(it, stack, deadline, n, total)
            if res is None:
                return None
            n, total = res
    return n, total


def _xcopy_shape_entries(it, stack: list, deadline: float, n: int, total: int):
    """扫一个目录的条目 → 累计后的 (n, total)；超时 / stat 失败 → None。"""
    for ent in it:
        if time.time() > deadline:
            return None
        try:
            if ent.is_dir(follow_symlinks=False):
                stack.append(ent.path)
            elif ent.is_file(follow_symlinks=False):
                n += 1
                total += ent.stat(follow_symlinks=False).st_size
        except OSError:
            return None
    return n, total


def _xcopy_mount_of(path: str):
    """返回 (挂载点, fstype)；查不到 → ('', '')。用于判定副本是否落在易失盘上。"""
    try:
        ap = os.path.abspath(path)
    except (TypeError, ValueError):
        return '', ''
    best_mp, best_fs = '', ''
    try:
        with open("/proc/mounts", "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except OSError:
        return '', ''
    for line in lines:
        parts = line.split()
        if len(parts) < 3:
            continue
        mp = parts[1].replace("\\040", " ").replace("\\011", "\t")
        if ap == mp or ap.startswith(mp.rstrip("/") + "/"):
            if len(mp) >= len(best_mp):
                best_mp, best_fs = mp, parts[2]
    return best_mp, best_fs


def _xcopy_volatile_note(path: str) -> str:
    """副本落在 tmpfs 系挂载点时给出「重启即失」提示（空串＝持久盘，不加噪音）。"""
    mp, fstype = _xcopy_mount_of(path)
    if fstype in _XCOPY_VOLATILE_FSTYPES:
        return (f"［副本落在 {fstype} 挂载点 {mp or '?'}：重启即失，"
                f"长期备份请落持久盘］")
    return ''


def _xcopy_roots(target: str) -> list:
    """候选副本搜索根：显式声明优先，再按 /proc/mounts 自动发现其它块设备/内存盘。"""
    roots: list = []
    seen = set()
    for tok in (os.environ.get("HERMES_DG_XCOPY_ROOTS", "") or "").split(":"):
        tok = tok.strip()
        if not tok:
            continue
        p = os.path.abspath(os.path.expanduser(tok))
        if p not in seen and os.path.isdir(p):
            seen.add(p)
            roots.append(p)
    if (os.environ.get("HERMES_DG_XCOPY_AUTOROOTS", "1") or "1").strip() == "0":
        return roots
    try:
        tdev = os.stat(target).st_dev
    except OSError:
        tdev = None
    for line in _xcopy_mount_lines():
        mp = _xcopy_auto_root(line, tdev, seen)
        if mp:
            roots.append(mp)
    return roots


def _xcopy_mount_lines() -> list:
    """/proc/mounts 的全部行（读不到 → 空列表）。"""
    try:
        with open("/proc/mounts", "r", encoding="utf-8", errors="replace") as f:
            return f.readlines()
    except OSError:
        return []


def _xcopy_auto_root(line: str, tdev, seen: set) -> str:
    """单条挂载行 → 可用候选根挂载点（"" = 不用；命中时已写入 seen 防重）。"""
    parts = line.split()
    if len(parts) < 3:
        return ""
    mp = parts[1].replace("\\040", " ").replace("\\011", "\t")
    if parts[2] not in _XCOPY_AUTO_FSTYPES:
        return ""
    if mp.startswith(_XCOPY_AUTO_SKIP_PREFIX) and mp not in _XCOPY_SKIP_PREFIX_EXCEPTIONS:
        return ""
    if tdev is not None:
        try:
            if os.stat(mp).st_dev == tdev:
                return ""
        except OSError:
            return ""
    if not os.access(mp, os.R_OK):
        return ""
    if mp in seen:
        return ""
    seen.add(mp)
    return mp


def _xcopy_declared_copies(target: str, scan_text: str) -> list:
    """从命令文本里取 cp/rsync 声明的副本落点（「本次操作内产生」的那条路）。"""
    out: list = []
    if not scan_text:
        return out
    tgt = os.path.abspath(os.path.expanduser(target))
    for seg in re.split(r"&&|\|\||;|\n|\|", scan_text):
        seg = seg.strip()
        if not seg:
            continue
        try:
            argv = shlex.split(seg, posix=True)
        except ValueError:
            continue
        if not argv or os.path.basename(argv[0]) not in ("cp", "rsync", "install"):
            continue
        pos = [a for a in argv[1:] if not a.startswith("-")]
        if not pos:
            continue
        # -t <dir> / --target-directory=<dir>：落点在选项里，不在末尾位置参数
        tdest = _declared_target_dir(argv[1:])
        srcs, dest = _declared_srcs_dest(pos, tdest)
        if not dest or not srcs:
            continue
        out.extend(_declared_dest_paths(srcs, dest, tgt))
    return out


def _declared_target_dir(args: list) -> str:
    """`-t <dir>` / `--target-directory=<dir>` / `-t<dir>` → 目标目录（无则空串）。"""
    tdest = ""
    for i, a in enumerate(args):
        if a in ("-t", "--target-directory") and i + 1 < len(args):
            tdest = args[i + 1]
        elif a.startswith("--target-directory="):
            tdest = a.split("=", 1)[1]
        elif a.startswith("-t") and len(a) > 2 and not a.startswith("--"):
            tdest = a[2:]
    return tdest


def _declared_srcs_dest(pos: list, tdest: str):
    """位置参数 → (源列表, 落点)。落点走 -t 时源列表要排除落点自身。"""
    if tdest:
        srcs = [a for a in pos if os.path.abspath(os.path.expanduser(a)) !=
                os.path.abspath(os.path.expanduser(tdest))]
        return srcs, tdest
    if len(pos) < 2:
        return [], ""
    return pos[:-1], pos[-1]


def _declared_dest_paths(srcs: list, dest: str, tgt: str) -> list:
    """本次拷贝类命令真正落到磁盘上的路径（源不是本目标 → 空列表）。"""
    if not any(os.path.abspath(os.path.expanduser(s)) == tgt for s in srcs):
        return []
    # 源以「/」或「/.」结尾 = 拷「内容」：落点是 dest 本身，不是 dest/basename
    contents = any(s.endswith("/") or s.endswith("/.") for s in srcs)
    d = os.path.abspath(os.path.expanduser(dest))
    if contents:
        return [d]
    return [os.path.join(d, os.path.basename(tgt)) if os.path.isdir(d) else d]


def _xcopy_find_pattern(name: str) -> str:
    """转义 find -name 的 glob 元字符（审查发现 fc792ea45）。

    名字只用于找候选，但名字里带 `*`/`?`/`[` 时会被 find 当成模式，扩出一堆无关候选；
    这里按 fnmatch 语义转义成字面量。
    """
    out = []
    for ch in name:
        if ch in '*?[' or ch == '\\':
            out.append('[' + ch + ']')
        else:
            out.append(ch)
    return ''.join(out)


def _xcopy_search(target: str, roots: list, is_ok=None):
    """在各根下按 basename 找候选。返回 (候选列表, 搜索失败列表, 搜索盲区列表)。

    两趟走：先浅层（depth 2，外挂盘根下新建目录复制是常态，几十毫秒）——
    浅层没收获才走深层（depth 4）。找候选只用名字（便宜）；能不能当备份一律由
    `_xcopy_verify` 的内容比对说了算，名字不参与放行。

    is_ok(cand)->bool（2026-11-23 t_c9e9f463）：传了判定器时，「浅层找到候选」不再等于
    「搜索结束」——只有浅层候选里真有一个内容合格才停，否则继续往深扫。旧行为（传 None）
    是浅层有候选即停，后果是浅层那个同名无关目录把结论定死、深层真副本根本没被看到。

    失败 vs 盲区（2026-11-23 t_c9e9f463）：find 对个别子目录无权限（ext4 的 lost+found
    恒为 root 700）只让 rc=1，根本身扫得了 ⇒ 记「盲区」，不许升级成「判不了」；
    rc≥2 / 超时 / 起不来 才是真失败。旧实现把 rc=1 也当失败，后果是「没找到副本」被误报成
    「无法判定」，文案也就永远出不来「未找到内容一致的副本」。
    """
    name = os.path.basename(target.rstrip('/'))
    found: list = []
    failures: list = []
    blind: list = []
    if not name or name in ('.', '..') or name == '/':
        return found, failures, blind
    deadline = time.time() + _XCOPY_SEARCH_BUDGET
    tgt_abs = os.path.abspath(os.path.expanduser(target))
    for depth in (_XCOPY_SHALLOW_DEPTH, _XCOPY_MAX_DEPTH):
        if _xcopy_search_done(found, depth, is_ok):
            break                                # 浅层已有合格候选，不再往深里扫（省时间）
        for root in roots:
            if time.time() > deadline:
                failures.append(f"{root}: 搜索总预算 {_XCOPY_SEARCH_BUDGET:.0f}s 用尽，该根未能扫完")
                return found, failures, blind
            r, _find_fail = _xcopy_find(root, depth, name)
            if _find_fail:
                failures.append(_find_fail)
                continue

            err = (r.stderr or '').strip()
            if r.returncode not in (0, 1):
                failures.append(f"{root}: find rc={r.returncode} {err[:80]}")
                continue
            if r.returncode == 1:
                blind.append(f"{root}(depth{depth}) {err.splitlines()[0][:70] if err else 'rc=1'}")
            _xcopy_collect(found, r.stdout, target, tgt_abs)
    return found, failures, blind


def _xcopy_search_done(found: list, depth: int, is_ok) -> bool:
    """浅层已有内容合格的候选时不再往深里扫（省时间）；否则继续下一趟。"""
    if found and depth == _XCOPY_MAX_DEPTH:
        return is_ok is None or any(is_ok(c) for c in list(found))
    return False


def _xcopy_find(root: str, depth: int, name: str):
    """跑一次 find。返回 (CompletedProcess, None) 或 (None, 失败说明)。"""
    try:

        r = subprocess.run(
            ["find", root, "-maxdepth", str(depth), "-xdev",
             "(", "-name", _xcopy_find_pattern(name),
             # 2026-11-23 v15.1：改名副本（dir_copy / dir.bak / dir-20261123）也算候选。
             # 名字只用来「找候选」，放不放行一律由 _xcopy_verify 的内容比对说了算，
             # 所以放宽名字不会放宽判据，只是少一次「副本存在却报没副本」的误拦。
             "-o", "-name", "*" + _xcopy_find_pattern(name) + "*", ")",
             "-print"],
            capture_output=True, text=True, timeout=_XCOPY_FIND_TIMEOUT)
    except subprocess.TimeoutExpired:

        return None, (f"{root}: find 超时 {_XCOPY_FIND_TIMEOUT}s（depth={depth}），"
                        f"该根内有无副本 = 无法判定")
    except Exception as e:   # OSError/ValueError/UnicodeEncodeError… 一律记「判不了」
    # reason: find 起不来记入 failures：最终计入失败清单影响退出码，属出声

        return None, f"{root}: find 起不来（{type(e).__name__}）"
    return r, None


def _xcopy_collect(found: list, stdout: str, target: str, tgt_abs: str) -> None:
    """把 find 输出里真正的「副本」候选并入 found（排除自身、祖先目录、重复）。"""

    for line in (stdout or '').splitlines():
        cand = line.strip()
        if not cand:
            continue
        try:
            if os.path.samefile(cand, target):        # 就是目标自己（软链/挂载别名）
                continue
        except OSError:
            pass
        tgt_abs = os.path.abspath(os.path.expanduser(target))
        if tgt_abs.startswith(cand.rstrip('/') + '/'):
            continue                                   # 候选是目标的祖先目录，不是副本
        if cand != tgt_abs and cand not in found:
            found.append(cand)

