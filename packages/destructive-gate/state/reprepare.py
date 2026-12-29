"""自动准备与历史取证（自 __init__.py 按符号名无损搬移；蓝图 974-1099）。"""
import json
import os
import subprocess
import sys
from datetime import datetime

from ..rules.patterns import _hermes_root, logger
from .s2d_bridge import s2d_enabled, s2d_gate_path

# ---- 以下为自 __init__.py 逐字节搬移的原文（不含任何改写）----

# ── v14 减法①（2026-11-10 owner 批准）：同会话重复修改 → 自动补票 ──
# 背景：s2d-autoverify 每次写入成功后即自动结案（实测 prepare 后 37 秒），
#   于是同一会话里第二次改同一文件必然被拦，人被迫反复手跑 prepare
#   （30 天实测 102 次 §2D 拦截，占全部工具报错的 21%）。
# 口径：仅当该路径在窗口内**有过 prepare 记录**才自动补票——没准备过的新目标仍走拦截，
#   保持「第一次必须由人决定」；自动补票后仍走 _s2d_ok 复核（备份存在 + at 存活），
#   不满足照样拦。大文件不自动（避免复制 GB 级文件）。
# 逃生阀：DESTRUCTIVE_GATE_AUTO_REPREPARE=0。
# v14.2（2026-11-10 用户裁定）：取消 1800s 时间窗，改为
#   **同会话 + 同文件 + mtime 未变** 三条同时成立才自动补票、无时间上限。
#   同会话 = 该路径的 prepare 事件发生在当前 gateway 进程生命周期内；
#   mtime 未变 = 文件当前 mtime ≤ 该事件 ts（prepare 之后没再被改过）。
#   ⇒ 文件没动过，隔多久都免票；文件动过就必须重新准备。
_AUTO_REPREPARE_MAX_BYTES = 5 * 1024 * 1024


_AUTO_REPREPARE_ENABLED = os.environ.get(
    "DESTRUCTIVE_GATE_AUTO_REPREPARE", "1").lower() not in ("0", "false", "no")


_S2D_HISTORY = os.path.join(_hermes_root(), "state", "s2d_history.jsonl")


_HISTORY_SCAN_BYTES = 4 * 1024 * 1024


def _proc_start_ts() -> float:
    """当前进程（gateway）启动的 epoch 秒；读不到返回 0.0（一律不算同会话，保守）。"""
    try:
        btime = None
        with open("/proc/stat", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("btime "):
                    btime = float(line.split()[1])
                    break
        if btime is None:
            return 0.0
        with open("/proc/self/stat", encoding="utf-8") as fh:
            rest = fh.read().rsplit(") ", 1)[1].split()
        return btime + float(rest[19]) / os.sysconf("SC_CLK_TCK")
    except (OSError, ValueError, IndexError):
        return 0.0


def _recently_prepared(path: str) -> bool:
    """同会话 + 同文件 + mtime 未变 → True（v14.2，无时间上限）。

    ⚠️ 已知边界（2026-11-11 审查补注）：历史文件只回看尾部 `_HISTORY_SCAN_BYTES`(4MB)。
      同一 gateway 会话内事件量超过 4MB 后，早先的 prepare 事件会被挤出扫描窗口 ⇒ 本函数
      返回 False ⇒ **失去自动补票**（方向是 fail-closed：要求重新 prepare，不会误放行）。

    三条缺一不可：
      · 同会话：该路径最近一次 prepare 事件 ts ≥ 当前 gateway 启动时间
      · 同文件：realpath 全等**且 dev/inode 全等**（2026-11-11 修，审查 d41619a0：
      原先只比 abspath ⇒ prepare 后把路径换成另一个 mtime 更旧的文件、
      或把 symlink 重定向到旧文件，仍被当成「同一个文件」自动补票 ⇒ 可能对
      非 prepare 文件执行破坏操作）
      · mtime 未变：文件当前 mtime ≤ 该事件 ts（prepare 之后没再被改过）。2026-11-11 修
      （审查 61d6bbda）：原为 `<= ts + 1.0`，那 1 秒容差留了「prepare 后 1 秒内改文件」
      的窗口；现要求严格 ≤ ts。
    """
    target = os.path.realpath(os.path.abspath(os.path.expanduser(path)))
    boot = _proc_start_ts()
    if boot <= 0:
        return False
    try:
        st = os.stat(target)
    except OSError:
        return False
    cur_mtime = st.st_mtime
    cur_sig = (st.st_dev, st.st_ino)
    try:
        with open(_S2D_HISTORY, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - _HISTORY_SCAN_BYTES))
            tail = f.read().decode("utf-8", "replace")
    except OSError:
        return False
    for line in reversed(tail.splitlines()):
        if '"prepare"' not in line:
            continue
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if ev.get("event") != "prepare":
            continue
        try:
            ev_path = os.path.realpath(os.path.abspath(ev.get("target", "")))
        except (OSError, ValueError):
            continue
        if ev_path != target:
            continue
        # 同一 realpath 但 dev/inode 变了 ⇒ 期间被换成另一个文件，不算「同一个文件」
        ev_sig = (ev.get("dev"), ev.get("ino"))
        if None not in ev_sig and tuple(ev_sig) != cur_sig:
            continue
        try:
            ts = datetime.fromisoformat(ev.get("ts", "")).timestamp()
        except (ValueError, TypeError):
            continue
        if ts < boot:
            return False          # 本会话没准备过 → 不免票
        return cur_mtime <= ts   # prepare 之后文件没动过才免票（严格比较，无 1 秒容差）
    return False


def _can_auto_reprepare(path: str) -> bool:
    """无副作用的资格判定（v14.1，审查 e0850de6 修复）。

    把「能不能补票」和「补票动作」拆开：调用方必须**先对所有目标判定完，再统一补票**。
    否则会出现「A 补票已落地、B 判定失败 ⇒ 整体 block」——A 的 prepare 记录已经写进
    history，于是「注定失败的多目标提交」也能刷新 A 的 30 分钟窗口（可绕开授权窗口）。
    """
    try:
        if os.path.getsize(path) > _AUTO_REPREPARE_MAX_BYTES:
            return False
    except OSError:
        return False
    if not _recently_prepared(path):
        return False
    script = s2d_gate_path()
    return os.path.exists(script)


def _auto_reprepare(path: str) -> bool:
    """同会话重复修改时自动跑一次 prepare（保留回退点，不拦人）。"""
    if not _can_auto_reprepare(path):
        return False
    if not s2d_enabled():
        return False
    script = s2d_gate_path()
    try:
        proc = subprocess.run(
            [sys.executable, script, "prepare", path,
             "--reason", "auto-reprepare: 同会话重复修改自动补票"],
            capture_output=True, text=True, timeout=45)
    except (OSError, subprocess.SubprocessError):
        return False
    if proc.returncode != 0:
        logger.warning("destructive-gate AUTO-REPREPARE failed: path=%s rc=%s %s",
                       path, proc.returncode, (proc.stderr or "")[:200])
        return False
    return True
