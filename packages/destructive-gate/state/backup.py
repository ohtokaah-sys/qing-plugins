"""备份归属判定与最近备份识别（自 __init__.py 按符号名无损搬移）。"""
import hashlib
import os
import re
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from ..rules.patterns import _hermes_root, logger
from ..shell.tokens import _strip_shell_tail
from .s2d_bridge import s2d_disabled_note, s2d_enabled, s2d_gate_path

# ---- 以下为自 __init__.py 逐字节搬移的原文（不含任何改写）----

def _extract_target_path(pattern: dict, match: re.Match, args: Any) -> Optional[str]:
    """从 regex 捕获组或 args 提取操作目标路径。返回 None = 无法提取。"""
    spec = pattern.get('extract_path')
    if spec is None:
        return None

    raw: Optional[str] = None
    if isinstance(spec, int):
        try:
            raw = match.group(spec)
        except (IndexError, AttributeError):
            logger.warning("destructive-gate: capture group %d not found in pattern %s", spec, pattern['id'])
            return None
    elif spec == 'args.path':
        if isinstance(args, dict):
            raw = args.get('path', '')
        else:
            return None

    if not raw or not isinstance(raw, str):
        return None

    cleaned = _strip_shell_tail(raw)
    if not cleaned:
        return None
    return str(Path(cleaned).expanduser().resolve())


# 备份产物名判据（配合 _is_backup_artifact，2026-09-17）
_BACKUP_TARGET_RE = re.compile(
    r"(?:\.bak(?:[.\-_]|$)|[.\-_]bak(?:[.\-_]|$)|\.old(?:\.|$)|\.orig$|\.prev$|~$)",
    re.I,
)


def _is_backup_artifact(path: str) -> bool:
    """目标本身是否已是一份「备份产物」（2026-09-17 新增）。

    动机：对**删备份**再要求「备份的备份」是自相矛盾的——既违背删除意图，又要再占一份等量空间。
    实测案例：清理 3 棵旧源码树（11.4G），门禁却要求先 `cp -a` 一份同尺寸副本。

    边界（刻意收窄，避免变成放水口）：
      · 只认名字里带 `.bak` / `-bak` / `.old` / `.orig` / 结尾 `~` 这类**备份语义**的 token；
      · **不**匹配裸 `backup`/`backups` 目录名——那是真实备份根，仍然受保护；
      · 普通数据/源码路径完全不受影响（判据不命中 → 回落到原有 _has_recent_backup 逻辑）。
    """
    name = os.path.basename(path.rstrip("/")) or path
    return bool(_BACKUP_TARGET_RE.search(name))


_BACKUP_JUDGE_TIMEOUT = 20
# 归因判据停用的「只出声一次」标志（§2D 集成未启用时；见 _backup_attributable）
_ATTRIB_DOWN = {"logged": False}


def _inpkg_content_same(target: str, bak: Path) -> bool:
    """包内自带的备份内容比对（s2d_gate 助手不在时用）：文件比 sha256，目录比相对路径+内容摘要。

    任一边不存在 / 读不了 ⇒ False（fail-closed：无法证明「这份备份就是目标当前内容」就不当备份用）。
    """
    try:
        tp = Path(target)
        if not tp.exists() or not bak.exists():
            return False
        if tp.is_dir() or bak.is_dir():
            if not (tp.is_dir() and bak.is_dir()):
                return False

            def _digest(root):
                out = []
                for dirpath, dirnames, filenames in os.walk(root):
                    dirnames.sort()
                    rel = os.path.relpath(dirpath, root)
                    for fn in sorted(filenames):
                        p = os.path.join(dirpath, fn)
                        key = os.path.join(rel, fn)
                        if os.path.islink(p):
                            out.append((key, "l:" + os.readlink(p)))
                        else:
                            with open(p, "rb") as fh:
                                out.append((key, hashlib.sha256(fh.read()).hexdigest()))
                return out

            return _digest(tp) == _digest(bak)
        if tp.stat().st_size != bak.stat().st_size:
            return False
        with open(tp, "rb") as a, open(bak, "rb") as b:
            return hashlib.sha256(a.read()).hexdigest() == hashlib.sha256(b.read()).hexdigest()
    except OSError:
        return False


def _backup_attributable(target: str, bak: Path) -> bool:
    """这份备份能否**归因**到目标当前内容（2026-11-12 / t_7a2279ef D4）。

    病灶：`_has_recent_backup` 原来只判「有文件 + 非空 + 时间戳新鲜」⇒ 同目录放一个
    7 字节垃圾 `<目标>.bak.<当前秒>` 就能拿到「先备份再删」的通行证（探针实测 True）。
    判据优先问 §2D 的执法者 `s2d_gate.py is-valid-backup`（内部 `_content_same`，与 verify 同口径）；
    s2d 助手不在时改走**包内自带的内容比对** `_inpkg_content_same`（#173487 第 3 条：空壳+新鲜不算备份）。
    取不到判据（脚本缺失/超时/异常）⇒ 按无效处理并出声（fail-closed）。
    """
    if not s2d_enabled():
        # 上游评审 #171163 第 1 条让这里「直接放行」，被 #173487 第 3 条驳回：
        #   「只要非空+新鲜就认」= 空壳备份可通行。改为包内自己比内容，不再依赖外部助手。
        same = _inpkg_content_same(target, Path(bak))
        if not _ATTRIB_DOWN["logged"]:
            logger.warning("destructive-gate: §2D 集成未启用 ⇒ 备份归因改用包内内容比对（%s）", s2d_disabled_note())
            _ATTRIB_DOWN["logged"] = True
        if not same:
            logger.warning("destructive-gate: backup %s 与目标当前内容不一致（包内比对）⇒ 不算有效备份", bak.name)
        return same
    try:
        r = subprocess.run([sys.executable, s2d_gate_path(), "is-valid-backup",
                            str(target), str(bak)],
                           capture_output=True, text=True, timeout=_BACKUP_JUDGE_TIMEOUT)
    except (OSError, subprocess.SubprocessError) as e:
        logger.warning("destructive-gate: 备份归因判据取不到（%s: %s）⇒ 视为无效备份 · fail-closed",
                       type(e).__name__, e)
        return False
    out = (r.stdout or "").strip()
    if r.returncode == 0:
        logger.info("destructive-gate: backup %s 通过归因判据（%s）", bak.name, out[:60])
        return True
    logger.warning("destructive-gate: backup %s 未通过归因判据（%s）⇒ 不算有效备份",
                   bak.name, (out or (r.stderr or "").strip())[:120] or f"rc={r.returncode}")
    return False


def _has_recent_backup(path: str, max_age_minutes: int = 10) -> bool:
    """检查目标路径是否有**可归因**的最近 .bak 备份。"""
    p = Path(path)
    stem = p.name
    if not stem:
        return False

    now = time.time()
    cutoff = now - max_age_minutes * 60

    # 2026-11-15（DB-2057）：§2D prepare 的备份落点已搬到 `<STATE_DIR>/s2d_bak/<目标绝对路径镜像>`
    #   （lib/s2d_backup_locate.py）。本函数只 glob 目标旁边 ⇒ 迁移后「按门禁指引先 prepare 再删」
    #   一律看不到备份（RM 类规则不走 _s2d_ok，走的就是这里）⇒ 变成无差别拦截。
    #   两处都扫，判据（时间戳/非空/内容可归因）一个字没改。
    _mdir = Path(_hermes_root(), "state", "s2d_bak", str(p.parent).lstrip(os.sep))
    _dirs = [p.parent] + ([_mdir] if _mdir != p.parent else [])

    for pat in (f"{stem}.bak", f"{stem}.bak.*"):
        _hits = [q for _d in _dirs for q in _d.glob(pat)]
        for bak in _hits:
            if _backup_usable(path, bak, cutoff):
                return True

    return False


def _backup_usable(path: str, bak, cutoff: float) -> bool:
    """单个候选 .bak：非空 → 名字里时间戳（或退回 mtime）→ 未过期且内容可归因。"""

    try:
        st = bak.stat()            # 2026-11-01 补审：文件刚被删/无权限不能把异常抛穿
    except OSError:
        return False
    if st.st_size == 0:             # 空文件不算备份
        return False

    # 2026-09-11: 格式无关解析——兼容 4 位分钟级（历史）与 6 位秒级（s2d_gate 现用），
    # 并容忍同秒撞车自增后缀（.bak.<ts>_N）。原正则硬锚 \d{8}_\d{4}$ + %H%M，
    # 秒级名字匹配不上 → 只能退回 mtime 兜底（碰巧能用，非设计路径）。
    # 2026-11-15（DB-137 / 卡 t_6252116d）：**还要认 §2D 自己的命名 `.bak.s2d-<ts>`**。
    #   s2d_gate 自 2026-10-15 起给时间戳加 `s2d-` 前缀（避开上游 config_backups 的
    #   `config.yaml.bak.[0-9]*` glob，见 s2d_gate._unique_backup_path）⇒ 本正则
    #   要求 `.bak.` 后直接是数字，名字分支永不命中；而 copy2/copytree 保留源 mtime，
    #   mtime 分支同时失配 ⇒ 两条路一起死：按门禁指引「先 prepare 再删」仍被拦，
    #   只能再 cp -a 一份等量副本（实测 360M+77M）。同一处顺带堵一个洞：
    #   mtime 分支不看名字里的未来时间戳，`.bak.s2d-29991231_2359` 曾拿到永不过期通行证。
    ts_match = re.search(r'\.(?:s2d-)?(\d{8}_\d{4}(?:\d{2})?)(?:_\d+)?$', bak.name)
    if ts_match:
        raw_ts = ts_match.group(1)
        fmt = '%Y%m%d_%H%M%S' if len(raw_ts) == 15 else '%Y%m%d_%H%M'
        try:
            bak_time, _label = datetime.strptime(raw_ts, fmt).timestamp(), f"timestamp={raw_ts}"
        except (ValueError, OSError):
            return False                              # 名字带时间戳却解析不了 ⇒ 不算备份
    else:
        bak_time, _label = st.st_mtime, "mtime, no timestamp"

    # 2026-11-01 修（独立审查 D-3）：原来只有下界，写一个未来时间戳
    # （29991231_2359）就能拿到永不过期的通行证。加上界。
    if bak_time > time.time() + 60:
        logger.warning("destructive-gate: backup %s %s 在未来，视为伪造，忽略", bak.name, _label)
        return False
    if bak_time <= cutoff:
        return False
    # 2026-11-12（D4）：时间戳/非空只是「像备份」，还要内容可归因才算数。
    if not _backup_attributable(path, bak):
        return False
    logger.info("destructive-gate: backup %s (%s) accepted", bak.name, _label)
    return True


def _cmd_hash(command: str) -> str:
    """命令指纹（归一化空白后哈希）。

    2026-09-15 实测：确认码若写在命令的【中间】（例如贴在原有注释行末尾），剥离该码后
    残留的一个空格会让同一条命令被判成"绑定的是另一条命令"。空白差异不是语义差异 ——
    归一化后再哈希，确认码写在哪一行就不再有区别（末尾/中间/注释内皆可）。

    2026-10-09 补修（**本函数的承诺曾被调用方破坏**）：两个调用点原先传的是
    `scan_text[:200]` —— **先截断 200 字符、再进本函数归一化**。于是确认码只要落在前
    200 字符内，剥码残留的那个空格就会让 200 字符窗口右移 1 字符、尾部 token 被切在
    不同位置 ⇒ 哈希改变 ⇒ 恒报「绑定的是另一条命令」，人怎么贴码都过不去（实测复现）。
    而提示语当时写着「位置不影响校验」，与行为矛盾。
    修法：调用点改为传**完整** `scan_text`（不再截断）⇒ 归一化覆盖全串，位置真正无关。
    ⚠️ 新增调用方时**不要**对入参做截断。
    """
    # 2026-09-16 修自锁：门禁要求「把 @confirm:XXXXXX 写进命令文本本身再重发」，
    #   但本函数原先只归一空白、**不剥离该标记** ⇒ 带码重发时指纹必然改变 ⇒ 校验恒失败，
    #   任何人都过不去（实测三次，均报「绑定的是另一条命令」）。修：先剥离标记再归一空白哈希。
    stripped = re.sub(r"@confirm:[0-9A-Fa-f]{6}\b", "", command)
    # 2026-10-09 补：码若是「另起一个注释」贴在末尾（`… 2>&1  # @confirm:XXXXXX`），
    #   剥码后会残留一个孤立的 `#`，与「只加码、不动命令」的直觉不符 ⇒ 去掉**结尾**的
    #   分隔残留（空白 / # / ;）。只作用于结尾，命令本体一字不改，绑定强度不变。
    stripped = re.sub(r"[\s#;]+$", "", stripped)
    normalized = ' '.join(stripped.split())
    return hashlib.sha256(normalized.encode('utf-8')).hexdigest()[:16]

