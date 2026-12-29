"""实时 s2d 备份记账 / atrm 判定 / C2 二次确认（自 __init__.py 按符号名无损搬移）。"""
import json
import os
import re
import time
from typing import Optional

from ..rules.patterns import _hermes_root, logger
from ..shell.tokens import _atrm_job_ids, _strip_comment_lines, _strip_doc_mentions, _strip_heredoc_bodies
from .backup import _cmd_hash
from .s2d_bridge import s2d_gate_path
from . import s2d as _s2d
from .s2d import _ledger_closed

# ---- 以下为自 __init__.py 逐字节搬移的原文（不含任何改写）----

def _atrm_s2d_block(scan_text: str) -> Optional[str]:
    """atrm 打向未结案 §2D 回退任务 → 返回 block 文案；否则 None。

    内部异常一律返回 None（**放行**）：本规则是纪律提示类，不值得为它冒「钩子抛异常
    ⇒ 所有工具调用失败」的风险。§2D 主体门禁（FILE-001..004 / v6 写目标）不受影响。
    """
    try:
        if "atrm" not in scan_text and not re.search(r"\bat\s+-[rd]\b", scan_text):
            return None
        ids = _atrm_job_ids(_strip_heredoc_bodies(_strip_comment_lines(scan_text)))
        if not ids:
            return None
        try:
            with open(_s2d._S2D_PENDING, encoding="utf-8") as f:
                pending = json.load(f)
        except FileNotFoundError:
            return None
        except (OSError, ValueError) as _exc:
            # DB-2209（2026-11-28）：台账损坏 ⇒ fail-closed（atrm 可能撤掉未结案的回退任务）
            return (f"🚫 破坏性操作门禁 · §2D 台账不可读\n\n"
                    f"规则号：atrm 回退任务保护（fail-closed）\n"
                    f"台账解析失败：{type(_exc).__name__}: {_exc}\n"
                    "处置：先修台账，再 atrm。")
        if not isinstance(pending, dict):
            return "🚫 破坏性操作门禁 · §2D 台账结构异常 —— 拒绝 atrm，先修台账。"
        idset = set(ids)
        for target, rec in pending.items():
            if not isinstance(rec, dict):
                continue
            if _ledger_closed(rec):      # v14：三终端态同口径（见 _ledger_closed 文档）
                continue
            if str(rec.get("at_id", "")) in idset:
                return (
                    "🚫 破坏性操作门禁 · atrm 打向 §2D 未结案回退任务\n\n"
                    f"at job {rec.get('at_id')} 属于未结案的 §2D pending 记录：\n  {target}\n\n"
                    "atrm 只撤 at、**不结案 pending**——会留下悬空记录（s2d_audit 每 30 分钟报警，\n"
                    "reconcile 判 🔴 DANGER）。改用（撤 at + 结案，一步到位）：\n"
                    f"  python3 {s2d_gate_path()} cancel {target}\n"
                )
        return None
    except Exception as exc:  # noqa: BLE001 —— P2 2026-12-24：fail-closed（原放行）
    # reason: 判据内部异常不能当放行（原 fail-open）
        logger.error("destructive-gate: atrm-s2d guard internal error, fail-closed: %s", exc, exc_info=True)
        return (f"🚫 破坏性操作门禁 · atrm 判据内部异常（fail-closed）\n\n"
                f"异常：{type(exc).__name__}: {exc}\n"
                f"处置：先修判据；确认要撤 §2D 任务请走 s2d_gate.py cancel <target>。")


# ══ C2（2026-11-19 t_4ce230f8）目录级闸门保护面扩容 ══════════════════════════════
# 核心事实（worker 本轮实测）：台账 s2d_pending.json 是滚动台账，任一时刻 0–1 条未结案；
#   磁盘上「target 还在」的活回退点 1,776 个（口径 = s2d_backup_inventory.py G5.orphan_kept）
#   ⇒ 目录级闸门的保护面 ≈ 0.06%。实测 `rm -rf ~/.hermes/scripts`（该目录 196 个活回退点）
#   「目录级判据」直接放行 —— 台账覆盖不到的回退点，删目录时会被一起销毁。
#
# 判据：删除目标是**目录**时，扫该目录树下**物理存在**的 `*.bak.s2d-<ts>`；
#   只要其中有 target 仍存在（= 回退点还是活的），就视为「整目录删掉会丢回退能力」⇒ 拦。
# 刻意收窄（防误伤，逐条有理由）：
#   ① 只吃**可执行文本**（command / code 字段，先剥 heredoc 正文、注释、文档串）——
#      写文档 / patch 正文里出现 `rm -rf …` 不因此变红。这是本轮最关键的边界：
#      实测今天被「rm 递归删除」规则误拦 3 次，根因就是分不清正文与命令。
#   ② 目标本身是一次性/临时目录（`_s2d_exempt` → s2d_gate.py is-ephemeral，
#      /tmp、~/.hermes/cache、登记进 _EPHEMERAL_ROOTS 的 prune 目录）⇒ 整条不扫：那里
#      的回退点按设计可弃，清 /tmp、清 cache 必须仍放行。
#   ③ 单个文件删除（非目录级）完全不进本判据 —— 仍走原来的 v9 点名级逻辑。
#   ④ 内部异常 fail-open，与本办法其它分支同口径（纪律提示类规则不冒钩子抛异常的风险）。
#
# 存量口径（与 s2d_backup_inventory.py 对齐）：这些回退点之所以台账里查不到，是因为
#   台账是滚动台账（结案即移出）；它们不是「不存在的账」，是 **target 还在的孤儿备份**
#   （G5 的 orphan_kept）。处置不是删，是移到隔离区（只移不删，Rule 13）。
_S2D_BAK_TS_RE = re.compile(r"\.bak\.s2d-\d{8}_\d{6}$")


_S2D_STORE_ROOT = os.path.join(_hermes_root(), "state", "s2d_bak")


def _is_live_s2d_bak(full: str) -> 'bool':
    """`full` 本身是一份 `*.bak.s2d-<ts>` 且其 target 仍存在 ⇒ True（= 活回退点）。"""
    fn = os.path.basename(full)
    m = _S2D_BAK_TS_RE.search(fn)
    if not m:
        return False
    suflen = len(m.group(0))
    if full.startswith(_S2D_STORE_ROOT + os.sep):
        tgt = "/" + full[len(_S2D_STORE_ROOT) + 1:][:-suflen]
    else:
        tgt = full[:-suflen]
    try:
        return os.path.lexists(tgt)
    except OSError:
        return False


def _live_s2d_backs_under(root: str, budget_sec: float = 8.0, limit: int = 4000) -> 'tuple[int, list[str], bool]':
    """root（目录或单个文件）下「会被这条命令一起销毁」的活回退点数量 + 样例。

    · root 是目录 ⇒ 走 os.walk(followlinks=False)，逐层找 `*.bak.s2d-<ts>`；
    · root 是文件 ⇒ 只判它自己是不是活回退点（`rm -rf dir/*` 展开后逐个子项的情形）；
    · 中央库 `state/s2d_bak/<绝对路径>.bak.s2d-<ts>` ⇒ target = 去掉库前缀与后缀的真路径
      （删中央库本身时，这些备份的真实 target 仍在，同样属于「删了就丢回退能力」）。
    · 有界：8 秒预算 / 4,000 命中上限（钩子整体上限 30s，见 _s2d_prefetch_exempt 的事故记录）。
      第三返回值 truncated=True 表示「没扫完」（预算耗尽/命中上限）——P2 #17 2026-12-24 修：
      原返回 (0, []) 让调用方把「没扫完」当「没有活回退点」放行（fail-open）；现在调用方见到
      truncated 必须 fail-closed 拦截（除非已找到 _n>0 照样拦）。
    """
    n, samples = 0, []
    if not root:
        return 0, samples, False
    if os.path.isfile(root):
        if _is_live_s2d_bak(root):
            return 1, [root], False
        return 0, samples, False
    if not os.path.isdir(root):
        return 0, samples, False
    deadline = time.monotonic() + budget_sec
    seen = 0
    for dirpath, _dirnames, filenames in os.walk(root, followlinks=False):
        for fn in filenames:
            seen += 1
            if seen % 2000 == 0 and time.monotonic() > deadline:
                return n, samples, True
            if ".bak.s2d-" not in fn:
                continue
            full = os.path.join(dirpath, fn)
            if not _is_live_s2d_bak(full):
                continue
            n += 1
            if len(samples) < 3:
                samples.append(full)
            if n >= limit:
                return n, samples, True
    return n, samples, False


def _glob_children(pat: str) -> 'list[str]':
    """展开 `<dir>/<leafpattern>`（`rm -rf dir/*` 形态）：只展一层，scandir+fnmatch，不漏不截断。

    父级本身还带通配（`~/hermes-local/s2d_guard_*/x`）时退回 glob 展开（父级匹配数小，可接受）。
    """
    import fnmatch
    import glob as _glob
    parent, leaf = os.path.split(pat.rstrip(os.sep))
    if any(ch in parent for ch in "*?["):
        try:
            return sorted(_glob.glob(pat))
        except (OSError, re.error):
            return []
    try:
        names = [e.path for e in os.scandir(parent or ".")]
    except OSError:
        return []
    return sorted(p for p in names if fnmatch.fnmatchcase(os.path.basename(p), leaf))


def _exec_only_text(text: str) -> str:
    """从命令文本里剥掉「不是命令」的部分：heredoc 正文 / 整行注释 / 文档串。

    目的：写文档（heredoc 落盘、注释里举例）提到 `rm -rf <目录>` 不该触发目录级判据。
    只用于 C2 的磁盘扫描分支；台账分支（v9b 老逻辑）保持原样，不在本卡里改口径。
    """
    out = text
    for fn in (_strip_heredoc_bodies, _strip_comment_lines, _strip_doc_mentions):
        try:
            out = fn(out) or ""
        except Exception:  # noqa: BLE001 —— 剥离失败就用上一版文本，宁可多扫不可漏扫
        # reason: 剥离（heredoc/注释/doc）失败就沿用上一版文本：宁可多扫不可漏扫，单步失败不中断整条归一化链
            continue
    return out


# ── C2-B2（2026-11-19 用户裁决）：A7/A11 是「真会被人清理的正常运维面」──────────────
#   ⇒ 不给永久豁免（不许环境变量开关），只给一次性确认码；码走 _soft_confirm_gate，
#     与 GW-002 同一条通道 ⇒ 放行必留痕（OVERRIDE_LOG + logger.warning）。
#   口径：只有这两个根（含其子目录）走确认码；其余 9 条目录维持硬拦。
_C2_CONFIRM_PATHS = tuple(
    os.path.realpath(os.path.join(_hermes_root(), p))
    for p in ("kanban/workspaces", "scripts/fixtures")
)


def _is_s2d_store_related(scope: str) -> bool:
    """scope 是中央备份库本身 / 其子目录 / 它的祖先 ⇒ 一次性区豁免**不适用**。

    为什么（2026-11-19 本卡自查，探针 R3 拍到）：`_s2d_exempt()` 会靠**目录名**判「备份产物」，
    而中央库根名恰好是 `s2d_bak` ⇒ 命中 `_is_backup_artifact` ⇒ 递归删除 ~/.hermes/state/s2d_bak 目录
    在 C2 里被当成一次性区 `continue` 掉。旧版只是「台账里恰好有一条未结案记录」才拦住，
    台账一空就放行（实测 dirwide=pass）。删库 = 一次性销毁 621 份活回退点，必须硬拦。
    """
    try:
        real = os.path.realpath(scope)
        store = os.path.realpath(_S2D_STORE_ROOT)
    except OSError:
        return False
    if real == store or real.startswith(store + os.sep):
        return True
    return store.startswith(real.rstrip(os.sep) + os.sep)


def _c2_confirm_scope(scope: str) -> str:
    """scope 落在 A7/A11 运维面（含子目录）⇒ 返回命中的根，否则空串。"""
    try:
        real = os.path.realpath(scope)
    except OSError:
        real = scope
    for _p in _C2_CONFIRM_PATHS:
        if real == _p or real.startswith(_p + os.sep):
            return _p
    return ""


_C2_COMMENT_RE = re.compile(r"(?:^|(?<=\s))#[^\n]*")


def _c2_detect_text(raw: str) -> str:
    """C2 检测文本：先摘确认码 + 行内注释，再剥 heredoc 正文/文档串。

    为什么必须先摘注释（实测 2026-11-19，本卡自查发现）：`_dirwide_targets` 是**按位置**
    取目标的解析器——rsync 取「最后一个非 - 开头的 operand」当 DST。用户在命令尾加
    `# @confirm:XXXXXX` ⇒ 最后一个词变成 `@confirm:XXXXXX` ⇒ 目标解析不到 ⇒ C2 判据**静默失效**，
    假码也照样放行（探针 C3/C7 拍到）。摘掉注释后解析器看到的就是真正的命令。
    """
    t = re.sub(r"@confirm:[0-9A-Fa-f]{4,16}\b", "", raw or "")
    t = _C2_COMMENT_RE.sub("", t)
    return _exec_only_text(t)


def _c2_confirm_gate(desc: str, cmd_text: str, confirm_match: Optional[re.Match]) -> tuple[str, str]:
    """C2 软通道（#173487 第 1/2 条之后与 handoff._soft_confirm_gate 同语义）。

    · 只认宿主审批旁路（/yolo、approvals.mode=off、hermes -z 轮次，用户自己开，模型改不了）；
    · 有人可答 → escalate（宿主原生审批）；无人可答 → block；
    · 确认码不再生成/回传，`@confirm` 一律不接受（码回给的是同一个模型，不算人工确认）。
    """
    from . import approval_bridge
    from .handoff import _log_host_bypass

    _bypass, _why = approval_bridge.host_bypass_active()
    if _bypass:
        if _log_host_bypass(desc, cmd_text, 'C2', _why):
            logger.warning("destructive-gate: C2 由宿主旁路放行（已留痕）: %s（%s）", desc, _why)
            return 'pass', ''
        return 'block', ("🚨 宿主旁路放行留痕写入失败 ⇒ 按未授权处理（fail-closed）。"
                         "修好 state 目录权限/空间后重试。")
    _can, _why = approval_bridge.should_escalate()
    if _can:
        logger.info("destructive-gate: C2 升级到宿主原生审批（%s）", _why)
        return 'escalate', (
            "⏸ 破坏性操作待确认 · " + desc + "\n" + "\n"
            + "已交给宿主的人工审批通道（原生审批 · " + _why + "）—— 批准后本命令才会执行。" + "\n"
            + "命令预览：" + cmd_text[:80])
    logger.warning("destructive-gate: C2 无人可答且宿主旁路未开 ⇒ block: %s", desc)
    return 'block', (
        "⏸ 破坏性操作已阻断 · " + desc + "\n" + "\n"
        + "当前上下文无人可答，宿主审批旁路也未开启 ⇒ 不执行。" + "\n"
        + "要脱手执行，请由用户在宿主侧显式开启旁路（/yolo 或 approvals.mode: off，或 hermes -z 无人值守轮次）后重试。" + "\n"
        + "命令预览：" + cmd_text[:80])
