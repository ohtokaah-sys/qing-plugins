"""目录级 s2d 判定（dirwide/relocate 拦截；自 __init__.py 按符号名无损搬移）。"""
import json
import os
import re
from typing import Optional

from ..rules.patterns import _hermes_root, logger
from ..shell.tokens import (
    _CD_SEG_RE,
    _REDIR_RE,
    _RSYNC_DELETE_SEG_RE,
    _SEG_SPLIT_RE,
    _UNRESOLVABLE_RE,
    _resolve_target,
    _rm_recursive,
    _shell_tokens,
    _strip_prefix,
    _unparsed_delete_prefix_segments,
)
# 上游评审 #171163 第 2 条：文案里的助手路径跟着 HERMES_ROOT/profile 走，不再写死 ~/.hermes
from .s2d_bridge import s2d_gate_path
from . import s2d as _s2d
from .s2d import _ledger_closed, _s2d_exempt, _s2d_prefetch_exempt
from .store import _c2_confirm_scope, _c2_detect_text, _glob_children, _is_s2d_store_related, _live_s2d_backs_under

# ---- 以下为自 __init__.py 逐字节搬移的原文（不含任何改写）----

# ── v9 §2D 活备份被搬走/删除（2026-10-20）──
# 背景（实测事故 2026-10-20 11:37）：交付包整理时为了让 bundle 干净，
#   `mv bundle/*.bak.s2d-* <包根>/_backup/` 把 §2D 刚建好的**活回退点**一起搬走。
#   后果链：verify 判「备份缺失」拒结案 → s2d-autoverify SKIP → reconcile 判
#   🔴 S2D-RECONCILE-DANGER（s2d-audit 每 30 分钟推IM 通道）→ at 到点 `cp -a` 变空操作
#   ⇒ **回退网静默消失**，且目标内容早已改完（真要回退时无料可退）。
#   事后检测已有（audit/reconcile/autoverify）；本条按「事前阻断 > 事后检测」补在最前。
# 口径（窄）：只拦「mv/rm 的操作对象**恰好是尚未结案**记录里的那个 backup 文件」。
#   · 已结案（verified/cancelled）的备份 → 放行：清理是正常收尾
#   · 其它 `.bak.s2d-*`（旧回退点/隔离区搬运）→ 放行
#   · 交付打包用 `tar --exclude='*.bak.*'`，不需要移动文件
_BAK_S2D_TOKEN_RE = re.compile(
    r"[^\s'\"`;|&()<>]+\.bak\.s2d-[0-9]{8}_[0-9]{6}[^\s'\"`;|&()<>]*")


# 2026-11-11 修（审查 4f3fd3da）：原为 `(?:sudo\s+)?(?:mv|rm)`，`sudo -n rm`（选项夹在
#   sudo 与 rm 中间）不命中 ⇒ v9 点名级判据整段失效。改为允许 wrapper 后跟
#   任意个参数 token（含带值选项的参数与 env 赋值）；多匹配不放宽安全——后续仍需
#   命中 `_BAK_S2D_TOKEN_RE` 的备份名才会拦。
_MV_RM_CMD_RE = re.compile(
    r"(?:^|[\n;&|])\s*(?:(?:sudo|command|nohup|time)\b(?:\s+[-\w.@=/:]+)*?\s+)?(?:mv|rm)\b")


# ── v9b 目录级替换/删除连带销毁活备份（2026-10-24）──
# 实测事故（同日 10:32）：先 prepare <build>/enterprise-im-access/SKILL.md，同一条命令里再
#   `rsync -a --delete --exclude='instances.md' SRC/enterprise-im-access/ enterprise-im-access/`
#   整体替换**备份所在的目录** ⇒ .bak 当场被删。12 分钟后 at 到点 cp 空转（只写
#   state/s2d_rollback_skip.log），reconcile 判「备份或目标文件缺失」⇒ 一条永不结案的 🔴。
# v9 抓不住它有两个原因：① 命令动词只认 mv|rm，rsync 不匹配 ⇒ 顶部 early return；
#   ② 要求命令文本里点名 .bak 文件名（_BAK_S2D_TOKEN_RE 非空），而 --delete 从不点名。
#   `rm -r <含活备份的目录>` 是同一漏洞的另一形态（动词命中但名字集为空 ⇒ 也 early return）。
# 判据：只看**目录级**删除/替换动词（rsync --delete*、rm -r/--recursive），且活备份确实落在该目录下：
#   · 绝对路径 → 前缀包含（备份在目录内）
#   · 相对路径 → 目录名 == 备份所在目录名（拿不到命令行的 cwd，用名字对齐；宁可多拦不肯漏）
# 不触发：rsync 不带 --delete（最常见写法）、备份已不存在、记录已结案。
# 2026-10-25（用户裁决 / DRG 14 条）：以下四类此前全漏。
# 2026-11-19（t_4ce230f8 C2 复盘）：_SEG_SPLIT_RE 在 `&` 处切段，`2>&1` 只剩 `2>` 挂在段尾，
#   而它不匹配 _REDIR_RE（段内已无目标）⇒ 作为「操作数」混进解析。rsync 的 dst 取
#   operands[-1]，于是 dst 变成 `2>`：非绝对路径、解析不出 ⇒ C2 候选被 x[1] 过滤掉 ⇒
#   静默放行。实测 `rsync -a --delete SRC/ ~/.hermes/hermes-agent/ 2>&1 | tail -3`
#   打向 80 个活回退点不拦（用户 19:54 重启后探针即此形态）。
_ORPHAN_REDIR_RE = re.compile(r"(?:^|\s)\d*(?:>>?|<<?)&?\d*(?=\s|$)")  # 段尾残留的重定向碎片


_REDIR_TOK_RE = re.compile(r"^\d*(?:>>?|<<?)\S*$")                     # 纯重定向 token（兜底过滤）


def _has_live_s2d_backup() -> bool:
    """台账里是否还有「未结案 + 备份文件仍存在」的记录。"""
    try:
        with open(_s2d._S2D_PENDING, encoding="utf-8") as f:
            pending = json.load(f)
    except FileNotFoundError:
        return False        # 根本没有台账 ⇒ 没有活备份要护，放行不是 fail-open
    except (OSError, ValueError):
        # 台账存在但读不了/半截写坏 ⇒ 按最坏解释：可能有活备份 ⇒ 让兜底照拦
        #   （2026-11-12 终版双模型自审 hn_ds：静默 False 会让兜底整体失效）
        logger.warning("destructive-gate: s2d ledger unreadable (%s), unparsed-prefix guard fails closed",
                       _s2d._S2D_PENDING)
        return True
    if not isinstance(pending, dict):
        logger.warning("destructive-gate: s2d ledger malformed, unparsed-prefix guard fails closed")
        return True
    for rec in pending.values():
        if not isinstance(rec, dict) or _ledger_closed(rec):
            continue
        bak = rec.get("backup") or ""
        if bak and os.path.exists(bak):
            return True
    return False


def _dirwide_targets(text: str) -> list[tuple[str, Optional[str], bool]]:
    """抽取「将被整体删除/替换」的目录候选，并尽量解析成绝对路径。"""
    out: list[tuple[str, Optional[str], bool]] = []
    cwd: Optional[str] = None
    for raw in _SEG_SPLIT_RE.split(text):
        seg = raw.strip()
        if not seg:
            continue
        seg = _strip_prefix(seg)
        m = _CD_SEG_RE.match(seg)
        if m:                                # cd 只更新 cwd，本身不是删除动作
            p = os.path.expanduser(m.group(1).strip().strip("'\""))
            if os.path.isabs(p) and os.path.isdir(p):
                cwd = os.path.realpath(p)
            continue
        seg_noredir = _ORPHAN_REDIR_RE.sub(" ", _REDIR_RE.sub(" ", seg))
        toks = _shell_tokens(seg_noredir)
        if not toks:
            continue
        if _RSYNC_DELETE_SEG_RE.match(seg_noredir):
            operands = [t for t in toks[1:] if not t.startswith("-") and not _REDIR_TOK_RE.match(t)]
            if not operands:
                continue
            dst = operands[-1]           # rsync 语法固定：… SRC… DST
            if ":" in dst and not dst.startswith("/"):
                continue                 # host:path 远端目的，不涉及本地备份
            out.append(_resolve_target(dst, cwd))
        elif toks[0].rsplit("/", 1)[-1] == "rm" and _rm_recursive(toks):
            # 2026-10-31 修（存量审查）：原来对**任何**含 -r/-R 的段都调 _rm_recursive，
            # `grep -r foo ~/backup` 也被当成 rm -r ⇒ 目录级删除判据误命中（误拦）。
            out.extend(_resolve_target(t, cwd) for t in toks[1:]
                       if not t.startswith("-") and not _REDIR_TOK_RE.match(t))
    return out


def _dirwide_s2d_block(scan_text: str, exec_text: str = "", _info: Optional[dict] = None) -> Optional[str]:
    """目录级删除/替换会连带销毁未结案 §2D 活备份 → 返回 block 文案；否则 None。

    内部异常一律返回 None（放行）：与 v9 同口径，纪律提示类规则不冒「钩子抛异常
    ⇒ 所有工具调用失败」的风险。
    """
    try:

        cands = _dirwide_targets(scan_text)
        if not cands:
            return None
        try:
            with open(_s2d._S2D_PENDING, encoding="utf-8") as f:
                pending = json.load(f)
        except FileNotFoundError:
            return None          # 没有台账 = 没有未结案回退点
        except (OSError, ValueError) as _exc:
            # DB-2209（2026-11-28）：台账损坏 ⇒ fail-closed（原 return None 静默放行，
            # 目录级删除会连带销毁已记不起来的活备份）
            return (f"🚫 破坏性操作门禁 · §2D 台账不可读\n\n"
                    f"规则号：目录级删除保护（fail-closed）\n"
                    f"台账 {_s2d._S2D_PENDING} 解析失败：{type(_exc).__name__}: {_exc}\n"
                    "处置：先修台账（或确认无未结案回退点后重建），再执行目录级删除。")
        if not isinstance(pending, dict):
            return ("🚫 破坏性操作门禁 · §2D 台账结构异常（应为 dict）—— 拒绝目录级删除，先修台账。")

        _hit = _dirwide_ledger_hit(pending, cands)
        if _hit:
            return _hit
        if exec_text:
            return _dirwide_orphan_block(scan_text, exec_text, _info)
        return None

    except Exception as exc:  # noqa: BLE001 —— P2 2026-12-24：fail-closed（原放行）
    # reason: 判据内部异常不能当放行：目录级删除风险太高，改 fail-closed 并出声
        logger.error("destructive-gate: dirwide-s2d guard internal error, fail-closed: %s", exc, exc_info=True)
        return (f"🚫 破坏性操作门禁 · 目录级删除判据内部异常（fail-closed）\n\n"
                f"异常：{type(exc).__name__}: {exc}\n"
                f"处置：先修判据或改用具体文件级删除；异常状态下不放行整目录删除。")


def _dirwide_target_hit(c: str, resolved, strict: bool, bak: str, bparent: str) -> bool:
    """单个候选目录是否覆盖活备份 bak（已解析路径 / 严格档 / 相对目录名对齐三档）。"""
    if resolved:
        cc = resolved
        return (cc == "/") or bak == cc or bak.startswith(cc.rstrip("/") + "/")
    if strict:
        # 2026-10-25 用户裁决①：目标含变量/命令替换，或 `.`/`..` 但拿不到 cwd
        #   ⇒ 无法证明安全 ⇒ fail-closed 拦（宁可误拦，不放过）。
        return True
    cc = c.rstrip("/") or "/"
    if os.path.isabs(cc):
        return bak == cc or bak.startswith(cc + "/")
    return os.path.basename(cc) == bparent


def _dirwide_ledger_hit(pending: dict, cands: list) -> Optional[str]:
    """台账里的未结案记录，是否有活备份落在任一「将被整体删除/替换」的目录里。"""
    for target, rec in pending.items():
        if not isinstance(rec, dict):
            continue
        if _ledger_closed(rec):      # v14：三终端态同口径（见 _ledger_closed 文档）
            continue
        bak = rec.get("backup") or ""
        if not bak or not os.path.exists(bak):
            continue          # 备份已不在 = 这条记录已无可销毁的回退点
        bparent = os.path.basename(os.path.dirname(bak))
        for c, resolved, strict in cands:
            if not _dirwide_target_hit(c, resolved, strict, bak, bparent):
                continue

            return (
                "🚫 破坏性操作门禁 · 目录级替换/删除会连带销毁 §2D 活回退点\n\n"
                f"命令要整体删除/替换：{c}\n"
                f"而目录里躺着未结案的活备份：\n  {bak}\n"
                f"（属于目标 {target}，at job {rec.get('at_id')}）\n\n"
                "备份被删 ⇒ at 回退变空操作、verify 判「备份缺失」拒结案、\n"
                "s2d-audit 会一直报 🔴（台账卡着一条永不结案的记录）。\n"
                "先结案，再执行原命令（分成两条命令）：\n"
                f"  python3 {s2d_gate_path()} verify {target}\n"
                f"  python3 {s2d_gate_path()} cancel {target}\n"
                "⚠️ 不要用 --exclude 当放行条件（`--exclude '*'` 等于通用旁路）：\n"
                "  正确做法是**先把活备份移出被同步的树**（s2d 的 relocate 流程就是干这个的），\n"
                "  再执行原命令。\n"
                "⚠️ 先 prepare 父目录**不能**顶替：那份备份是在改动之后拍的，回不到改动前。\n"
            )
    return None


def _dirwide_orphan_block(scan_text: str, exec_text: str, _info: Optional[dict]) -> Optional[str]:
    """台账之外的活回退点：S8 未展开变量 → 先拦；C2 孤儿回退点 → 再拦。

    ── C2（t_4ce230f8）：台账之外的活回退点 ──────────────────────────────
    台账是滚动台账（0–1 条），磁盘上还有 1,776 个 target 还在的孤儿回退点（G5）。
    只扫「可执行文本」里出现的目录（见 _exec_only_text 的理由）。
    """

    # ── S8（2026-11-19 用户裁决 A）：删除类动作 + 目标含未展开变量 ⇒ fail-closed ──
    #   为什么：`rm -rf $FOO/x` 里 $FOO 若展开成空串，作用域退化成 `/` 或家目录。
    #   边界（裁决原文，别扩大）：① 只认**删除类动作** —— `_dirwide_targets` 只解析
    #   「rm 递归」「rsync --delete」两类段 ⇒ 非删除命令天然不受影响；
    #   ② 只认 `$`/反引号（_UNRESOLVABLE_RE），`.`/`..` 拿不到 cwd 的老口径不并入本档；
    #   ③ 目标前缀落在一次性区（/tmp、~/.hermes/cache*）⇒ 不新增拦截（C 组豁免不动）。
    #   放行通道：一次性确认码（_c2_confirm_gate），不封死。
    #   ⚠️ `find … -delete` 的目录面不在本档（存量 S6，已登记，不在本卡扩面）。
    _s8 = _dirwide_unresolved_var_block(exec_text, _info)
    if _s8:
        return _s8

    _seen = set()
    # 2026-12-14 修：原此处引用 _s8_text，但它只存在于另一个函数里 ⇒ 运行时 NameError，
    # 被外层 except 吞掉 ⇒ C2 孤儿回退点判定整段失效（fail-open）。改用本函数入参 scan_text。
    _c2_cands = [x for x in _dirwide_targets(scan_text) if x[1] and not x[2]]
    # 一次性判定一次子进程批量做完（逐项起进程会撞 30s 钩子上限 —— 见 _s2d_prefetch_exempt 事故记录）
    _s2d_prefetch_exempt([
        (os.path.split(r.rstrip(os.sep))[0] or ".") if any(ch in r for ch in "*?[") else r
        for (_c, r, _s) in _c2_cands
    ])
    for c, resolved, strict in _c2_cands:
        # `rm -rf dir/*` 这类通配形态：`_resolve_target` 保留字面 `*`，直接 isdir 会漏，
        #   而它同样把这一层的 `*.bak.s2d-*` 一起掀掉 ⇒ 展开后逐个判。
        _isglob = any(ch in resolved for ch in "*?[")
        _scope = (os.path.split(resolved.rstrip(os.sep))[0] or ".") if _isglob else resolved
        if _scope in _seen:
            continue
        _seen.add(_scope)
        if _s2d_exempt(_scope) and not _is_s2d_store_related(_scope):
            continue              # 一次性/临时目录：回退点按设计可弃
        #   中央库（state/s2d_bak）名字里带 bak，会被 _is_backup_artifact 误当
        #   「备份产物」⇒ 上面这行必须加 _is_s2d_store_related 守卫（S8 同批修，探针 R3）
        #   2026-11-22：此处原有一条缩进多 4 格的重复 continue（不可达死代码），
        #   三次审查均报「孤立 continue ⇒ 无条件跳过」，删掉消除误判面，行为不变。
        _matches = _glob_children(resolved) if _isglob else [resolved]
        for _m in _matches:
            _one = _dirwide_c2_one_target(c, _m, _info)
            if _one:
                return _one
    return None


def _dirwide_unresolved_var_block(exec_text: str, _info: Optional[dict]) -> Optional[str]:
    """S8（2026-11-19 用户裁决 A）：删除类动作 + 目标含未展开变量 ⇒ fail-closed。"""

    _s8_text = _c2_detect_text(exec_text)
    for _c8, _r8, _st8 in _dirwide_targets(_s8_text):
        if not _st8:
            continue
        _m8 = _UNRESOLVABLE_RE.search(_c8)
        if not _m8:
            continue
        _head8 = _c8[:_m8.start()]
        if _head8 and not _head8.endswith("/"):
            _head8 = (_head8.rsplit("/", 1)[0] + "/") if "/" in _head8 else ""
        _pre8 = ""
        if _head8:
            try:
                _pre8 = os.path.realpath(os.path.expanduser(_head8.rstrip("/")))
            except OSError:
                _pre8 = ""
        if _pre8 and _s2d_exempt(_pre8):
            continue          # 一次性区（/tmp、cache*）不新增拦截
        if _info is not None:
            _info["c2_confirmable"] = True
            _info["c2_scope"] = _c8
            _info["desc"] = "删除目标含未展开变量（%s）" % _c8
        return (
            "🚫 破坏性操作门禁 · 删除目标含未展开变量（S8，fail-closed）\n\n"
            f"这条命令要删除/替换的目标是：{_c8}\n"
            "里面有 `$` 或反引号（变量 / 命令替换）：执行时它可能展开成空串，\n"
            "作用域就退化成 `/` 或家目录 —— 一次删除掀掉整块，事后无法复盘。\n\n"
            "放行办法（任选）：\n"
            "  1) 把变量展开成**绝对路径**后重试（首选，不用走流程）；\n"
            "  2) 确知安全 ⇒ 贴一次性确认码重发（码见下，一次性、10 分钟有效）。\n\n"
            "⚠️ 只有「删除类动作（rm -r / rsync --delete）」的目标受这条约束；\n"
            "   普通命令里出现 $VAR 不受影响。\n"
        )


def _dirwide_c2_one_target(c: str, _m: str, _info: Optional[dict]) -> Optional[str]:
    """单个目录 _m 下「台账之外、仍可回退」的活回退点 → block 文案；没有则 None。"""
    if not (os.path.isdir(_m) or os.path.isfile(_m)):
        return None
    _n, _samples, _trunc = _live_s2d_backs_under(_m)
    if not _n and _trunc:
        # P2 #17（2026-12-24）：扫描预算耗尽≠没有活回退点 → fail-closed 拦截
        return (f"🚫 破坏性操作门禁 · 目录级删除回退点扫描未完成（fail-closed）\n\n"
                f"目标：{_m}\n判据在 8s 预算/4000 条上限内没扫完，不能断言『没有活回退点』。\n"
                f"处置：缩小到具体子目录/文件，或先人工清理回退点后再删。")
    if not _n:
        return None

    _c2root = _c2_confirm_scope(_m)
    if _info is not None:
        _info["c2_confirmable"] = bool(_c2root)
        _info["c2_scope"] = _m
        _info["desc"] = "目录级删除会销毁 %d 个活回退点（%s）" % (_n, _c2root or _m)
    _shown = "\n".join("  " + s for s in _samples)
    _head = (
        "🚫 破坏性操作门禁 · 目录级删除会连带销毁活回退点（台账之外）\n\n"
        f"命令要整体删除/替换：{c}\n"
        f"该目标下会被一起销毁的活回退点（`*.bak.s2d-<ts>` 且 target 仍存在）："
        f"{_n} 个，例如：\n{_shown}\n\n"
        "台账（s2d_pending.json）是**滚动台账**，结案即移出，所以这些回退点在台账里\n"
        "查不到；但它们在磁盘上、仍然可回退。\n"
        "整目录删掉 ⇒ 这些回退点一起没了，改动前的那一版再也拿不回来。\n\n"
    )
    if _c2root:
        _tail = (
            f"这个目录属于**会被人清理的正常运维面**（{_c2root}），所以不封死：\n"
            "确认要整删 ⇒ 贴一次性确认码重发（码见下，一次性、10 分钟有效）。\n\n"
            "放行办法：\n"
            "  1) 收窄命令：只删具体文件/子目录（首选）；\n"
            "  2) 确需整删 ⇒ 把确认码写进命令文本本身，原样重发。\n\n"
        )
    else:
        _tail = (
            "放行办法：\n"
            "  1) 收窄命令：只删该删的具体文件/子目录，别整目录删（首选，不用走流程）；\n"
            "  2) 确需整删 ⇒ 报给用户：改判据 / 把目标登记进一次性区，都要他点头。\n\n"
        )
    return (
        _head + _tail
        + "⛔ 不要用「把回退点 mv 走 / 删掉」来绕过：备份只写不删不改（Rule 13），\n"
        "   移走回退点 = 用一次违规换一次放行；`lib/s2d_bak_archive.py sweep` 也不行\n"
        "   （它按设计给每个目标在旁保留最新一份，扫完树里仍有活回退点，仍会拦）。\n"
        "⚠️ 单个文件的 rm/mv 不受这条约束（只在目录级删除/替换时生效）。\n"
    )


def _relocate_s2d_block(scan_text: str, exec_text: str = "", _info: Optional[dict] = None) -> Optional[str]:
    """mv/rm/rsync --delete 打向未结案的 §2D 活备份 → 返回 block 文案；否则 None。

    v9b（2026-10-24）起分两级：
      ① 目录级（不点名备份）：rsync --delete / rm -r 掀掉备份所在目录 → _dirwide_s2d_block；
      ② 点名级（v9 原逻辑）：mv/rm 直接打向 .bak.s2d-* 文件本身。
    内部异常一律返回 None（放行）：纪律提示类规则，不值得为它冒「钩子抛异常
    ⇒ 所有工具调用失败」的风险。
    """
    _dirwide = _dirwide_s2d_block(scan_text, exec_text, _info)
    if _dirwide:
        return _dirwide
    _unparsed = _relocate_unparsed_block(scan_text)
    if _unparsed:
        return _unparsed
    return _relocate_named_block(scan_text)


def _relocate_unparsed_block(scan_text: str) -> Optional[str]:
    """兜底（2026-11-12，t_5df6a083）：剥前缀后仍解析不出命令名、但形似「递归删除 + 路径」。

    ⇒ 按最坏解释拦（口径见 _unparsed_delete_prefix_segments）。内部异常仍 fail-open，
      与本办法其它分支同口径（纪律提示类规则不冒「钩子抛异常 ⇒ 全工具失败」的险）。
    """
    try:

        _unparsed = _unparsed_delete_prefix_segments(scan_text)
        if _unparsed and _has_live_s2d_backup():
            _shown = _unparsed[0]
            if len(_shown) > 300:
                _shown = _shown[:300] + "…"
            return (
                "🚫 破坏性操作门禁 · 疑似目录级删除（无法解析命令前缀）\n\n"
                f"解析不出命令名，但命令里同时出现递归删除选项与路径：\n  {_shown}\n\n"
                "按最坏解释处理（可能是 `rm -r` / `rsync --delete` 被包装器选项遮住），\n"
                "而台账里还有未结案的 §2D 活回退点 —— 删掉所在的树会让 at 回退变空操作。\n\n"
                "改法（任选）：\n"
                "  · 去掉包装器，写成直白形式：`rm -rf <目标>`（门禁会正常解析并判定）；\n"
                f"  · 若目标确无活备份，先 `python3 {s2d_gate_path()} status` 核对，\n"
                "    再按上一条重写命令。\n\n"
                f"原始命令（截断 300 字）：\n{scan_text[:300]}"
            )
    except Exception as exc:  # noqa: BLE001 —— P2 2026-12-24：fail-closed（原放行）
    # reason: 判据内部异常不能当放行（原 fail-open）
        logger.error("destructive-gate: unparsed-prefix guard internal error, fail-closed: %s", exc, exc_info=True)
        return (f"🚫 破坏性操作门禁 · 目录级删除前缀无法解析且判据内部异常（fail-closed）\n\n"
                f"异常：{type(exc).__name__}: {exc}\n"
                f"处置：改写成直白 rm -rf <绝对路径> 重试，或报给用户。")


def _relocate_named_block(scan_text: str) -> Optional[str]:
    """点名级（v9 原逻辑）：mv/rm 直接打向 .bak.s2d-* 文件本身 → block 文案；否则 None。"""
    try:

        if not _MV_RM_CMD_RE.search(scan_text):
            return None
        names = {os.path.basename(t) for t in _BAK_S2D_TOKEN_RE.findall(scan_text)}
        if not names:
            return None
        try:
            with open(_s2d._S2D_PENDING, encoding="utf-8") as f:
                pending = json.load(f)
        except (OSError, ValueError):
            return None
        if not isinstance(pending, dict):
            return None
        for target, rec in pending.items():
            if not isinstance(rec, dict):
                continue
            if _ledger_closed(rec):      # v14：三终端态同口径（见 _ledger_closed 文档）
                continue
            bak = rec.get("backup") or ""
            if not bak or os.path.basename(bak) not in names:
                continue
            return (
                "🚫 破坏性操作门禁 · 移走/删除 §2D 活回退点\n\n"
                f"备份 {bak}\n属于未结案记录（目标 {target}，at job {rec.get('at_id')}）。\n\n"
                "搬走或删除它 ⇒ at 回退变空操作、verify 判「备份缺失」拒结案、\n"
                "s2d-audit 每 30 分钟报 🔴。正确做法（按目的选一条）：\n"
                "  · 只是要交付目录干净 → 打包/校验时排除，别动文件：\n"
                "      tar --exclude='*.bak.*' ...   /   find ... ! -name '*.bak.*'\n"
                f"  · 改动已验证完 → python3 {s2d_gate_path()} verify <目标>\n"
                f"  · 结案后要清理 → python3 {os.path.join(_hermes_root(), 'scripts', 'lib', 's2d_bak_archive.py')} sweep <目录>\n"
                "      （只移不删，隔离区带账本可复核）\n"
            )
        return None
    except Exception as exc:  # noqa: BLE001 —— P2 2026-12-24：fail-closed（原放行）
    # reason: 判据内部异常不能当放行（原 fail-open）
        logger.error("destructive-gate: relocate-s2d guard internal error, fail-closed: %s", exc, exc_info=True)
        return (f"🚫 破坏性操作门禁 · 回退点搬迁/删除判据内部异常（fail-closed）\n\n"
                f"异常：{type(exc).__name__}: {exc}\n"
                f"处置：先修判据或缩小到具体文件；异常状态下不放行。")
