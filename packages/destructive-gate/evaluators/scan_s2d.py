"""_scan_tool_call 的 §2D 相关阶段（v3 V4A patch / v6 写目标 / v8 atrm / v9 活备份）。

2026-12-13 从 scan.py 逐块下沉（纯搬家）：判定顺序、正则、文案、日志、返回结构一字不改。
"""
import os
import re
from datetime import datetime
from typing import Any

from ..rules.patterns import logger
from ..shell.bodies import _extract_write_targets, _locate_in_script_bodies
from ..state.atq import _restart_intent
from ..state.s2d_bridge import s2d_gate_path
from ..state.dirwide import _relocate_s2d_block
from ..state.handoff import _soft_confirm_gate
from ..state.reprepare import _AUTO_REPREPARE_ENABLED, _auto_reprepare, _can_auto_reprepare
from ..state.s2d import _s2d_exempt, _s2d_ok, _s2d_prefetch_exempt
from ..state.store import _atrm_s2d_block, _c2_confirm_gate


def _scan_v4a_branch(v4a_files: list, scan_text: str, confirm_match):
    """v3 §2D: V4A patch 前置分支（🔴B 修复——先于通用 FILE-004，防 path=None 误落）。"""
    now_str_v = datetime.now().strftime('%Y%m%d_%H%M')
    _v4a_fail = _v4a_fail_for(v4a_files)

    if _v4a_fail:
        vresolved = _v4a_fail
        return 'block', (f"🚫 破坏性操作门禁 · V4A patch 涉及既有文件未经 §2D 流程\n\n"
                         f"文件：{vresolved}\n\n先执行：\n"
                         f"  python3 {s2d_gate_path()} prepare {vresolved}\n"
                         f"然后重新修改。\n\n"
                         f"（t_d985d0ee R1：若这次改动是「命令跑成功就该结案」的场景，别再手记 verify ——\n"
                         f"  python3 {s2d_gate_path()} guard {vresolved} -- <你的写命令…>\n"
                         f"  rc=0 自动 verify 结案；rc≠0 保留台账与 at 回退点。见 s2d_gate.py guard -h）")
    # ⚠️ 2026-10-10 审查 7b0dbccc #9：原来这里直接 `return 'pass'` —— 跳过了后面的
    #   v7 restart-flag **写意图**检测 ⇒ patch 目标若是 restart-flag（且已有有效 pending），
    #   随机码确认被绕过（GW-002 形同虚设）。不改成 fall-through（会撞上通用 FILE-004 的
    #   path=None 误落），而是**显式补跑**同一判定，命中就走同一软标记通道。
    for vf in v4a_files:
        _desc = _restart_intent('patch', {'path': vf}, scan_text)
        if _desc:
            _act, _msg = _soft_confirm_gate(_desc, scan_text, confirm_match, 'GW-002')
            if _act != 'pass':
                logger.warning("destructive-gate BLOCKED (v7 intent via V4A): path=%s", vf)
                return _act, _msg

    return 'pass', ''



def _v4a_fail_for(v4a_files: list) -> str:
    """先全量判定、再统一补票（v14.1：注定失败的多目标提交零副作用）。"""

    # v14.1（审查 e0850de6 修复）：**先全量判定，再统一补票**。
    #   原实现边循环边补票：A 补票落地、B 判定失败 ⇒ 整体 block，但 A 的 prepare
    #   已写进 history ⇒ 一次注定失败的多目标提交就能刷新 A 的 30 分钟窗口。
    #   现在只要有一个目标不可自动补，则一个都不补（零副作用）。
    _v4a_pending: list[str] = []
    _v4a_blocked: list[str] = []
    for vf in v4a_files:
        vresolved = os.path.abspath(os.path.expanduser(vf))
        if not os.path.exists(vresolved):
            continue  # 新增文件豁免（🔴B-②）
        if _s2d_ok(vresolved):
            continue
        if _AUTO_REPREPARE_ENABLED and _can_auto_reprepare(vresolved):
            _v4a_pending.append(vresolved)
        else:
            _v4a_blocked.append(vresolved)
    _v4a_fail = _v4a_blocked[0] if _v4a_blocked else ''
    if not _v4a_fail:
        for _p in _v4a_pending:
            if not (_auto_reprepare(_p) and _s2d_ok(_p)):
                _v4a_fail = _p
                break

    return _v4a_fail



def _scan_write_targets(tool_name: str, args: Any, scan_text: str):
    """v6 §2D 写目标：豁免目录/新增文件放行；已有 pending+备份+at 存活放行；否则 block。"""
    _wt_targets = _extract_write_targets(args)

    # E21（t_025c1a51）：**先一次性批量判定**这批候选路径，再进下面的逐路径循环。
    #   22 个路径 → 1 次子进程（≈1.3s）而不是 22 次（≈13s / 最坏 110s）；
    #   循环里 `_s2d_exempt` 直接命中缓存。批量失败则后续循环按 fail-closed 且不补跑。
    _s2d_prefetch_exempt(_wt_targets)

    if _AUTO_REPREPARE_ENABLED:
        _auto_reprepare_targets(_wt_targets)

    for wp in _wt_targets:
        if _s2d_exempt(wp) or not os.path.exists(wp):
            continue
        if _s2d_ok(wp):
            continue

        _blk = _write_target_block(tool_name, wp, scan_text)
        if _blk:
            return _blk
    return None



def _auto_reprepare_targets(_wt_targets: list) -> None:
    """v14.1 自动补票：先全量判定、再统一补票。"""

    _wt_pending: list[str] = []
    _wt_blocked = False
    for wp in _wt_targets:
        if _s2d_exempt(wp) or not os.path.exists(wp) or _s2d_ok(wp):
            continue
        if _can_auto_reprepare(wp):
            _wt_pending.append(wp)
        else:
            _wt_blocked = True
            break
    if not _wt_blocked:
        for wp in _wt_pending:
            if _auto_reprepare(wp) and _s2d_ok(wp):
                logger.info("destructive-gate AUTO-REPREPARE ok: path=%s", wp)


def _write_target_block(tool_name: str, wp: str, scan_text: str):
    """单个写目标的拦截文案（真实写入 vs 脚本正文静态命中要分开说）。"""

    logger.warning("destructive-gate BLOCKED (v6 write-target): tool=%s path=%s", tool_name, wp)
    # 2026-10-22：区分「真实写入」与「脚本正文静态命中」——
    #   前者是本条命令真要写这个文件；后者只是被调用脚本的正文里出现了该路径
    #   （夹具/测试里的字面量最典型），本次并不会写。文案不区分会把人带偏。
    _bn = os.path.basename(wp)
    # P2 #15（2026-12-24）：原来 `basename in scan_text` 是无边界子串（"profile.py" 也命中 "file.py"）。
    _in_cmd = bool(re.search(r"(?<![\w.-])" + re.escape(_bn) + r"(?![\w.-])", scan_text)) or wp in scan_text
    _loc = None if _in_cmd else _locate_in_script_bodies(scan_text, os.path.basename(wp))
    # DB-2247（2026-11-28）：命令行里没有、脚本正文里也不是写上下文 ⇒ 静态命中，直接放行
    if not _in_cmd and _loc is None:
        logger.info("destructive-gate SKIP static-hit (no write context): path=%s", wp)
        return None

    _rule = "S2D-WRITE-001（v6 写目标 · 覆盖 execute_code / terminal）"
    if _loc:
        _sp, _ln = _loc
        _head = (f"🚫 破坏性操作门禁 · 被调用脚本正文里出现该路径\n\n"
                 f"规则号：{_rule}\n"
                 f"命令行里没有 {wp} —— 是脚本 {_sp} 的第 {_ln} 行含该路径"
                 f"（行号按去注释后的正文计，可能与原文差几行）\n")
        _tail = ("  说明：门禁会读被调用脚本的正文做静态匹配（堵 `bash xx.sh` 绕过）。\n"
                 "  若这只是夹具/测试里的字面量、本次并不会真写，请把该字面量改成临时目录路径；\n"
                 "  若是真要写这个文件，按下面流程准备：\n\n")
    else:
        _head = (f"🚫 破坏性操作门禁 · 写入既有文件未经 §2D 流程\n\n"
                 f"规则号：{_rule}\n"
                 f"你要写的是：{wp}\n"
                 f"触发方式：命令行里直接出现了该路径（字面量或变量消解）\n\n")
        _tail = "先执行：\n"
    return 'block', (_head + _tail +
                     f"  python3 {s2d_gate_path()} prepare {wp}\n"
                     "然后重新执行原操作。\n\n"
                     "（t_d985d0ee R1：常规路径不必分两步 —— 让 guard 把 prepare→执行→verify 焊起来：\n"
                     f"  python3 {s2d_gate_path()} guard <path> -- <你的写命令…>\n"
                     "  rc=0 自动结案；rc≠0 保留台账与 at 回退点。）\n")


def _scan_backup_guards(tool_name: str, scan_text: str, confirm_match):
    """v8 atrm 打向 §2D 未结案回退任务（2026-10-16）：事前阻断。"""
    # ── v8 atrm 打向 §2D 未结案回退任务（2026-10-16）：事前阻断 ──
    #    口径与背景见 _atrm_s2d_block() 注释。位置：v6 写目标之后、v7 重启意图之前。
    #    命中即硬拦——正确动作恒为 `s2d_gate.py cancel <目标>`，不存在合法的裸 atrm 场景。

    _atrm_msg = _atrm_s2d_block(scan_text)
    if _atrm_msg:
        logger.warning("destructive-gate BLOCKED (v8 atrm-s2d): tool=%s", tool_name)
        return 'block', _atrm_msg

    return _relocate_guard(tool_name, scan_text, confirm_match)



def _relocate_guard(tool_name: str, scan_text: str, confirm_match):
    """v9 活备份被搬走/删除（2026-10-20）：同一类「回退网静默失效」的事前阻断。"""

    # ── v9 活备份被搬走/删除（2026-10-20）：同一类「回退网静默失效」的事前阻断 ──
    # C2：只有真执行（terminal/execute_code）才把文本当命令；写文档/patch 正文不算
    _exec_text = scan_text if tool_name in ('terminal', 'execute_code') else ""
    _c2_info = {}
    _reloc_msg = _relocate_s2d_block(scan_text, _exec_text, _c2_info)
    if _reloc_msg and _c2_info.get('c2_confirmable'):
        # C2-B2（用户 2026-11-19）：运维面只给一次性确认码，**不认全权令牌**、不开环境变量豁免。
        _c2act, _c2msg = _c2_confirm_gate(
            _c2_info.get('desc') or '目录级删除会销毁活回退点（运维面，需确认码）',
            scan_text, confirm_match)
        if _c2act != 'pass':
            logger.warning("destructive-gate BLOCKED (C2 dirwide confirmable): tool=%s scope=%s",
                           tool_name, _c2_info.get('c2_scope'))
            return _c2act, _reloc_msg + "\n" + "\n" + _c2msg
        logger.warning("destructive-gate: C2 目录级删除由确认码放行 scope=%s",
                       _c2_info.get('c2_scope'))
        _reloc_msg = ''
    if _reloc_msg:
        logger.warning("destructive-gate BLOCKED (v9 relocate-s2d): tool=%s", tool_name)
        return 'block', _reloc_msg

    return None
