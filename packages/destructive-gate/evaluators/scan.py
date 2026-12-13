"""主管线 _scan_tool_call（蓝图 S14 / 台账 S17）：顺序即语义，禁止重排。

从 __init__.py 逐字节搬移（ast.get_source_segment 校验逐字节相同）。
本文件只做搬运：不合并分支、不调整判定顺序、不改异常语义。
"""
from datetime import datetime
import os
import re
from typing import Any

from ..evaluators.push_guard import _output_redirect, _protected_repo_push_guard
from ..rules.net import _net_exempt, _net_offenders
from ..rules.patterns import (
    NET_ALLOW_HOSTS,
    NET_RULE_IDS,
    _FS_CHECK_OFF,
    _NET_ALLOW_FILE,
    _patterns,
    logger,
)
from ..shell.bodies import (
    _BODY_SCAN_RULE_IDS,
    _extract_v4a_files,
    _extract_write_targets,
    _locate_in_script_bodies,
    _script_body_sources,
    _script_body_text,
)
from ..shell.targets import _S2D_WRITE_ENABLED, _is_write_tool, _tool_name_candidates
from ..state.atq import _restart_intent
from ..state.backup import _extract_target_path, _has_recent_backup, _is_backup_artifact
from ..state.dirwide import _relocate_s2d_block, _dirwide_s2d_block
from ..state.handoff import _soft_confirm_gate
from ..state.reprepare import _AUTO_REPREPARE_ENABLED, _auto_reprepare, _can_auto_reprepare
from ..state.s2d import _S2D_FILE_RULES, _s2d_exempt, _s2d_ok, _s2d_prefetch_exempt
from ..state.store import _atrm_s2d_block, _c2_confirm_gate
from ..state.xcopy_verify import _xcopy_backup_verdict
from .messages import _batch_is_readonly, _build_block_message

def _scan_tool_call(tool_name: str, args: Any) -> tuple[str, str]:
    """返回 (action, message)。action ∈ {'block', 'pass'}。

    注：'warn' 已弃用（框架层无 warn 通道，返回 warn = 放行）；派发层保留 warn→block 兜底。
    **先于通用模式匹配**：目录级删除/替换会连带销毁未结案 §2D 活备份（v9b 2026-10-24）。
    2026-12-13 修：`_dirwide_s2d_block` 曾被 __init__ 导入但**从未被调用** ⇒ 删备份目录命中的是通用
    RM-001，用户看不到「这会连带销毁活回退点」，且 `rsync --delete` 形态完全漏拦（夹具 S3 变红）。
    """
    _dw_text = ""
    if isinstance(args, dict):
        _dw_text = str(args.get("command") or args.get("code") or "")
    if _dw_text:
        _dw_msg = _dirwide_s2d_block(_dw_text)
        if _dw_msg:
            logger.warning("destructive-gate BLOCKED (dirwide s2d delete/replace)")
            return 'block', _dw_msg

    # ── v5 产出区重定向前置分支（先于一切模式匹配）：临时目录+产出扩展名 → 机械提示 ──
    _redir_path, _redir_msg = _output_redirect(tool_name, args)
    if _redir_path is not None and _redir_msg:
        # 2026-09-12: 框架 plugins.py 只认 block/approve，'warn' 被静默丢弃（工具照常执行、提示丢失）
        # → 改 block 送达提示（产出入 /tmp 属真实事故场景，见 output-persistence）
        logger.warning("destructive-gate BLOCKED (output redirect): → %s", _redir_path)
        return 'block', _redir_msg

    # ── 受保护仓 master 直推拦截（2026-10-31）：硬规则，先于通用模式匹配 ──
    # 仓清单见 protected_repos.txt（2026-11-12 D11：不再写死在代码里）
    _hn_msg = _protected_repo_push_guard(args)
    if _hn_msg:
        logger.warning("destructive-gate BLOCKED (protected repo master push)")
        return 'block', _hn_msg

    if not _patterns:
        # 2026-11-06 修（SG-01）：patterns 缺失/损坏时旧代码 return pass ⇒ 全部门禁放行。
        # 2026-11-07 修（用户批准，审查 3fcc7103/e5c153a5）：原实现只硬编码 6 个工具名
        #   ⇒ edit_file / apply_patch / str_replace_editor / MCP 写工具全部漏网，
        #   等于「闸门失效但灯是绿的」。改为**默认拒绝**：只读白名单放行，其余一律 block。
        #   代价：白名单漏了某个只读工具时 agent 会被锁死 —— 因此配了夹具
        #   （tests/test_patterns_missing_failclosed.py：只读放行 / 写工具必拦）。
        _bare = str(tool_name or '').lower().split('.')[-1]
        _READ_ONLY_TOOLS = frozenset({
            'read_file', 'search_files', 'list_dir', 'list_directory', 'glob', 'grep',
            'web_search', 'web_extract', 'vision_analyze', 'session_search', 'todo_list',
            'skill_view', 'skills_list', 'tool_search', 'tool_describe',
        })
        if _bare in _READ_ONLY_TOOLS:
            return 'pass', ''
        logger.error("destructive-gate: patterns unavailable → fail-closed for %s", tool_name)
        return 'block', ("🚨 destructive-gate: patterns.yaml 缺失/损坏，除只读工具外一律 fail-closed。"
                         "修复 /etc/hermes/destructive-gate/patterns.yaml 或插件本地副本后重试。")

    texts_to_scan: list[str] = []
    if isinstance(args, dict):
        for key in ('command', 'code', 'content', 'new_string', 'path', 'patch'):
            val = args.get(key, '')
            if isinstance(val, str) and val:
                texts_to_scan.append(val)
    elif isinstance(args, str):
        texts_to_scan = [args]

    combined = '\n'.join(texts_to_scan)
    has_checkpoint = '@checkpoint:' in combined

    # override 检测：args 中带随机码确认（格式：@confirm:XXXXXX 单行）
    confirm_match = re.search(r'@confirm:([0-9A-Fa-f]{6})\b', combined)
    # 剥离确认码再匹配规则——避免确认码干扰命令模式（如 DELETE ... @confirm:XXX 破坏结尾断言）
    scan_text = re.sub(r'@confirm:[0-9A-Fa-f]{6}\b', '', combined).strip()

    # 2026-10-21：读被调用脚本的正文（命令模式二次匹配用；补 `bash saved.sh` 侧门）
    _body_text = _script_body_text(scan_text)

    # ── v3 §2D: V4A patch 模式前置分支（🔴B 修复——先于通用 FILE-004，防 path=None 误落）──
    v4a_files = _extract_v4a_files(args)
    if v4a_files:
        now_str_v = datetime.now().strftime('%Y%m%d_%H%M')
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
        if _v4a_fail:
            vresolved = _v4a_fail
            return 'block', (f"🚫 破坏性操作门禁 · V4A patch 涉及既有文件未经 §2D 流程\n\n"
                             f"文件：{vresolved}\n\n先执行：\n"
                             f"  python3 ~/.hermes/scripts/s2d_gate.py prepare {vresolved}\n"
                             f"然后重新修改。\n\n"
                             f"（t_d985d0ee R1：若这次改动是「命令跑成功就该结案」的场景，别再手记 verify ——\n"
                             f"  python3 ~/.hermes/scripts/s2d_gate.py guard {vresolved} -- <你的写命令…>\n"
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
        return 'pass', ''  # 全部通过 → 放行（实施注意项 1：return 而非 continue）

    # ── v6 §2D 覆盖缺口修复（S09-7 修法·阶段 1）：execute_code / terminal 的「写入目标」 ──
    #    背景：FILE-004 的 tools 名单不含 execute_code / terminal（root 域 patterns 不可改），
    #    故在代码层补上同一执法。口径与 FILE-004 一致：豁免目录/新增文件放行；
    #    已有 pending + 备份 + at 存活 放行；否则 block（checkpoint 声明不能豁免 §2D）。
    if _S2D_WRITE_ENABLED and _is_write_tool(tool_name):
        _wt_targets = _extract_write_targets(args)
        # E21（t_025c1a51）：**先一次性批量判定**这批候选路径，再进下面的逐路径循环。
        #   22 个路径 → 1 次子进程（≈1.3s）而不是 22 次（≈13s / 最坏 110s）；
        #   循环里 `_s2d_exempt` 直接命中缓存。批量失败则后续循环按 fail-closed 且不补跑。
        _s2d_prefetch_exempt(_wt_targets)
        # v14.1（审查 e0850de6 修复）：先全量判定、再统一补票。
        #   原实现边循环边补票 ⇒ 前面目标补票已落地、后面目标判定失败导致整体 block，
        #   于是「注定失败的多目标提交」也能刷新前面目标的 30 分钟授权窗口。
        if _AUTO_REPREPARE_ENABLED:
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
        for wp in _wt_targets:
            if _s2d_exempt(wp) or not os.path.exists(wp):
                continue
            if _s2d_ok(wp):
                continue
            logger.warning("destructive-gate BLOCKED (v6 write-target): tool=%s path=%s", tool_name, wp)
            # 2026-10-22：区分「真实写入」与「脚本正文静态命中」——
            #   前者是本条命令真要写这个文件；后者只是被调用脚本的正文里出现了该路径
            #   （夹具/测试里的字面量最典型），本次并不会写。文案不区分会把人带偏。
            _in_cmd = os.path.basename(wp) in scan_text or wp in scan_text
            _loc = None if _in_cmd else _locate_in_script_bodies(scan_text, os.path.basename(wp))
            # DB-2247（2026-11-28）：命令行里没有、脚本正文里也不是写上下文 ⇒ 静态命中，直接放行
            if not _in_cmd and _loc is None:
                logger.info("destructive-gate SKIP static-hit (no write context): path=%s", wp)
                continue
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
                             f"  python3 ~/.hermes/scripts/s2d_gate.py prepare {wp}\n"
                             "然后重新执行原操作。\n\n"
                             "（t_d985d0ee R1：常规路径不必分两步 —— 让 guard 把 prepare→执行→verify 焊起来：\n"
                             f"  python3 ~/.hermes/scripts/s2d_gate.py guard <path> -- <你的写命令…>\n"
                             "  rc=0 自动结案；rc≠0 保留台账与 at 回退点。）\n")

    # ── v8 atrm 打向 §2D 未结案回退任务（2026-10-16）：事前阻断 ──
    #    口径与背景见 _atrm_s2d_block() 注释。位置：v6 写目标之后、v7 重启意图之前。
    #    命中即硬拦——正确动作恒为 `s2d_gate.py cancel <目标>`，不存在合法的裸 atrm 场景。
    if _S2D_WRITE_ENABLED and _is_write_tool(tool_name):
        _atrm_msg = _atrm_s2d_block(scan_text)
        if _atrm_msg:
            logger.warning("destructive-gate BLOCKED (v8 atrm-s2d): tool=%s", tool_name)
            return 'block', _atrm_msg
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
                return _c2act, _reloc_msg + chr(10) + chr(10) + _c2msg
            logger.warning("destructive-gate: C2 目录级删除由确认码放行 scope=%s",
                           _c2_info.get('c2_scope'))
            _reloc_msg = ''
        if _reloc_msg:
            logger.warning("destructive-gate BLOCKED (v9 relocate-s2d): tool=%s", tool_name)
            return 'block', _reloc_msg

    # ── v7 重启 flag 写意图（2026-09-12）：补 GW-002 的形态缺口，命中走同一软标记通道 ──
    _flag_write_authorized = False
    _restart_desc = _restart_intent(tool_name, args, scan_text)
    if _restart_desc:
        _act, _msg = _soft_confirm_gate(_restart_desc, scan_text, confirm_match, 'GW-002')
        if _act == 'pass':
            _flag_write_authorized = True
        else:
            logger.warning("destructive-gate BLOCKED (v7 intent): tool=%s desc=%s", tool_name, _restart_desc)
            return _act, _msg

    for p in _patterns:
        # 2026-11-01 修（B1）：MCP 工具名与 patterns 里的 server 名不一致时，
        # 用操作名（write_file/edit_file…）兜底匹配，避免整类规则失效。
        _cands = _tool_name_candidates(tool_name)
        if not (_cands & set(p.get('tools') or [])):
            continue
        if p['id'] in NET_RULE_IDS and _net_exempt(
                scan_text + ("\n" + _body_text if _body_text else "")):
            # 2026-10-18：真正的远程登录命令 + 目标在允许清单（或本地无外联）→ 放行
            # 2026-11-11 修（审查 d1a4e978）：原先只喂 scan_text ⇒ `bash ./x.sh` 正文里
            #   藏的远程登录在**这一步**就被豁免掉，走不到下面的正文扫描（fail-open）。
            #   正文一并纳入求值：正文有非白名单主机 ⇒ 不豁免 ⇒ 正文扫描才真正生效。
            continue
        if has_checkpoint and p['id'].startswith('BATCH-'):
            continue
        # 2026-12-03 修 [14]-3：只读命令/脚本不再强制 checkpoint。
        #   原判据只看「命令行里有没有 python xx.py / 循环」，不看目标资源是否只读
        #   ⇒ gate_report.py 这类只读报表脚本每次都要写一行 checkpoint 才能跑，
        #   今晚实测误拦 2/2。现在给一个「有正面证据才豁免」的出口，fail-closed 不变。
        if p['id'].startswith('BATCH-') and _batch_is_readonly(scan_text, _body_text):
            logger.info("destructive-gate BATCH-READONLY-EXEMPT rule=%s", p['id'])
            continue

        match = p['compiled'].search(scan_text)
        _xcopy_info = None   # v15：跨盘副本判据结果（仅当走到「无最近备份」分支才有值）
        _body_hit = False
        _body_src = None
        _body_line = 0
        if not match and _body_text and p['id'] in _BODY_SCAN_RULE_IDS:
            # 2026-10-21：命令文本没命中，但被调用脚本的正文命中 → 同样算命中。
            match = p['compiled'].search(_body_text)
            _body_hit = bool(match)
            if _body_hit:
                # 2026-10-22：记下来源脚本与行号，供拦截文案说明「命令行里没有、是哪一行」
                # 2026-10-22 新批次审查（第 9/10 条）：必须定位**触发拦截的那个匹配**。
                #   取「每份正文的第一个匹配」会在同一脚本里先有 rm -rf /tmp、后面才是被拦的
                #   rm -rf /data 时指错行；多份脚本时也会归因到遍历顺序靠前的那份。
                #   _body_text 是各正文按 _script_body_sources 的顺序用 "\n" 拼接的（见
                #   _script_body_text），所以按**同样的顺序累加偏移**：match.start() 落在哪一段，
                #   那一段就是来源；行号 = 段内偏移之后的换行数 + 1。
                #   ⚠️ 万一对不上（拼接口径漂移）⇒ 保持 _body_src=None，文案走「未能定位」分支，
                #   不猜一个看起来合理的位置。
                _off = 0
                for _sp, _bd in _script_body_sources(scan_text):
                    _seg_end = _off + len(_bd)
                    if _off <= match.start() < _seg_end:
                        _body_src = _sp
                        _local = match.start() - _off
                        _body_line = _bd[:_local].count("\n") + 1
                        break
                    _off = _seg_end + 1        # +1 = 拼接时插入的那个 "\n"
        if not match:
            continue

        if _body_hit:
            # 设备级不可逆操作藏在脚本里：不给 override、不走路径提取，直接硬拦。
            # 2026-10-22：文案必须说清「命令行里没有、是脚本正文第 N 行」——
            #   否则用户会以为自己的命令写错了（整夜误拦的真因就是这句没说清）。
            _bpos = _body_line or 0
            _bsrc = _body_src or "(未定位到脚本)"
            # 定位不到时不再印「第 0 行」：那是无效信息，会把排查引到不存在的行上
            if _body_src and _body_line:
                _loc_desc = f"是脚本 {_body_src} 的第 {_body_line} 行含该操作"
            else:
                _loc_desc = "来自被调用脚本的正文（未能定位到具体脚本/行号：命中的是拼接后的正文）"
            logger.warning("destructive-gate BLOCKED (script body): tool=%s pattern=%s script=%s line=%s",
                           tool_name, p['id'], _bsrc, _bpos)
            _bguide = p['guide'].replace('{date}', datetime.now().strftime('%Y%m%d_%H%M'))
            _bguide = _bguide.replace('{filename}', '<?>').replace('{path}', '<?>')
            return 'block', (
                f"🚫 破坏性操作门禁 · 被调用脚本正文命中硬拦截规则\n\n"
                f"规则号：{p['id']}（{p['desc']}）\n"
                f"命令行里没有该操作 —— {_loc_desc}\n\n"
                f"`bash <脚本>` 不能绕过门禁——门禁会读取被调用脚本的正文并匹配规则。\n"
                f"若这只是夹具/测试里的字面量、本次并不会真执行，请把该字面量改成不对应真实设备的写法。\n"
                f"如确需执行，请直接给出操作对象并按下列引导处理。\n\n{_bguide}"
            )

        now_str = datetime.now().strftime('%Y%m%d_%H%M')

        # ── v2: 文件系统感知（仅对可提取路径的规则；无 extract_path 的规则无路径概念 → 跳过直接 block）──
        if not _FS_CHECK_OFF and p['extract_path'] is not None:
            path = _extract_target_path(p, match, args)
            if path is not None:
                # ── v3 §2D 修复（🔴C）：FILE 系列规则不走通用备份放行，走 _s2d_ok 双判据 ──
                if p['id'] in _S2D_FILE_RULES:
                    if not os.path.exists(path):
                        continue  # 新增文件豁免（v3 实现补漏——设计有，代码漏了）
                    if _is_backup_artifact(path):
                        # 2026-09-17：目标本身是备份产物 → 同 RM-001 的豁免语义。
                        # 否则「删备份」被要求先 copytree 一份等量副本（5.1G×3 实测），自相矛盾。
                        logger.info("destructive-gate: backup-artifact target %s, skip %s (file rule)", path, p['id'])
                        continue
                    if _s2d_ok(path):
                        logger.info("destructive-gate: s2d OK for %s, skip %s", path, p['id'])
                        continue  # §2D 流程完整 → 放行
                    # 无 pending/at 死/备份缺 → block（FILE-004 引导 prepare）
                    logger.warning("destructive-gate BLOCKED: tool=%s pattern=%s (s2d)", tool_name, p['id'])
                    return 'block', _build_block_message(p, match, args, now_str)
                elif _is_backup_artifact(path):
                    # 2026-09-17：目标本身就是备份产物 → 不再要求「备份的备份」
                    logger.info("destructive-gate: backup-artifact target %s, skip %s", path, p['id'])
                    continue
                elif _has_recent_backup(path):
                    logger.info("destructive-gate: backup OK for %s, skip %s", path, p['id'])
                    continue  # 非 FILE 规则：有最近备份 → 放行（既有语义）
                # v15（2026-11-22 / t_d2936be5，pending 第 70 行）：跨盘副本也算合格备份，
                #   但**必须过内容级证明**——文件 sha256 逐字节一致；目录条目数 + 总字节一致，
                #   并经 s2d_gate is-valid-backup 二次判定。名字只用于找候选，绝不用于放行。
                #   上面各分支都 continue/return 了，所以这里等价于「以上都没命中」。
                _xcopy_info = _xcopy_backup_verdict(path, scan_text)
                if _xcopy_info.get('status') == 'ok':
                    logger.info("destructive-gate: XCOPY-BACKUP-PASS target=%s %s (skip %s)",
                                path, _xcopy_info.get('detail', ''), p['id'])
                    continue  # 内容级证明通过 → 放行
            else:
                # 路径提取失败 → 降级处理（按原规则类型）
                if p['block']:
                    guide = p['guide'].replace('{date}', now_str)
                    guide = guide.replace('{filename}', '<?>')
                    guide = guide.replace('{path}', '<?>')
                    logger.warning("destructive-gate BLOCKED (path unknown, fail-closed): %s", p['id'])
                    # 原硬拦截规则但无法确定路径 → 2026-09-12 起 fail-closed（旧 'warn' 被框架静默丢弃 = 实际放行）
                    return 'block', f"🚫 命中硬拦截规则但无法确定操作目标：{p['desc']}\n\n{guide}\n\n已阻断（fail-closed）——请给出明确路径后重试，或按引导手动执行。"
                # 软标记规则 → 继续走随机码流程（不因无路径而跳过）

        # ── v3: 硬拦截 no-override / 软标记 + 随机码 ──
        if p['block']:
            # 硬拦截：不可逆操作不允许 override
            logger.warning("destructive-gate BLOCKED: tool=%s pattern=%s", tool_name, p['id'])
            return 'block', _build_block_message(p, match, args, now_str, xcopy_info=_xcopy_info)
        else:
            # 软标记：需要随机码确认（v7 2026-09-12 统一走 _soft_confirm_gate；哈希基于剥离确认码后的命令文本）
            if _flag_write_authorized and str(p.get('id', '')) == 'GW-002':
                continue  # v7 已就该命令授权（同码校验已过）→ 跳过重复校验
            _act, _msg = _soft_confirm_gate(p['desc'], scan_text, confirm_match, str(p.get('id', '')))
            if _act == 'pass':
                continue  # 确认通过 → 继续（可能还有其他模式）
            return _act, _msg

    # 2026-10-21：NET 补充判定。
    # 规则表在 /etc（root 0444 + chattr +i）不可改，其正则覆盖不全——例如 NET-002 要求
    # 「第二个非空 token 形如 user@host」，`scp user@外部:/f 白名单:/tmp`（远端作为源）
    # 根本不进正则，也就轮不到 exempt 逻辑。这里用解析结果兜底：
    # 只要解析出「有远程目标不在允许清单」，就按 NET 违规拦，不依赖 regex 是否恰好命中。
    if tool_name == "terminal":
        _off = _net_offenders(scan_text)
        if _off:
            logger.warning("destructive-gate BLOCKED (net supplement): hosts=%s", _off[:3])
            return 'block', (f"🚫 破坏性操作门禁 · 远程目标不在允许清单：{', '.join(_off[:3])}\n\n"
                             f"判据：NET 规则的 argv 求值器（命令形状 + 目标主机）——唯一判据。\n"
                             f"允许清单：{', '.join(sorted(NET_ALLOW_HOSTS))}\n"
                             f"（清单文件：{_NET_ALLOW_FILE}；一行一个，注释必须独占一行）\n"
                             f"若该主机确属受管主机，把它加进清单后**重启网关**才生效。")

    return 'pass', ''
