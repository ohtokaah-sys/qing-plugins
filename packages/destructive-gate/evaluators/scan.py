"""主管线 _scan_tool_call（蓝图 S14 / 台账 S17）：顺序即语义，禁止重排。

原为 __init__.py 逐字节搬移；2026-12-13 按判定阶段整块下沉（纯搬家：判定顺序、
正则、文案、日志、返回结构一字不改），§2D 相关阶段移到本包 scan_s2d.py。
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
    _script_body_sources,
    _script_body_text,
)
from ..shell.expand import expand_text, find_delete_targets
from ..shell.targets import _S2D_WRITE_ENABLED, _is_write_tool, _tool_name_candidates
from ..state.atq import _restart_intent, _at_script_bodies
from ..state.override import _peek_override
from ..state.backup import _extract_target_path, _has_recent_backup, _is_backup_artifact
from ..state.dirwide import _dirwide_s2d_block
from ..state.handoff import _soft_confirm_gate
from ..state.s2d import _S2D_FILE_RULES, _s2d_ok
from ..state.xcopy_verify import _xcopy_backup_verdict
from .messages import _batch_is_readonly, _build_block_message
from .scan_s2d import _scan_backup_guards, _scan_v4a_branch, _scan_write_targets

def _merge_at_bodies(body_text: str, scan_text: str):
    """P2 #11：把 at -f / at < 投递正文并入正文扫描；返回 (merged_text, block_msg_or_None)。"""
    try:
        at_txt = "\n".join(_at_script_bodies(scan_text))
    except Exception as exc:  # noqa: BLE001  # reason: 读不到 at 投递正文不能当干净 → fail-closed 拦截
        logger.error("destructive-gate: at 投递正文读取异常（fail-closed）: %s", exc, exc_info=True)
        return body_text, (f"🚫 破坏性操作门禁 · at 投递正文读取异常（fail-closed）\n"
                           f"异常：{type(exc).__name__}: {exc}")
    if not at_txt:
        return body_text, None
    return ((body_text + "\n" + at_txt) if body_text else at_txt), None


def _scan_tool_call(tool_name: str, args: Any) -> tuple[str, str]:
    """返回 (action, message)。action ∈ {'block', 'pass'}。

    注：'warn' 已弃用（框架层无 warn 通道，返回 warn = 放行）；派发层保留 warn→block 兜底。
    **先于通用模式匹配**：目录级删除/替换会连带销毁未结案 §2D 活备份（v9b 2026-10-24）。
    2026-12-13 修：`_dirwide_s2d_block` 曾被 __init__ 导入但**从未被调用** ⇒ 删备份目录命中的是通用
    RM-001，用户看不到「这会连带销毁活回退点」，且 `rsync --delete` 形态完全漏拦（夹具 S3 变红）。
    """

    _pre = _scan_pre_pattern_guards(tool_name, args)
    if _pre:
        return _pre

    if not _patterns:
        return _patterns_missing_verdict(tool_name)

    texts_to_scan = _collect_scan_texts(args)

    combined = '\n'.join(texts_to_scan)
    has_checkpoint = '@checkpoint:' in combined

    # override 检测：args 中带随机码确认（格式：@confirm:XXXXXX 单行）
    confirm_match = re.search(r'@confirm:([0-9A-Fa-f]{6})\b', combined)
    # 剥离确认码再匹配规则——避免确认码干扰命令模式（如 DELETE ... @confirm:XXX 破坏结尾断言）
    scan_text = re.sub(r'@confirm:[0-9A-Fa-f]{6}\b', '', combined).strip()

    # 2026-12-20 间接寻址止血：先把 shell 词法层能确定性展开的间接形态（$VAR / $(echo W) /
    # cd / ln -s / rm 长选项）展开成字面路径，再用**既有判据**匹配展开后的命令（规则表一字未改）。
    # 展开不了且落在写/删目标位置 → IND-001 fail-closed；展开后逐字相同 ⇒ 零影响。
    scan_text, args, _xp_blk = _shell_expand_stage(tool_name, scan_text, args, confirm_match)
    if _xp_blk:
        return _xp_blk

    # 2026-10-21：读被调用脚本的正文（命令模式二次匹配用；补 `bash saved.sh` 侧门）
    _body_text = _script_body_text(scan_text)
    # P2 #11（2026-12-24）：at -f / at < 投递的正文以前只进 GW-002 补扫，DEV/ENC/NET 正文规则不吃 → 漏扫。
    # 这里把它并入统一 _body_text（只对 terminal；_at_script_bodies 自身有 5 篇/256KiB 上限）。
    if tool_name == "terminal":
        _body_text, _at_block = _merge_at_bodies(_body_text, scan_text)
        if _at_block:
            return "block", _at_block

    v4a_files = _extract_v4a_files(args)
    if v4a_files:
        return _scan_v4a_branch(v4a_files, scan_text, confirm_match)

    # ── v6 §2D 覆盖缺口修复（S09-7 修法·阶段 1）：execute_code / terminal 的「写入目标」 ──
    #    背景：FILE-004 的 tools 名单不含 execute_code / terminal（root 域 patterns 不可改），
    #    故在代码层补上同一执法。口径与 FILE-004 一致：豁免目录/新增文件放行；
    #    已有 pending + 备份 + at 存活 放行；否则 block（checkpoint 声明不能豁免 §2D）。
    if _S2D_WRITE_ENABLED and _is_write_tool(tool_name):
        _wt_blk = _scan_write_targets(tool_name, args, scan_text)
        if _wt_blk:
            return _wt_blk

        _bk = _scan_backup_guards(tool_name, scan_text, confirm_match)
        if _bk:
            return _bk

    _restart_res, _flag_write_authorized = _scan_restart_intent(
        tool_name, args, scan_text, confirm_match)
    if _restart_res:
        return _restart_res

    _pat_blk = _match_pattern_rules(tool_name, args, scan_text, _body_text, has_checkpoint,
                                    confirm_match, _flag_write_authorized)
    if _pat_blk:
        return _pat_blk

    _net_blk = _net_supplement_block(tool_name, scan_text)
    if _net_blk:
        return _net_blk

    _fd_blk = _find_delete_block(tool_name, scan_text)
    if _fd_blk:
        return _fd_blk

    return 'pass', ''



def _scan_pre_pattern_guards(tool_name: str, args: Any):
    """前置硬分支（顺序即语义）：dirwide s2d → 产出区重定向 → 受保护仓 master 直推。"""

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

    return None



def _collect_scan_texts(args: Any) -> list:
    """本次工具调用要扫描的文本（多字段拼接后统一匹配）。"""

    texts_to_scan: list[str] = []
    if isinstance(args, dict):
        for key in ('command', 'code', 'content', 'new_string', 'path', 'patch'):
            val = args.get(key, '')
            if isinstance(val, str) and val:
                texts_to_scan.append(val)
    elif isinstance(args, str):
        texts_to_scan = [args]
    return texts_to_scan



def _patterns_missing_verdict(tool_name: str) -> tuple[str, str]:
    """patterns 缺失/损坏时：只读白名单放行，其余一律 block（2026-11-06 SG-01）。"""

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


def _scan_restart_intent(tool_name: str, args: Any, scan_text: str, confirm_match):
    """v7 重启 flag 写意图（2026-09-12）：补 GW-002 的形态缺口，命中走同一软标记通道。

    返回 ((action, msg) | None, 是否已就该命令授权)。
    """

    _flag_write_authorized = False
    _restart_desc = _restart_intent(tool_name, args, scan_text)
    if _restart_desc:
        _act, _msg = _soft_confirm_gate(_restart_desc, scan_text, confirm_match, 'GW-002')
        if _act == 'pass':
            _flag_write_authorized = True
        else:
            logger.warning("destructive-gate BLOCKED (v7 intent): tool=%s desc=%s", tool_name, _restart_desc)
            return (_act, _msg), False

    return None, _flag_write_authorized



def _match_pattern_rules(tool_name: str, args: Any, scan_text: str, _body_text: str,
                         has_checkpoint: bool, confirm_match, _flag_write_authorized: bool):
    """逐条模式判定；命中硬拦截 / 软确认未过则返回 block 结果，否则 None。"""
    for p in _patterns:
        if not _pattern_applies(p, tool_name, scan_text, _body_text, has_checkpoint):
            continue
        _found = _find_pattern_match(p, scan_text, _body_text)
        if _found is None:
            continue
        if _found['body_hit']:
            return 'block', _body_hit_message(tool_name, p, _found)

        now_str = datetime.now().strftime('%Y%m%d_%H%M')

        _fs_act, _xcopy_info = _fs_verdict(p, _found['match'], args, tool_name, scan_text, now_str)
        if _fs_act == 'next':
            continue
        if _fs_act == 'block':
            return 'block', _xcopy_info
        _acted = _rule_action(p, _found['match'], args, now_str, _xcopy_info,
                              tool_name, scan_text, confirm_match, _flag_write_authorized)
        if _acted is not None:
            return _acted
    return None



def _pattern_applies(p: dict, tool_name: str, scan_text: str, _body_text: str,
                     has_checkpoint: bool) -> bool:
    """本规则是否要对该工具/命令求值（False = 本规则本轮不适用）。"""

    # 2026-11-01 修（B1）：MCP 工具名与 patterns 里的 server 名不一致时，
    # 用操作名（write_file/edit_file…）兜底匹配，避免整类规则失效。
    _cands = _tool_name_candidates(tool_name)
    if not (_cands & set(p.get('tools') or [])):
        return False
    if p['id'] in NET_RULE_IDS and _net_exempt(
            scan_text + ("\n" + _body_text if _body_text else "")):
        # 2026-10-18：真正的远程登录命令 + 目标在允许清单（或本地无外联）→ 放行
        # 2026-11-11 修（审查 d1a4e978）：原先只喂 scan_text ⇒ `bash ./x.sh` 正文里
        #   藏的远程登录在**这一步**就被豁免掉，走不到下面的正文扫描（fail-open）。
        #   正文一并纳入求值：正文有非白名单主机 ⇒ 不豁免 ⇒ 正文扫描才真正生效。
        return False
    if has_checkpoint and p['id'].startswith('BATCH-'):
        return False
    # 2026-12-03 修 [14]-3：只读命令/脚本不再强制 checkpoint。
    #   原判据只看「命令行里有没有 python xx.py / 循环」，不看目标资源是否只读
    #   ⇒ gate_report.py 这类只读报表脚本每次都要写一行 checkpoint 才能跑，
    #   今晚实测误拦 2/2。现在给一个「有正面证据才豁免」的出口，fail-closed 不变。
    if p['id'].startswith('BATCH-') and _batch_is_readonly(scan_text, _body_text):
        logger.info("destructive-gate BATCH-READONLY-EXEMPT rule=%s", p['id'])
        return False

    return True



def _find_pattern_match(p: dict, scan_text: str, _body_text: str):
    """命令文本匹配 + 被调用脚本正文二次匹配（命中时定位到具体脚本/行号）。

    返回 {'match', 'body_hit', 'body_src', 'body_line'}；未命中返回 None。
    """

    match = p['compiled'].search(scan_text)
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
            _body_src, _body_line = _locate_body_hit(match, scan_text)

    if not match:
        return None
    return {'match': match, 'body_hit': _body_hit,
            'body_src': _body_src, 'body_line': _body_line}



def _locate_body_hit(match, scan_text: str):
    """按 _script_body_sources 的拼接顺序累加偏移，定位触发拦截的那个匹配。

    对不上就保持 (None, 0)，文案走「未能定位」分支，不猜一个看起来合理的位置。
    """

    _off = 0
    _body_src = None
    _body_line = 0
    for _sp, _bd in _script_body_sources(scan_text):
        _seg_end = _off + len(_bd)
        if _off <= match.start() < _seg_end:
            _body_src = _sp
            _local = match.start() - _off
            _body_line = _bd[:_local].count("\n") + 1
            break
        _off = _seg_end + 1        # +1 = 拼接时插入的那个 "\n"

    # 上游评审 #171163 第 3 条的同一族缺陷：这里原先**恒定** `return None, 0`，
    #   上面算出的 _body_src/_body_line 全被丢掉 ⇒ 文案永远走「未能定位」分支（假信号）。
    return _body_src, _body_line



def _body_hit_message(tool_name: str, p: dict, _found: dict) -> str:
    """设备级不可逆操作藏在脚本里：不给 override、不走路径提取，直接硬拦。"""
    _body_src = _found.get('body_src')
    _body_line = _found.get('body_line')

    # 上游评审 #171163 第 3 条：这里原先引用 `_body_hit` —— 它既不是参数、也不是模块级变量
    #   （只是 _find_pattern_match 的局部量）⇒ 命中脚本正文时必然 NameError。改成读 _found。
    if _found.get('body_hit'):
        # 设备级不可逆操作藏在脚本里：不给 override、不走路径提取，直接硬拦。
        # 2026-10-22：文案必须说清「命令行里没有、是脚本正文第 N 行」——
        #   否则用户会以为自己的命令写错了（整夜误拦的真因就是这句没说清）。
        _bpos = _body_line or 0
        _bsrc = _body_src or "(未定位到脚本)"
        # 定位不到时不再印「第 0 行」：那是无效信息，会把排查引到不存在的行上
        if _body_src and _body_line:
            # 行号口径（审计发现，2026-12-20）：_script_body_sources 交给匹配的是**去注释后**的正文
            #   （shebang / 整行注释已被剥掉），所以这里是「正文第 N 行」，文件真实行号 ≥ N。
            #   定位修好后第一次有真值给用户看，若仍写「第 N 行」会被当成文件行号 ⇒ 用户以为门禁误拦。
            _loc_desc = (f"是脚本 {_body_src} 的正文第 {_body_line} 行含该操作"
                         f"（按去注释后的正文计；文件真实行号不小于 {_body_line}）")
        else:
            _loc_desc = "来自被调用脚本的正文（未能定位到具体脚本/行号：命中的是拼接后的正文）"
        logger.warning("destructive-gate BLOCKED (script body): tool=%s pattern=%s script=%s line=%s",
                       tool_name, p['id'], _bsrc, _bpos)
        _bguide = p['guide'].replace('{date}', datetime.now().strftime('%Y%m%d_%H%M'))
        _bguide = _bguide.replace('{filename}', '<?>').replace('{path}', '<?>')
        # 上游评审 #171163 第 4 条：这里原先 `return 'block', (...)`，调用方（scan.py:199）
        #   又包一层 `('block', _body_hit_message(...))` ⇒ 拦截文案变成嵌套 tuple。只回文案。
        return (
            f"🚫 破坏性操作门禁 · 被调用脚本正文命中硬拦截规则\n\n"
            f"规则号：{p['id']}（{p['desc']}）\n"
            f"命令行里没有该操作 —— {_loc_desc}\n\n"
            f"`bash <脚本>` 不能绕过门禁——门禁会读取被调用脚本的正文并匹配规则。\n"
            f"若这只是夹具/测试里的字面量、本次并不会真执行，请把该字面量改成不对应真实设备的写法。\n"
            f"如确需执行，请直接给出操作对象并按下列引导处理。\n\n{_bguide}"
        )
    # 防御：调用方只在 body_hit 命中时进本函数。走到这里说明传参错了 ——
    #   给一条**可用**的拦截文案，而不是隐式 None（上游第 4 条要的就是“usable block message”）。
    logger.warning("destructive-gate BLOCKED (script body, no body_hit flag): tool=%s pattern=%s",
                   tool_name, p['id'])
    return (f"🚫 破坏性操作门禁 · 规则 {p['id']}（{p['desc']}）命中了被调用脚本的正文，已阻断。\n"
            f"（内部标记异常：_found 未带 body_hit；请把这条连同命令一起报给维护者。）")


def _fs_verdict(p: dict, match, args: Any, tool_name: str, scan_text: str, now_str: str):
    """v2 文件系统感知。返回 ('next', None)=跳过本规则 / ('block', 文案) / ('fall', xcopy_info)。"""
    if _FS_CHECK_OFF or p['extract_path'] is None:
        return 'fall', None
    path = _extract_target_path(p, match, args)
    if path is None:
        # 路径提取失败 → 降级处理（按原规则类型）
        if p['block']:
            guide = p['guide'].replace('{date}', now_str)
            guide = guide.replace('{filename}', '<?>')
            guide = guide.replace('{path}', '<?>')
            logger.warning("destructive-gate BLOCKED (path unknown, fail-closed): %s", p['id'])
            # 原硬拦截规则但无法确定路径 → 2026-09-12 起 fail-closed（旧 'warn' 被框架静默丢弃 = 实际放行）
            return 'block', f"🚫 命中硬拦截规则但无法确定操作目标：{p['desc']}\n\n{guide}\n\n已阻断（fail-closed）——请给出明确路径后重试，或按引导手动执行。"
        # 软标记规则 → 继续走随机码流程（不因无路径而跳过）
        return 'fall', None
    # ── v3 §2D 修复（🔴C）：FILE 系列规则不走通用备份放行，走 _s2d_ok 双判据 ──
    if p['id'] in _S2D_FILE_RULES:
        return _s2d_file_verdict(p, path, match, args, tool_name, now_str)
    if _is_backup_artifact(path):
        # 2026-09-17：目标本身就是备份产物 → 不再要求「备份的备份」
        logger.info("destructive-gate: backup-artifact target %s, skip %s", path, p['id'])
        return 'next', None
    if _has_recent_backup(path):
        logger.info("destructive-gate: backup OK for %s, skip %s", path, p['id'])
        return 'next', None  # 非 FILE 规则：有最近备份 → 放行（既有语义）
    # v15（2026-11-22 / t_d2936be5，pending 第 70 行）：跨盘副本也算合格备份，
    #   但**必须过内容级证明**——文件 sha256 逐字节一致；目录条目数 + 总字节一致，
    #   并经 s2d_gate is-valid-backup 二次判定。名字只用于找候选，绝不用于放行。
    #   上面各分支都 return 了，所以这里等价于「以上都没命中」。
    _xcopy_info = _xcopy_backup_verdict(path, scan_text)
    if _xcopy_info.get('status') == 'ok':
        logger.info("destructive-gate: XCOPY-BACKUP-PASS target=%s %s (skip %s)",
                    path, _xcopy_info.get('detail', ''), p['id'])
        return 'next', None  # 内容级证明通过 → 放行
    return 'fall', _xcopy_info



def _s2d_file_verdict(p: dict, path: str, match, args: Any, tool_name: str, now_str: str):
    """FILE 系列（§2D）单路径判定：新增文件 / 备份产物 / 已 prepare → 放行，否则 block。"""
    if not os.path.exists(path):
        return 'next', None  # 新增文件豁免（v3 实现补漏——设计有，代码漏了）
    if _is_backup_artifact(path):
        # 2026-09-17：目标本身是备份产物 → 同 RM-001 的豁免语义。
        # 否则「删备份」被要求先 copytree 一份等量副本（5.1G×3 实测），自相矛盾。
        logger.info("destructive-gate: backup-artifact target %s, skip %s (file rule)", path, p['id'])
        return 'next', None
    if _s2d_ok(path):
        logger.info("destructive-gate: s2d OK for %s, skip %s", path, p['id'])
        return 'next', None  # §2D 流程完整 → 放行
    # 无 pending/at 死/备份缺 → block（FILE-004 引导 prepare）
    logger.warning("destructive-gate BLOCKED: tool=%s pattern=%s (s2d)", tool_name, p['id'])
    return 'block', _build_block_message(p, match, args, now_str)



def _rule_action(p: dict, match, args: Any, now_str: str, _xcopy_info, tool_name: str,
                 scan_text: str, confirm_match, _flag_write_authorized: bool):
    """v3: 硬拦截 no-override / 软标记 + 随机码。None = 本条规则继续往下看。"""
    if p['block']:
        # 硬拦截：不可逆操作不允许 override
        logger.warning("destructive-gate BLOCKED: tool=%s pattern=%s", tool_name, p['id'])
        return 'block', _build_block_message(p, match, args, now_str, xcopy_info=_xcopy_info)
    # 软标记：需要随机码确认（v7 2026-09-12 统一走 _soft_confirm_gate；哈希基于剥离确认码后的命令文本）
    if _flag_write_authorized and str(p.get('id', '')) == 'GW-002':
        return None  # v7 已就该命令授权（同码校验已过）→ 跳过重复校验
    _act, _msg = _soft_confirm_gate(p['desc'], scan_text, confirm_match, str(p.get('id', '')))
    if _act == 'pass':
        return None  # 确认通过 → 继续（可能还有其他模式）
    return _act, _msg



_SHELL_TOOLS = frozenset({"terminal"})
# 只对 terminal 做词法展开：execute_code 的 code 是 Python（`$` 不表示变量、newline 不分段），
# 展开会把字符串字面量搞乱。Python 侧的间接寻址由 §2D 写目标解析单独负责。


def _args_expanded(args: Any, text: str) -> dict:
    """展开后的命令文本回填进 args（§2D 写目标 / 重启检测读 args，不只读 scan_text）。"""
    out = dict(args)
    for key in ("command", "code"):
        if isinstance(out.get(key), str):
            out[key] = text
    return out


def _indirect_unresolved_block(unresolved: list):
    """IND-001：写/删目标含无法确定性展开的部分 → fail-closed（看不清的目标不放行）。"""
    logger.warning("destructive-gate BLOCKED (indirect unresolved): %s", unresolved[:5])
    return 'block', ("🚫 破坏性操作门禁 · IND-001 间接寻址无法展开（fail-closed）\n\n"
                     f"命令里的写/删目标含无法确定性解析的部分：{' , '.join(sorted(set(unresolved))[:5])}\n\n"
                     "判据不能对「看不清的目标」放行（历史上正是这类间接形态绕过了字面判据）。\n"
                     "改成字面绝对路径后重试；确实要动，就在你自己的终端里手动执行。")


def _find_delete_block(tool_name: str, scan_text: str):
    """FIND-001：`find … -delete` / `-exec rm` 是批量递归删除，与 RM-001 同级拦。"""
    if tool_name not in _SHELL_TOOLS:
        return None
    targets = find_delete_targets(scan_text)
    if not targets:
        return None
    logger.warning("destructive-gate BLOCKED (find -delete): %s", targets[:3])
    return 'block', ("🚫 破坏性操作门禁 · FIND-001（find 递归删除，对齐 RM-001）\n\n"
                     f"目标：{', '.join(targets[:5])}\n\n"
                     "find -delete / -exec rm 等价于批量 rm，绕过 rm 判据不能当没事发生。\n"
                     "先备份并列出清单，或手动在你的终端里删。")


def _shell_expand_stage(tool_name: str, scan_text: str, args: Any, confirm_match):
    """归一化前置：返回 (展开后文本, 回填后的 args, block 结果或 None)。

    只对 shell 工具生效；展开后逐字相同 ⇒ 原文/原 args 直接透传（零影响）。
    """
    if tool_name not in _SHELL_TOOLS:
        return scan_text, args, None
    xp = expand_text(scan_text)
    _confirmed = bool(confirm_match) and _peek_override(confirm_match.group(1), scan_text)
    if xp.unresolved and not _confirmed:
        return scan_text, args, _indirect_unresolved_block(xp.unresolved)
    if not xp.rewritten:
        return scan_text, args, None
    return xp.text, _args_expanded(args, xp.text), None


def _net_supplement_block(tool_name: str, scan_text: str):
    """NET 补充判定：解析出非白名单远程主机即拦，不依赖 regex 是否恰好命中。"""
    # 2026-10-21：NET 补充判定。
    # 规则表在 /etc（root 0444 + chattr +i）不可改，其正则覆盖不全——例如 NET-002 要求
    # 「第二个非空 token 形如 user@host」，`scp user@外部:/f 白名单:/tmp`（远端作为源）
    # 根本不进正则，也就轮不到 exempt 逻辑。这里用解析结果兜底：
    # 只要解析出「有远程目标不在允许清单」，就按 NET 违规拦，不依赖 regex 是否恰好命中。
    # P2 #14（2026-12-24）：原来只扫 terminal 通道；execute_code 里的 subprocess/远程命令是同一风险面。
    if tool_name not in ("terminal", "execute_code"):
        return None
    _off = _net_offenders(scan_text)
    if not _off:
        return None
    logger.warning("destructive-gate BLOCKED (net supplement): hosts=%s", _off[:3])
    return 'block', (f"🚫 破坏性操作门禁 · 远程目标不在允许清单：{', '.join(_off[:3])}\n\n"
                     f"判据：NET 规则的 argv 求值器（命令形状 + 目标主机）——唯一判据。\n"
                     f"允许清单：{', '.join(sorted(NET_ALLOW_HOSTS))}\n"
                     f"（清单文件：{_NET_ALLOW_FILE}；一行一个，注释必须独占一行）\n"
                     f"若该主机确属受管主机，把它加进清单后**重启网关**才生效。")
