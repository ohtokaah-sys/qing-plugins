"""
destructive-gate v3 — 破坏性操作门禁 + 技术强制层（root 域配置 + fail-secure + 随机码 override）

v3 变更（2026-08-05，技术强制层实施计划 v2）：
- ROOT_PATTERNS: 优先读 /etc/hermes/destructive-gate/patterns.yaml（root:root 0444 + chattr +i），缺失 fallback 本地
- FAIL-SECURE: risk_enabled.flag 缺失/损坏 → 启用保护 + 告警（不是关闭）
- 随机码 override: 软标记操作需 6 位随机码确认（绑定命令哈希、10 分钟过期、5 次错误重生成、单行输入）
- 硬拦截 no-override（不可逆操作不允许 override）

v2 变更（2026-07-30）：
- _extract_target_path: 从 regex 捕获组或 args 提取路径，expanduser+resolve
- _has_recent_backup: 文件名时间戳 + st_size>0，Fallback mtime
- _scan_tool_call: 路径提取失败→warn 不 block；有备份→放行
- DESTRUCTIVE_GATE_FS_CHECK_OFF=1 全局跳过 FS 检查
"""
import logging
import os
import re
import shlex
import sys
import time
import secrets
import json
import subprocess
import contextlib
import fcntl
from pathlib import Path
from datetime import datetime
from typing import Any, Optional
import yaml
from .rules.patterns import (
    logger,
    ROOT_DIR,
    ROOT_PATTERNS,
    ROOT_FLAG,
    LOCAL_PATTERNS,
    _hermes_root,
    OVERRIDE_LOG,
    _FS_CHECK_OFF,
    OVERRIDE_CODE_LEN,
    OVERRIDE_TTL_SECONDS,
    OVERRIDE_MAX_ATTEMPTS,
    _pending_override,
    _load_patterns,
    _is_enabled,
    _patterns,
    NET_RULE_IDS,
    _NET_ALLOW_FILE,
    _load_net_allow_hosts,
    NET_ALLOW_HOSTS,
    _NET_CMDS,
    _NET_REMOTE_EXEC_CMDS,
    _NET_OPTS_WITH_VALUE,
    _NET_WRAPPERS,
    _host_of,
)
from .shell.tokens import _shlex_tokens


from .rules.net import (
    _net_positionals,
    _net_jump_hosts,
    _net_hosts,
    _PROXY_CMD_NAMES,
    _PROXY_NON_HOST_SUFFIX,
    _net_proxy_hosts,
    _net_offenders,
    _net_exempt,
)
from .rules.cost_table import (
    _COST_GATE,
    _COST_DEFAULTS,
    _COST_CACHE,
    _cost_scripts_dir,
    _cost_lib,
    _cost_ledger_mod,
    _cost_say,
    _cost_home,
    _cost_policy,
    _cost_mode,
    _cost_profile_mode,
    _cost_cmd_text,
    _cost_price_table,
    _cost_pricer,
    _COST_INTERNAL_SIGNAL_RE,
    _cost_markers,
    _cost_marker_in_call,
)

from .evaluators.cost import (
    _COST_PROBE_RE,
    _COST_SCALE_N_RE,
    _COST_SCALE_PATTERNS,
    _cost_authz,
    _cost_hit,
    _cost_occurred,
    _cost_probe,
    _cost_readonly,
    _cost_scale,
    _cost_ts_epoch,
)
from .evaluators.cost_verify import (
    _COST_RULE,
    _COST_EXEC_TOOLS,
    _COST_WHY_ZH,
    _cost_unit_price,
    _cost_reason_zh,
    _cost_render,
    _cost_gate_check_inner,
    _cost_sha,
    _cost_record,
    cost_gate_check,
)


from .shell.tokens import (
    _strip_comment_lines,
    _strip_doc_mentions,
    _strip_heredoc_bodies,
    _atrm_job_ids,
    _shell_tokens,
    _strip_shell_tail,
    _strip_sudo_like,
    _strip_prefix,
    _rm_recursive,
    _resolve_target,
    _looks_like_path,
    _unparsed_delete_prefix_segments,
    _SHELL_TAIL_SEP_CHARS,
    _DOC_TRIPLE_RE,
    _DOC_TICK_FLAG_RE,
    _ATRM_SEG_RE,
    _AT_R_SEG_RE,
    _RSYNC_DELETE_SEG_RE,
    _SEG_SPLIT_RE,
    _REDIR_RE,
    _UNRESOLVABLE_RE,
    _CD_SEG_RE,
    _WRAPPER_VALUE_OPTS,
    _KNOWN_CMD_HEADS,
    _RECURSIVE_FLAG_RE,
)


from .state.backup import (
    _extract_target_path,
    _BACKUP_TARGET_RE,
    _is_backup_artifact,
    _BACKUP_JUDGE_TIMEOUT,
    _backup_attributable,
    _has_recent_backup,
    _cmd_hash,
)


from .state.s2d import (
    _S2D_PENDING,
    _S2D_EMERGENCY,
    _S2D_FILE_RULES,
    _S2D_EXEMPT_PREFIXES,
    _S2D_EPH_CACHE_TTL,
    _S2D_EPH_BATCH_MAX,
    _S2D_EPH_BATCH_TIMEOUT,
    _EPH_STATE,
    _s2d_ephemeral_check,
    _s2d_prefetch_exempt,
    _eph_cache_fresh,
    _s2d_batch_budget,
    _s2d_exempt,
    _s2d_emergency_active,
    _at_job_alive,
    _get_pending,
    _ledger_closed,
    _s2d_ok,
)


from .rules.patterns import _S2D_GATE_SCRIPT


from .state.reprepare import (
    _AUTO_REPREPARE_ENABLED, _AUTO_REPREPARE_MAX_BYTES, _HISTORY_SCAN_BYTES, _S2D_HISTORY,
    _auto_reprepare, _can_auto_reprepare, _proc_start_ts, _recently_prepared,
)



from .evaluators.push_guard import (
    PROTECTED_REPOS_FILE,
    _TMP_PREFIXES,
    _current_branch,
    _load_output_extensions,
    _output_redirect,
    _output_slug,
    _protected_master_msg,
    _protected_repo_hit,
    _protected_repo_push_guard,
    _protected_repos,
    _push_targets_master,
)



# ── v6 §2D 覆盖缺口修复（S09-7 修法·阶段 1，2026-09-11）──
# 背景：FILE-004 的 tools 名单只有 write_file/patch/MCP 写工具，不含 execute_code / terminal，
#      导致 Python open(...,'w')、shell 重定向、sed -i、tee 等写入绕过 §2D。
# 设计：按「写操作特征」提取字面量目标路径（只认写、不认读），只读命令不受影响；
#      规则落在本文件=代码层执法（root 域 YAML 不可变时的可用路径）；
#      DESTRUCTIVE_GATE_S2D_WRITE=0 可临时降级（与既有 _FS_CHECK_OFF 同族逃生阀）。
from .shell.targets import (
    _MCP_WRITE_RE,
    _S2D_WRITE_ENABLED,
    _S2D_WRITE_TOOLS,
    _WRITE_LASTARG_RE,
    _WRITE_TARGET_RES,
    _all_path_tokens,
    _final_operand_if_path,
    _is_write_tool,
    _last_path_token,
    _tool_name_candidates,
)

from .shell.bodies import (
    _SCRIPT_CALL_RE,
    _SCRIPT_BODY_EXTS,
    _SCRIPT_BODY_MAX_BYTES,
    _SCRIPT_BODY_MAX_FILES,
    _BODY_SCAN_RULE_IDS,
    _WRITE_SKIP_PREFIXES,
    _WRITE_SKIP_EXACT,
    _ASSIGN_LITERAL_PATH,
    _scan_write_targets,
    _indirect_write_targets,
    _script_body_write_targets,
    _script_body_text,
    _script_body_sources,
    _locate_in_script_bodies,
    _extract_write_targets,
    _extract_v4a_files,
)


# ── v8 atrm 打向 §2D 未结案回退任务（2026-10-16）──
# 背景：2026-10-15 一次处置里先 `rm` 目标、再 `atrm <id>` 撤 at 回退，但 **atrm 只撤 at、
#   不结案 pending 记录** ⇒ 留下悬空记录：s2d_audit 每 30 分钟报「未闭环 pending」，
#   reconcile 报 🔴 S2D-RECONCILE-DANGER，直到人工 cancel。
#   规则 skill 里本已写明「清 at 回退一律用 s2d_gate.py cancel，不要用 atrm」——属于
#   「没加载 skill 就动手」。事后检测已有（s2d_audit，30min 一轮）；本条补**事前阻断**。
# 口径（窄）：只拦「atrm 的 job id 命中一条**未结案**（verified/cancelled 均为假）
#   §2D pending 记录的 at_id」；不 blanket 禁 atrm——无关 id / 已结案记录一律放行。
# 形态：按**命令位**判定（段首 token），并先剥掉 heredoc 正文与整行注释——
#   正文/注释里的 atrm 是「被写入的文本」，不是被执行的动作（否则写脚本必假拦）。


from .state.store import (
    _atrm_s2d_block,
    _S2D_BAK_TS_RE,
    _S2D_STORE_ROOT,
    _is_live_s2d_bak,
    _live_s2d_backs_under,
    _glob_children,
    _exec_only_text,
    _C2_CONFIRM_PATHS,
    _is_s2d_store_related,
    _c2_confirm_scope,
    _C2_COMMENT_RE,
    _c2_detect_text,
    _c2_confirm_gate,
)


from .state.dirwide import (
    _BAK_S2D_TOKEN_RE,
    _MV_RM_CMD_RE,
    _ORPHAN_REDIR_RE,
    _REDIR_TOK_RE,
    _has_live_s2d_backup,
    _dirwide_targets,
    _dirwide_s2d_block,
    _relocate_s2d_block,
)


# wrapper 的**逐工具**「带值选项」表（短选项 + 长选项；同一字母在不同工具里语义不同）。
# 2026-11-12 修（t_5df6a083，fail-open）：
#   ① 旧实现是一张**合并表** ⇒ `time -p rm …` 的 `-p` 被当成「带值选项」，把后面的 `rm`
#      当作它的值一起剥掉，归一化成 `-rf /dir`，`_dirwide_targets` 抽不到目标 ⇒
#      「删整棵 §2D 活备份所在目录」不触发目录级判据（fail-open，静默）。
#      根因是 `time -p` / `sudo -r` 的 `-p/-r/-R` 是**开关**，不是键值 —— 只有逐工具表能区分。
#   ② 旧实现只认 `-\\S+` 短选项形态 ⇒ `sudo --user root rm -rf …` 只剥掉 `--user`，
#      留下 `root` 当 argv[0] ⇒ 同样抽不到目标。长选项必须两种形态都认：
#      `--user root`（空格）与 `--user=root`。
# 判定口径：**只有该工具确实带值**的选项才连下一个 token 一起剥；其余一律当无值开关。
# 万一某个表写错（把命令吞了），下面的「无法解析命令前缀」兜底会按最坏解释拦（不 fail-open）。


# ── 「无法解析命令前缀」兜底（2026-11-12，t_5df6a083）──
# 背景：`_strip_prefix` 只剥**已知** wrapper（sudo/command/nohup/time/env/busybox/绝对路径/
#   K=V）。任何它没预料到的前缀（`sudo --user root` 的遗留 `root`、写错的选项表、
#   罕见的包装器）都会让 `toks[0]` 变成非命令名 ⇒ `_dirwide_targets` 静默返回空
#   ⇒ 删整棵 §2D 活备份目录不拦（fail-open，且不发声）。
# 口径（用户裁决：宁可误拦，不放过）：剥完前缀后 argv[0] **不是**已知命令名，但整段里
#   同时出现递归删除开关（-r/-R/-rf/-fr/--recursive）与路径 token ⇒ 按最坏解释视为
#   「疑似目录级删除」，拦并附原始命令。**只在台账里确有未结案活备份时才拦**——与
#   `_dirwide_s2d_block` 同作用域（本条保护的是活回退点，不是新造一条通用禁用规则）。


from .state.override import (
    OVERRIDE_STORE,
    OVERRIDE_PEPPER,
    _EPHEMERAL_PEPPER,
    _OVERRIDE_LOCK_TIMEOUT,
    _override_pepper,
    _code_key,
    _override_store_lock,
    _override_read,
    _override_write,
    _gen_override_code,
    _sanitize_log_field,
    _log_override,
    _verify_override,
    _drop_memory_mirror,
)


from .state.atq import (
    _FLAG_TOKEN,
    _RESTART_WRITE_TOOLS,
    _FLAG_REMOVE_RES,
    _FLAG_TEXT_RES,
    _AT_F_RE,
    _AT_STDIN_RE,
    _AT_JOB_ID_RE,
    _flag_removal,
    _is_option_like,
    _at_script_bodies,
    _extra_script_bodies,
    _atrm_job,
    _at_queue_recheck,
    _restart_intent,
)


from .state.handoff import (
    _HANDOFF_EXC,
    _HANDOFF_PERMIT_FILE,
    _HANDOFF_STATE_DIR,
    _handoff_full_authority,
    _log_handoff_restart,
    _soft_confirm_gate,
)


def _on_post_tool_call(tool_name: str, args: Any = None, result: Any = "", session_id: str = "",
                       **kwargs: Any) -> None:
    """D10 队列侧复检入口：terminal 提交 at 作业后，立刻核对队列里的正文。

    只处理「命令确实是 at 提交」这一种形态，其余一律不碰（本 hook 无拦截权，越界就是噪音）。
    作业号从 at 的返回文本 `job 123 at ...` 取；取不到只记 warning，不猜（宁可漏报不误杀别人的作业）。
    """
    try:
        if tool_name != "terminal" or not isinstance(args, dict):
            return
        cmd = args.get("command", "")
        if not isinstance(cmd, str) or not re.search(r"(?:^|[\s;&|(])at\s", cmd):
            return
        text = result if isinstance(result, str) else json.dumps(result, ensure_ascii=False, default=str)
        ids = _AT_JOB_ID_RE.findall(text or "")
        if not ids:
            logger.warning("destructive-gate: at 提交但作业号未解析出来 ⇒ 跳过队列侧复检（正文提交侧已判过）")
            return
        for jid in ids:
            ok, note = _at_queue_recheck(jid)
            if ok:
                logger.error("destructive-gate: at 作业 %s 队列侧复检判违规（%s）——需人工复查", jid, note)
    except Exception:  # noqa: BLE001
        logger.error("destructive-gate: at 队列侧复检异常（已提交作业未复检，需人工 atq）", exc_info=True)


from .evaluators.messages import (
    _BATCH_OPEN_WRITE_RE,
    _BATCH_READONLY_HEADS,
    _BATCH_REDIR_RE,
    _BATCH_SQL_WRITE_RE,
    _BATCH_WRITE_MARKERS,
    _batch_has_write_marker,
    _batch_is_readonly,
    _build_block_message,
    _resolve_rel_body,
)
from .evaluators.scan import _scan_tool_call



from .state.xcopy import (
    _XCOPY_SHALLOW_DEPTH,
    _XCOPY_MAX_DEPTH,
    _XCOPY_FIND_TIMEOUT,
    _XCOPY_SEARCH_BUDGET,
    _XCOPY_VERIFY_BUDGET,
    _XCOPY_AUTO_FSTYPES,
    _XCOPY_VOLATILE_FSTYPES,
    _XCOPY_SKIP_PREFIX_EXCEPTIONS,
    _XCOPY_AUTO_SKIP_PREFIX,
    _xcopy_kind,
    _xcopy_shape,
    _xcopy_mount_of,
    _xcopy_volatile_note,
    _xcopy_roots,
    _xcopy_declared_copies,
    _xcopy_find_pattern,
    _xcopy_search,
)

from .state.xcopy_verify import (
    _xcopy_sha,
    _xcopy_deep_judge,
    _xcopy_verify,
    _xcopy_backup_verdict,
)




def _on_pre_tool_call(tool_name: str = '', args: Any = None, **kwargs: Any) -> Optional[dict]:
    if not tool_name or args is None:
        return None

    # fail-secure 检查（root 域 flag）
    # 注：_is_enabled() 当前恒返回 True（保护不可关闭，见其 docstring）；
    #     此处保留防御性分支，供日后引入受控关闭通道时直接生效。
    enabled, flag_msg = _is_enabled()
    if not enabled:
        return {"action": "block", "message": flag_msg}
    # 2026-10-10 审查 7b0dbccc #4：_is_enabled() 当前恒返回 True，而它的 fail-secure 提示
    # （root 域 flag 缺失/不可读时的告警文案）原来**只在 enabled=False 时被消费** ⇒ 文案永远
    # 到不了人眼（保护本身不受影响，坏的是可观测性）。这里补上出声，不改判定语义。
    if flag_msg:
        logger.warning("destructive-gate fail-secure 提示：%s", flag_msg)

    # 2026-12-09 v2 §3 试点：接线读取自身 mode（只读取 + debug 日志，不改任何判据语义）
    _gl = _cost_lib(loud=False)
    _self_mode = "unknown"
    if _gl is not None:
        try:
            _self_mode = str((_gl.gate_policy("destructive-gate") or {}).get("mode") or "unset")
            if _self_mode.strip().lower() in ("shadow", "off", "false"):
                logger.warning("destructive-gate 是 safety 闸：忽略单闸 mode=%s，按 live 执行"
                               "（要全放行用 state/gates_off）", _self_mode)
        except Exception as exc:  # 读失败不阻断主链
            logger.debug("destructive-gate self mode read failed: %s", exc)
    logger.debug("destructive-gate self mode=%s", _self_mode)

    action, message = _scan_tool_call(tool_name, args)
    if action == 'block':
        return {"action": "block", "message": message}
    if action == 'warn':
        # 2026-09-12: 框架 plugins.py:1804 只放行 block/approve，'warn' 一律被静默丢弃
        # → 兜底按 block 处理（任何遗留 warn 都不再是纸老虎）
        return {"action": "block", "message": message}

    # COST-001 支出闸（C4 / t_bb193160）：只加一条判据，不改动上面的破坏性判据。
    # 自身异常 → cost_gate_check 内部吞掉并出声（放行），不得阻断主链。
    cost_verdict = cost_gate_check(tool_name, args, **kwargs)
    if cost_verdict:
        return cost_verdict
    return None


def register(ctx: Any) -> None:
    ctx.register_hook("pre_tool_call", _on_pre_tool_call)
    logger.info("gate-registered dir=destructive-gate")
    # 2026-11-12（t_7a2279ef / D10）：post 只用于「at 作业提交后核对队列正文」这一件事。
    # post 阶段无拦截权 ⇒ 这是补偿（atrm），不是阻断；撤销失败会在日志里 error 出声。
    ctx.register_hook("post_tool_call", _on_post_tool_call)
    logger.info("destructive-gate v3: registered pre_tool_call hook (FS check %s, root patterns %s)",
                "OFF" if _FS_CHECK_OFF else "ON", ROOT_PATTERNS if ROOT_PATTERNS.exists() else LOCAL_PATTERNS)
