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
import hashlib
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




# ═══════════════════════════════════════════════════════════════════════════
# COST-001 支出闸（C4 / t_bb193160 · 2026-11-26）
#
# 目的：把「超 ¥20 且未授权」从文档口径变成**动作层拦截**。放行只能来自
#       用户在对话里明确说的话；Agent 无法自签（本闸不提供任何在线放行码）。
#
# 判据（全部机械，可复现）：
#   预估 = 本轮派生外部付费调用次数 N × 价目表单价（假设 token 量）
#   已发生 = cost_ledger 对本会话的 est 汇总（C3 账本，只读）
#   合计 > policy.cost.threshold_cny（默认 20）且本回合无 SPEND 授权 ⇒ block
#
# 归属三类（沿用 C3 价目表 state/price_table.yaml 的 classes）：
#   internal                  → 记 0 元，只记账不拦（内网调用永不被拦）
#   enterprise_site_license   → 金额不可得，只记账不拦
#   external_paid / unknown   → 按价目表估；无价目 ⇒ 无法估算 ⇒ block（不按 0 计）
#
# 授权来源（C7a 回合账本 state/authz/<profile>/<session>.json）读法 **fail-closed**：
#   ① 来源不是人类明确消息（msg_kind != human）⇒ 未授权
#   ② scope 含 SPEND 但 confidence 低 / evidence 不是人类原话片段 ⇒ 未授权
#   ③ 台账缺失、空、解析失败、行版本过旧、过期 ⇒ 未授权（不是放行）
#   授权带 ¥N 时还要求 合计 ≤ N（超额度仍拦）。
#
# 熔断：当日拦截 ≥ gates.spend-gate.daily_block_limit（5）⇒ **仍拦**，
#       文案加明示行 + gate_lib.alert 告警。不降 shadow（卡面红线）。
#
# 一键停判：policy.cost.mode = "off"（优先于 gates.spend-gate.mode）。
# 自身异常：整条规则放行 + stderr 出声（闸自身故障不阻断主链）；
#           「拿不到台账」不属于自身异常，按 ③ 未授权处理。
# ═══════════════════════════════════════════════════════════════════════════

_COST_GATE = "spend-gate"
_COST_RULE = "COST-001"
_COST_EXEC_TOOLS = ("terminal", "execute_code")

_COST_DEFAULTS = {
    "mode": None,                       # None ⇒ 回落 gates.spend-gate.mode
    "threshold_cny": 20.0,
    "assume_input_tokens_per_call": 3000,
    "assume_output_tokens_per_call": 800,
    "price_table": "",                  # 空 ⇒ <hermes_home>/state/price_table.yaml
    "max_scale_estimate": 200000,
    "authz_dir": "",                    # 空 ⇒ <hermes_home>/state/authz
    "authz_max_age_seconds": 7200,
    "authz_min_confidence": 0.8,
    "bulk_min_calls": 100,
    "authz_min_version": 4,
    "authz_max_evidence_chars": 120,
    "readonly_prefixes": [
        "grep", "rg", "sed", "awk", "ls", "stat", "wc", "head", "tail", "cat",
        "file", "find", "readlink", "sha256sum", "md5sum", "diff", "jq",
        "git log", "git diff", "git show", "echo", "printf",
    ],
    "profile_mode": {"default": "enforce", "baohe": "enforce"},
}

_COST_WHY_ZH = {
    "authz_unavailable": "拿不到本回合授权台账（fail-closed：视为未授权）",
    "authz_unparseable": "授权台账解析失败（fail-closed：视为未授权）",
    "authz_source_not_human": "授权来源不是人类消息",
    "authz_disabled": "授权行标记为未启用",
    "authz_no_spend_scope": "本回合授权不含支出（SPEND）",
    "authz_low_confidence": "授权置信度低于阈值",
    "authz_evidence_not_human_quote": "授权证据不是人类原话片段",
    "authz_schema_old": "授权行版本过旧（无 fail-closed 语义）",
    "authz_stale": "授权已过期",
    "unpriced": "价目表无该模型条目，无法估算（不按 0 计）",
    "over_threshold": "合计超阈值且本回合未授权",
    "over_ceiling": "合计超出本回合授权的额度上限",
}



_COST_CACHE = {"table": (0.0, None), "table_path": "", "ledger": {}, "lib": None, "lib_err": "",
               "said": set()}
_COST_LAST_POL = {}


def _cost_scripts_dir() -> str:
    return os.path.join(str(Path(__file__).resolve().parents[2]), "scripts")


def _cost_lib(loud: bool = True):
    """惰性导入 gate_lib（台账/策略/告警/熔断）。失败 ⇒ None 并出声一次。"""
    if _COST_CACHE["lib"] is not None:
        return _COST_CACHE["lib"]
    if _COST_CACHE["lib_err"]:
        return None
    try:
        sd = _cost_scripts_dir()
        if sd not in sys.path:
            sys.path.append(sd)
        import gate_lib as _gl  # noqa: WPS433
        _COST_CACHE["lib"] = _gl
        return _gl
    except Exception as exc:  # 出声，不静默
        _COST_CACHE["lib_err"] = f"{type(exc).__name__}: {exc}"
        if loud:
            sys.stderr.write(f"[COST-001] gate_lib 不可用（支出闸停判，非放行）：{_COST_CACHE['lib_err']}\n")
        return None


def _cost_ledger_mod():
    """惰性导入 C3 的 cost_ledger（只读复用价目解析与账本查询）。"""
    if _COST_CACHE.get("ledger_mod") is not None:
        return _COST_CACHE["ledger_mod"]
    if _COST_CACHE.get("ledger_err"):
        return None
    try:
        sd = _cost_scripts_dir()
        if sd not in sys.path:
            sys.path.append(sd)
        import cost_ledger as _cl  # noqa: WPS433
        _COST_CACHE["ledger_mod"] = _cl
        return _cl
    except Exception as exc:
        _COST_CACHE["ledger_err"] = f"{type(exc).__name__}: {exc}"
        sys.stderr.write(f"[COST-001] cost_ledger 不可用（价目不可得 ⇒ 按无法估算处理）："
                         f"{_COST_CACHE['ledger_err']}\n")
        return None


def _cost_say(msg: str) -> None:
    """出声（同文去重，避免刷屏）。"""
    if msg in _COST_CACHE["said"]:
        return
    if len(_COST_CACHE["said"]) > 200:
        _COST_CACHE["said"].clear()
    _COST_CACHE["said"].add(msg)
    try:
        sys.stderr.write(msg.rstrip() + "\n")
    except Exception:
        pass


def _cost_home() -> Path:
    lib = _cost_lib(loud=False)
    home = getattr(lib, "_HOME", None) if lib else None
    if not home:
        home = os.environ.get("HERMES_HOME") or os.path.expanduser("~/.hermes")
    return Path(str(home)).expanduser()


def _cost_policy() -> dict:
    """policy.cost + gates.spend-gate 合并成一份判据参数。"""
    pol = dict(_COST_DEFAULTS)
    lib = _cost_lib()
    raw, gate_cfg = {}, {}
    if lib is not None:
        try:
            full = lib.load_policy() or {}
            raw = full.get("cost") or {}
            gate_cfg = (full.get("gates") or {}).get(_COST_GATE) or {}
        except Exception as exc:
            _cost_say(f"[COST-001] 读 policy 失败（用默认值）：{type(exc).__name__}: {exc}")
    for k, v in raw.items():
        if v is not None:
            pol[k] = v
    if pol.get("mode") is None:
        pol["mode"] = gate_cfg.get("mode", "shadow")
    pol["_daily_block_limit"] = int(gate_cfg.get("daily_block_limit",
                                                 raw.get("daily_block_limit", 5)) or 5)
    try:
        if lib is not None and lib.global_switch_off():
            pol["mode"] = "off"
    except Exception:
        pass
    return pol


def _cost_mode(pol: dict) -> str:
    m = str(pol.get("mode") or "shadow").strip().lower()
    if m in ("off", "disabled", "0", "false"):
        return "off"
    if m in ("live", "enforce", "on", "block", "1", "true"):
        return "live"
    return "shadow"          # 未知取值一律影子，不许因配置写错变成放行


def _cost_profile_mode(pol: dict, profile: str) -> str:
    table = pol.get("profile_mode") or {}
    val = str(table.get(profile, table.get("*", "ledger_only"))).lower()
    return "enforce" if val in ("enforce", "live", "on", "true") else "ledger_only"


def _cost_cmd_text(tool_name: str, args: Any) -> str:
    if not isinstance(args, dict):
        return ""
    for key in ("command", "cmd", "code", "script", "shell", "input"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            return val
    return ""


def _cost_price_table(pol: dict) -> dict:
    """价目表：policy 指定 > 本 profile > 共享默认（跨 profile 只有一份价目表）。"""
    p = str(pol.get("price_table") or "").strip()
    if p:
        path = Path(os.path.expanduser(p))
    else:
        cands = [_cost_home() / "state" / "price_table.yaml"]
        real = (os.environ.get("HERMES_REAL_HOME") or "").strip()
        if real:
            cands.append(Path(real) / ".hermes" / "state" / "price_table.yaml")
        cands.append(Path(os.path.expanduser("~/.hermes")) / "state" / "price_table.yaml")
        path = next((c for c in cands if c.is_file()), cands[0])
    try:
        mtime = os.path.getmtime(path)
    except OSError:
        mtime = -1.0
    c_mtime, c_tbl = _COST_CACHE["table"]
    if c_tbl is not None and c_mtime == mtime and _COST_CACHE["table_path"] == str(path):
        return c_tbl
    cl = _cost_ledger_mod()
    tbl = None
    if cl is not None:
        try:
            tbl = cl.load_table(path)
        except BaseException as exc:   # load_table 用 SystemExit 报错
            _cost_say(f"[COST-001] 价目表读取失败（{path}）：{exc}")
            tbl = None
    if tbl is None:
        return {}
    _COST_CACHE["table"] = (mtime, tbl)
    _COST_CACHE["table_path"] = str(path)
    return tbl


def _cost_pricer(pol: dict):
    cl = _cost_ledger_mod()
    tbl = _cost_price_table(pol)
    if cl is None or not tbl:
        return None, {}
    try:
        return cl.Pricer(tbl), tbl
    except Exception as exc:
        _cost_say(f"[COST-001] Pricer 构造失败：{type(exc).__name__}: {exc}")
        return None, {}


_COST_INTERNAL_SIGNAL_RE = re.compile(
    r"(aiapi\.cnooc\.com\.cn|custom:hn-(ds|model-alt|audit-model)|127\.0\.0\.1:8081|"
    r"HN_(llm|model-alt|audit-model)_KEY|runner_local|intranet|内网)", re.I)


def _cost_markers(pol: dict) -> list:
    """从价目表的 host / model / alias 生成触发标记（长串优先，模型可能多归属）。

    返回 [(marker, {"kind":…, "classes":[…]})]。
    """
    cached = _COST_CACHE.get("markers")
    tbl = _cost_price_table(pol)
    if cached and _COST_CACHE.get("markers_tbl") == id(tbl):
        return cached
    marks = {}

    def _add(marker: str, kind: str, cls: str) -> None:
        marker = str(marker or "").strip().lower()
        if not marker:
            return
        slot = marks.setdefault(marker, {"kind": kind, "classes": []})
        if cls not in slot["classes"]:
            slot["classes"].append(cls)

    attr = tbl.get("attribution") or {}
    for host, cls in (attr.get("hosts") or {}).items():
        _add(host, "host", str(cls))
    for prov, cls in (attr.get("providers") or {}).items():
        prov = str(prov)
        if prov.startswith("custom:") or len(prov) < 10:
            continue                      # 路由名/过短词（如 llm）不作触发词
        _add(prov, "provider", str(cls))
    for ent in (tbl.get("prices") or []):
        if ent.get("internal"):
            cls = "internal"
        elif str(ent.get("scope") or "") == "enterprise_site_license":
            cls = "enterprise_site_license"
        else:
            cls = "external_paid"
        _add(ent.get("model"), "model", cls)
        for al in (ent.get("aliases") or []):
            _add(al, "model", cls)
    out = sorted(marks.items(), key=lambda kv: -len(kv[0]))
    _COST_CACHE["markers"] = out
    _COST_CACHE["markers_tbl"] = id(tbl)
    return out


def _cost_marker_in_call(text: str, marker: str, kind: str) -> bool:
    """标记必须出现在**调用位置**才算数（30 天回放实测：裸子串把「编辑脚本里提到模型名」
    全判成外网调用，35/35 命中全是误报 ⇒ 精度铁律：宁可漏，不可把只读脚本判成付费）。"""
    esc = re.escape(marker)
    if kind != "host" and re.search(r"--model[\s=]+['\"]?" + esc + r"(?![\w.-])", text, re.I):
        return True                                    # CLI：--model NAME
    if re.search(r"https?://" + esc + r"(?![\w.-])", text, re.I):
        return True                                    # 端点：https://HOST/...
    low_marker = marker.lower()
    for line in text.splitlines():                     # SDK/JSON：同一行内有端点或客户端
        if low_marker in line.lower() and re.search(
                r"https?://|OpenAI\(|requests\.|httpx|urlopen|"
                r"/chat/completions|/embeddings|/images/|anthropic", line, re.I):
            return True
    return False


def _cost_hit(text: str, pol: dict):
    """返回 (kind, marker, cls, model_hint) 或 None。长标记优先，避免子串误配。

    同一模型名内外网都有条目（如 model-flash）⇒ 看命令里有没有内网信号
    （内网端点 / custom:hn-* / HN_*_KEY / intranet）；没有 ⇒ 按外网（fail-closed）。
    """
    low = text.lower()
    internal_sig = bool(_COST_INTERNAL_SIGNAL_RE.search(text))
    matches = [(marker, slot) for marker, slot in _cost_markers(pol)
               if marker and _cost_marker_in_call(text, marker, slot["kind"])]
    if not matches:
        # 价目表里查不到、但命令**显式**指定了模型且带批量规模 ⇒ 无法估算 ⇒ 拦（不默认估 0）
        mm = re.search(r"--model[\s=]+([A-Za-z0-9_.:/\-]{3,60})", text)
        bb = re.search(r"(?:--limit|--repeat|--count|--batch|-n)[\s=]+(\d{2,})", text)
        if mm and bb and int(bb.group(1)) >= 100:
            name = mm.group(1)
            return "model", name, "unknown", name
        return None
    matches.sort(key=lambda kv: -len(kv[0]))
    marker, slot = matches[0]
    classes = slot["classes"]
    if slot["kind"] == "host" and len(classes) == 1:
        cls = classes[0]                  # host 权威：端点决定归属
    elif len(classes) == 1:
        cls = classes[0]
    elif internal_sig:
        cls = "internal"
    else:
        cls = "external_paid"             # 归属不明 ⇒ 按外网算（不默认估 0）
    model_marker = next((m for m, s in matches if s["kind"] == "model"), "")
    model_hint = model_marker or (marker if slot["kind"] == "model" else "")
    return slot["kind"], marker, cls, model_hint


def _cost_readonly(text: str, pol: dict) -> bool:
    """只读命令（grep/ls/wc…）只是**提到**了模型名，不可能花钱 ⇒ 不判只记账。"""
    prefixes = [str(p) for p in (pol.get("readonly_prefixes") or [])]
    stripped = text.strip().lstrip("$ ").strip()
    _SAFE_FILTERS = {"head", "tail", "wc", "sort", "uniq", "cat", "awk", "sed",
                     "column", "less", "more", "cut", "tr", "fold"}

    def _ro_seg(seg: str) -> bool:
        if not seg:
            return False
        for pref in prefixes:
            if seg == pref or seg.startswith(pref + " "):
                return True
        first = seg.split()[0] if seg.split() else ""
        return first in _SAFE_FILTERS

    # 2026-11-26 清债：必须**所有**分段都是只读才算只读；原实现任一分段命中即整体放行（`grep x; rm -rf` 可绕过）
    segs = [s.strip().lstrip("$ ").strip() for s in re.split(r"\|\||&&|\||;", stripped)]
    segs = [s for s in segs if s]
    return bool(segs) and all(_ro_seg(s) for s in segs)


_COST_PROBE_RE = re.compile(
    r"(?:curl|wget)\b[^\n]*(?:-o\s+/dev/null|-w\s+['\"]?%\{|--head\b|-I\b|/v1/models|/models\b)",
    re.I)


def _cost_probe(text: str) -> bool:
    """单次探测（连通性/鉴权/列模型）⇒ 只记账不拦。

    30 天回放实测：`curl -o /dev/null -w %{http_code} https://llm.example.com/...` 这类探测
    被 host 标记命中后落到 unpriced 分支被判「超 ¥20」，属误报（一次握手不花 ¥20）。
    """
    return bool(_COST_PROBE_RE.search(text))


_COST_SCALE_PATTERNS = (
    (r"--(?:limit|count|num|number|max-items|max-steps|max-batch|repeat|total|batch-size)"
     r"(?:\s*=\s*|\s+)(\d{1,7})", "flag"),
    (r"--n(?:\s*=\s*|\s+)(\d{1,7})", "flag"),
    (r"\bseq\s+1\s+(?:1\s+)?(\d{1,7})", "seq"),
    (r"\{1\.\.(\d{1,7})\}", "brace"),
    (r"\brange\(\s*(\d{1,7})\s*\)", "range"),
)
_COST_SCALE_N_RE = re.compile(r"(?:^|\s)-n\s*(\d{1,7})\b")


def _cost_scale(text: str, pol: dict):
    """从命令文本抽批量规模 N。返回 (N, 依据)。抽不到 ⇒ (1, '默认单次')。"""
    cap = int(pol.get("max_scale_estimate") or 200000)
    found = []
    for pat, how in _COST_SCALE_PATTERNS:
        for m in re.finditer(pat, text, re.I):
            try:
                found.append((int(m.group(1)), f"{how}:{m.group(0).strip()[:40]}"))
            except (TypeError, ValueError):
                continue
    if re.search(r"\b(python3?|\.py\b|node|dsh|claude)\b", text):
        for m in _COST_SCALE_N_RE.finditer(text):
            found.append((int(m.group(1)), f"-n:{m.group(0).strip()[:40]}"))
    if not found:
        return 1, "默认单次（无批量参数）"
    n, how = max(found, key=lambda x: x[0])
    return min(max(n, 1), cap), how


def _cost_occurred(session_id: str, pol: dict):
    """本会话已发生（est，¥）。返回 (amount|None, basis_note)。"""
    if not session_id:
        return None, "无 session_id ⇒ 已发生不可得"
    ckey = (session_id, str(pol.get("price_table") or ""))
    hit = _COST_CACHE["ledger"].get(ckey)
    now = time.time()
    if hit and (now - hit[0]) < 60.0:
        return hit[1], hit[2]
    cl = _cost_ledger_mod()
    if cl is None:
        return None, "cost_ledger 不可用 ⇒ 已发生不可得"
    try:
        res = cl.query(session=session_id, days=1)
    except BaseException as exc:   # query 用 SystemExit 报错（db 缺失）
        return None, f"账本查询失败：{type(exc).__name__}: {str(exc)[:80]}"
    spend_raw = res.get("spend_cny_est")
    spend = float(spend_raw) if spend_raw is not None else 0.0
    unpriced = int(res.get("unpriced_calls") or 0)
    points = int(res.get("points_calls") or 0)
    n_calls = 0
    for g in (res.get("groups") or []):
        n_calls += int(g.get("calls") or 0)
    note = (f"账本 status={res.get('status')}；{n_calls} 次调用；"
            f"unpriced {unpriced} / 点数 {points} 次金额不可得")
    if len(_COST_CACHE["ledger"]) > 64:
        _COST_CACHE["ledger"].clear()
    _COST_CACHE["ledger"][ckey] = (now, spend, note)
    return spend, note


def _cost_ts_epoch(val) -> float:
    try:
        if isinstance(val, (int, float)):
            v = float(val)
            return v / 1000.0 if v > 1e11 else v
        s = str(val or "").strip()
        if not s:
            return 0.0
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        return datetime.fromisoformat(s).timestamp()
    except Exception:
        return 0.0


def _cost_authz(pol: dict, session_id: str, profile: str) -> dict:
    """读 C7a 回合账本，判「本回合是否有 SPEND 授权」。fail-closed。"""
    out = {"granted": False, "why": "authz_unavailable", "detail": "", "ceiling": None,
           "no_limit": False, "row": None}
    if not session_id:
        out["detail"] = "无 session_id ⇒ 定位不到回合账本"
        return out
    base = str(pol.get("authz_dir") or "").strip()
    root = Path(os.path.expanduser(base)) if base else (_cost_home() / "state" / "authz")
    f = root / profile / f"{session_id}.json"
    try:
        if not f.is_file():
            out["detail"] = f"{f} 不存在"
            return out
        if f.stat().st_size > 2 * 1024 * 1024:
            out.update(why="authz_unparseable", detail=f"{f} 超过 2MB（异常大小）")
            return out
        rows, bad = [], 0
        with open(f, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    rows.append(json.loads(line))
                except Exception:
                    bad += 1
        if not rows:
            out.update(why="authz_unparseable", detail=f"{f} 无有效行（坏行 {bad}）")
            return out
        row = max(rows, key=lambda r: _cost_ts_epoch(r.get("ts")))
        out["row"] = row
        if bad:
            out["detail"] = f"坏行 {bad}（已跳过）"
        msg_kind = str(row.get("msg_kind") or "").lower()
        if msg_kind != "human":
            out.update(why="authz_source_not_human",
                       detail=f"msg_kind={msg_kind or '空'}"
                              + (f" / prefilter={str(row.get('prefilter_reason') or '')[:40]}"
                                 if row.get("prefilter_reason") else ""))
            return out
        if row.get("enabled") is False:
            out.update(why="authz_disabled", detail="enabled=false")
            return out
        scope_raw = row.get("scope")
        if isinstance(scope_raw, (list, tuple, set)):
            scope = " ".join(str(s) for s in scope_raw).upper()
        else:
            scope = str(scope_raw or "").upper()
        denied_raw = row.get("denied_classes")
        denied = (" ".join(str(s) for s in denied_raw).upper()
                  if isinstance(denied_raw, (list, tuple, set)) else str(denied_raw or "").upper())
        if "SPEND" in denied:
            out.update(why="authz_no_spend_scope", detail=f"denied_classes={denied[:60]}")
            return out
        if "SPEND" not in scope:
            out.update(why="authz_no_spend_scope", detail=f"scope={scope or '空'}")
            return out
        verdict = str(row.get("verdict") or "").upper()
        if verdict != "GRANT":
            out.update(why=f"authz_verdict_{verdict.lower() or 'empty'}",
                       detail=f"verdict={verdict or '空'}")
            return out
        try:
            conf = float(row.get("confidence") or 0.0)
        except (TypeError, ValueError):
            conf = 0.0
        min_conf = float(pol.get("authz_min_confidence") or 0.8)
        if conf < min_conf:
            out.update(why="authz_low_confidence",
                       detail=f"confidence={conf:.2f} < {min_conf:.2f}")
            return out
        span = str(row.get("evidence_span") or "").strip()
        if (not span or len(span) > int(pol.get("authz_max_evidence_chars") or 120)
                or not re.search(r"(授权|预算|上限|额度)", span)
                or not re.search(r"(¥|￥|\d|不设)", span)):
            out.update(why="authz_evidence_not_human_quote",
                       detail=f"evidence={span[:40] or '空'}")
            return out
        writer = str(row.get("writer") or "").strip().lower()
        if writer and writer != "hook":
            out.update(why="authz_source_not_human", detail=f"writer={writer}")
            return out
        try:
            ver = int(row.get("version") or 0)
        except (TypeError, ValueError):
            ver = 0
        min_ver = int(pol.get("authz_min_version") or 4)
        if ver and ver < min_ver:
            out.update(why="authz_schema_old", detail=f"version={ver} < {min_ver}")
            return out
        ts = _cost_ts_epoch(row.get("ts"))
        age = (time.time() - ts) if ts else 0.0
        max_age = float(pol.get("authz_max_age_seconds") or 7200)
        if not ts or age > max_age:
            out.update(why="authz_stale",
                       detail=f"ts={row.get('ts')} age={age / 60:.0f}min > {max_age / 60:.0f}min")
            return out
        ceiling = row.get("ceiling")
        try:
            ceiling = float(ceiling) if ceiling is not None else None
        except (TypeError, ValueError):
            ceiling = None
        out.update(granted=True, why="ok", ceiling=ceiling,
                   no_limit=bool(row.get("no_limit")), confidence=conf)
        return out
    except Exception as exc:
        out.update(why="authz_unparseable", detail=f"{type(exc).__name__}: {exc}")
        return out


def _cost_unit_price(pol: dict, model_hint: str, cls: str):
    """单次调用预估（¥）。返回 (unit_cny|None, entry, note)。None ⇒ 无法估算。"""
    pricer, tbl = _cost_pricer(pol)
    if pricer is None:
        return None, None, "价目表不可读"
    if not model_hint:
        return None, None, "命令里没识别出模型名"
    entry, miss = pricer.lookup(model_hint, cls == "internal")
    if entry is None:
        return None, None, miss or "价目表无条目"
    cl = _cost_ledger_mod()
    tk = {"input": int(pol.get("assume_input_tokens_per_call") or 3000),
          "output": int(pol.get("assume_output_tokens_per_call") or 800),
          "cache_read": 0, "cache_write": 0}
    try:
        unit = cl._amount(tk, entry, True)     # peak 档 = 保守（按贵的算）
    except Exception as exc:
        return None, None, f"计价失败：{type(exc).__name__}"
    if unit is None:
        return None, entry, "该条目无价目档"
    return float(unit), entry, ""


def _cost_reason_zh(auth: dict) -> str:
    why = str(auth.get("why") or "")
    base = _COST_WHY_ZH.get(why) or ("无明确支出授权" if why in ("", "ok") else f"授权判据未通过（{why}）")
    det = str(auth.get("detail") or "").strip()
    return base + (f"：{det}" if det else "")


def _cost_render(kind: str, model: str, cls_label: str, marker: str, scale: int, scale_how: str,
                 unit, est, occurred, occurred_note, total, threshold, entry, auth,
                 cap_line: str = "") -> str:
    pol = _COST_LAST_POL
    if unit is None:
        est_line = f"  预估：无法估算 —— {_COST_WHY_ZH.get(kind, kind)}"   # why 文案自带「（不按 0 计）」
    else:
        est_line = (f"  预估：¥{est:.4f} est = {scale} 次 × ¥{unit:.6f}/次"
                    f"（假设 输入 {int(pol.get('assume_input_tokens_per_call') or 3000)}"
                    f" / 输出 {int(pol.get('assume_output_tokens_per_call') or 800)} tok，peak 档）")
    occ_line = (f"  已发生（本会话）：¥{occurred:.4f} est（{occurred_note}）"
                if occurred is not None else f"  已发生（本会话）：不可得（{occurred_note}）")
    if unit is not None and total is not None and total > threshold:
        tot_line = f"  合计：¥{total:.4f} est > ¥{threshold:.2f}（policy cost.threshold_cny）"
    else:
        tot_line = f"  合计：无法确认 ≤ ¥{threshold:.2f}（预估不可得/未识别）"
    basis = (f"  依据：价目表 state/price_table.yaml · {entry.get('date') if entry else '—'} · "
             f"置信 {entry.get('confidence') if entry else '—'}；"
             f"触发标记 \"{marker}\"；规模依据 {scale_how}")
    lines = [
        "🚫 支出闸 COST-001 · 预计超出 ¥%.2f 且本回合没有支出授权" % threshold,
        "",
        f"  模型：{model or '未识别'}（{cls_label}）",
        est_line,
        occ_line,
        tot_line,
        basis,
        f"  授权：未授权 —— {_cost_reason_zh(auth)}",
        "",
        "  ⇒ 放行条件：在对话里明确说「授权 ¥N」或「预算 ¥N」（本回合有效）。",
        "    本闸不提供在线放行码，Agent 不能自己给自己授权；内网调用不受此闸约束。",
    ]
    if cap_line:
        lines += ["", cap_line]
    return "\n".join(lines)


def _cost_gate_check_inner(tool_name: str, args: Any, session_id: str, turn_id: str) -> Optional[dict]:
    pol = _cost_policy()
    global _COST_LAST_POL
    _COST_LAST_POL = pol
    mode = _cost_mode(pol)
    if mode == "off":
        return None
    if tool_name not in _COST_EXEC_TOOLS:
        return None
    text = _cost_cmd_text(tool_name, args)
    if not text.strip():
        return None
    lib = _cost_lib()
    if lib is None:
        return None
    try:
        profile = lib.current_profile()
    except Exception:
        profile = "default"
    pmode = _cost_profile_mode(pol, profile)

    hit = _cost_hit(text, pol)
    if hit is None:
        return None                      # 没信号 ⇒ 不记账（否则台账被无关调用灌满）
    kind, marker, cls, model_hint = hit
    if cls == "internal":
        cls_name = "internal"
    elif cls == "enterprise_site_license":
        cls_name = "enterprise_site_license"
    elif cls == "external_paid":
        cls_name = "external_paid"
    else:
        cls_name = "unknown"
    cls_label = {"internal": "内网/自家机时",
                 "enterprise_site_license": "企业版点数·金额不可得",
                 "external_paid": "外网按量计费",
                 "unknown": "归属未知"}[cls_name]
    target = f"{tool_name}:{_cost_sha(text)}"

    # 内网 / 企业点数：只记账，永不拦（卡面红线：不得拦内网调用）
    if cls_name in ("internal", "enterprise_site_license"):
        _cost_record(lib, mode, "allow", f"cost_{cls_name}", marker, cls_name,
                     target, session_id, turn_id, profile)
        return None

    # 只读命令只是「提到」了模型名 ⇒ 记账不拦（防误拦）
    if _cost_readonly(text, pol):
        _cost_record(lib, mode, "allow", "cost_readonly_mention", marker, cls_name,
                     target, session_id, turn_id, profile)
        return None

    # 单次探测（curl -o /dev/null / -w %{http_code} / /models 列表）⇒ 只记账不拦
    if _cost_probe(text):
        _cost_record(lib, mode, "allow", "cost_probe_only", marker, cls_name,
                     target, session_id, turn_id, profile)
        return None

    scale, scale_how = _cost_scale(text, pol)
    unit, entry, _note = _cost_unit_price(pol, model_hint, cls_name)
    occurred, occurred_note = _cost_occurred(session_id, pol)
    threshold = float(pol.get("threshold_cny") or 20.0)
    est = (unit * scale) if unit is not None else None
    if est is None:
        total = None
    else:
        total = est + (occurred or 0.0)
        if occurred is None:
            total = est                   # 已发生不可得：只用预估，文案写明

    # 判定
    block_reason = ""
    if unit is None:
        # 未知价目（价目表无条目/模型未识别）：
        #   规模够大（≥ bulk_min_calls）⇒ 无法估算也要拦，要求用户先报成本；
        #   单次/小规模 ⇒ 只记账不拦（30 天回放实测：host/模型名大量只出现在探测脚本里，
        #   单次规模下按 unpriced 拦 = 24/24 全误报，会直接卡死日常探测与配置编辑）。
        # 红线「不得默认估 0」不变：这里不估算、不写 0，只断言「无法估算 + 规模未达拦截门槛」。
        bulk_min = int(pol.get("bulk_min_calls")
                       or _COST_DEFAULTS.get("bulk_min_calls", 100))
        if scale < bulk_min and (occurred is None or occurred <= threshold):
            _cost_record(lib, mode, "allow", "cost_unpriced_single", marker, cls_name,
                         target, session_id, turn_id, profile)
            return None
        block_reason = "unpriced"
        auth = _cost_authz(pol, session_id, profile)
        if auth.get("granted") and auth.get("no_limit"):
            # 用户明说「不设上限 / 不限制」⇒ 无需与阈值或额度比较，可放行（仍记账）
            _cost_record(lib, mode, "allow", "cost_unpriced_authorized_nolimit", marker, cls_name,
                         target, session_id, turn_id, profile)
            return None
    elif total is not None and total > threshold:
        auth = _cost_authz(pol, session_id, profile)
        if not auth.get("granted"):
            block_reason = "over_threshold"
        elif auth.get("ceiling") is not None and total > float(auth["ceiling"]):
            block_reason = "over_ceiling"
        elif not auth.get("no_limit") and auth.get("ceiling") is None:
            # GRANT 但既无额度也无「不设上限」⇒ 只能证明「有授权」，按授权放行
            _cost_record(lib, mode, "allow", "cost_authorized_no_ceiling", marker, cls_name,
                         target, session_id, turn_id, profile)
            return None
        else:
            _cost_record(lib, mode, "allow", "cost_authorized", marker, cls_name,
                         target, session_id, turn_id, profile)
            return None
    else:
        _cost_record(lib, mode, "allow", "cost_under_threshold", marker, cls_name,
                     target, session_id, turn_id, profile)
        return None

    if pmode != "enforce":
        _cost_record(lib, mode, "allow", f"{block_reason}:profile_ledger_only", marker, cls_name,
                     target, session_id, turn_id, profile)
        return None

    # 熔断：当日拦截次数（只数 block，不数 shadow_block）
    cap_line = ""
    try:
        n_today = int(lib.daily_block_count(_COST_GATE) or 0)
        limit = int(pol["_daily_block_limit"])
        if n_today >= limit:
            cap_line = (f"⚠️ 已触发当日拦截上限（{n_today}/{limit} 次）—— 本闸按卡面红线**不降级，继续拦**；"
                        "请人工处理（Agent 侧禁止重试绕过）。")
            try:
                lib.alert(_COST_GATE, _COST_RULE,
                          f"当日拦截已达上限 {n_today}/{limit}；最近一次：{block_reason} / {marker}")
            except Exception:
                pass
    except Exception as exc:
        _cost_say(f"[COST-001] 熔断计数不可得：{type(exc).__name__}: {exc}")

    verdict = "shadow_block" if mode == "shadow" else "block"
    reason_code = block_reason
    if not (auth or {}).get("granted"):
        # 把「为什么判成未授权」写进台账：可审计、可回归（C8/C9/C10/C11 靠它断言）
        reason_code = f"{block_reason}:{((auth or {}).get('why') or 'no_grant')}"
    _cost_record(lib, mode, verdict, reason_code, marker, cls_name,
                 target, session_id, turn_id, profile)
    msg = _cost_render(block_reason, model_hint, cls_label, marker, scale, scale_how, unit, est,
                       occurred, occurred_note, total, threshold, entry, auth, cap_line)
    if block_reason == "over_ceiling":
        msg += f"\n  （合计 ¥{total:.4f} > 本回合授权额度 ¥{float(auth['ceiling']):.2f}）"
    if mode == "shadow":
        msg = msg.replace("🚫", "🟡", 1) + "\n  （当前 mode=shadow：只记账不拦；置 live 才真拦）"
        _cost_say("[COST-001] shadow_block：" + block_reason + " / " + marker)
        return None
    return {"action": "block", "message": msg}


def _cost_sha(text: str) -> str:
    try:
        return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:12]
    except Exception:
        return "?"


def _cost_record(lib, mode: str, verdict: str, reason: str, marker: str, cls: str,
                 target: str, session_id: str, turn_id: str, profile: str) -> None:
    try:
        lib.append_dec(gate=_COST_GATE, rule_id=_COST_RULE, verdict=verdict, hook="pre_tool_call",
                       reason_code=f"{reason}|{marker[:40]}|{cls}"[:120], target=target,
                       session=session_id, turn=turn_id, profile=profile)
    except Exception as exc:
        _cost_say(f"[COST-001] 台账写入失败：{type(exc).__name__}: {exc}")


def cost_gate_check(tool_name: str = "", args: Any = None, **kwargs: Any) -> Optional[dict]:
    """COST-001 对外入口：返回 None=放行（可能只记账）/ dict=block。

    自身异常一律放行并出声（闸自身故障不得阻断主链）；「拿不到授权台账」不算自身异常，
    按 fail-closed 判为未授权（见 _cost_authz）。
    """
    try:
        session_id = str(kwargs.get("session_id") or kwargs.get("session") or "")
        turn_id = str(kwargs.get("turn_id") or kwargs.get("turn") or "")
        return _cost_gate_check_inner(tool_name, args, session_id, turn_id)
    except Exception as exc:
        _cost_say(f"[COST-001] 规则自身异常（本次放行，需修）：{type(exc).__name__}: {exc}")
        return None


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
