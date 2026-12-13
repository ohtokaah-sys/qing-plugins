#!/usr/bin/env python3
"""l0-safety-guard — L0 操作安全拦截插件

pre_tool_call 机械阻断以下规则，不依赖 LLM 自觉：
  §1  <HOST> 主生产主机 —— 笔记本（IP/主机名见 ~/.hermes/l0_hosts.yaml）2026-10-18 用户显式授权永久可连
      / 其他非 <HOST>、非笔记本主机仍禁
  §2  SSD-Only —— 禁止写 NAS 路径(三个例外：backup/S2 push/S1 pull)
  §2C 文件名安全 —— 禁止 emoji / Windows 保留字符 / 控制字符 / 尾空格点号 / 前导连字符
  §13 备份目录只读 —— 禁止写备份目录
  §14 凭据泄露防护 —— 扫描 write_file/patch 内容中的明文 api_key（#16）

基于 injection-guard 插件模板。返回 {"action": "block", "message": "..."} 即可阻断工具调用。

⚠️ 中断系统重构（2026-06-21）：实时认知模式扫描器（DS Pro×2→⚡标记）已接入 transform_llm_output hook。
详见 ADR_2026-06-21_中断系统重构.md
"""

import json
import logging
import os
import re
import shlex
import sqlite3
import sys
import time
import ast
import datetime
import fcntl
import atexit
import subprocess as _sp
import threading
import time as _time

try:
    import requests  # optional
except ImportError:  # pragma: no cover - 干净环境分支
    requests = None
try:
    import yaml  # optional: 零第三方依赖环境下由各调用点降级（patterns 走 fail-closed）
except ImportError:  # pragma: no cover - 干净环境分支
    yaml = None  # 下面用 shim 顶替


class _YamlAbsent:
    """无 PyYAML 时的替身：解析一律返回空 dict，并留一条降级痕迹（偏严：附加规则缺失）。

    A-新-1 要求「降级必须出声」：这里不抛、不静默成功，而是落 degraded 记录后返回空规则。
    """

    _logged = False

    @staticmethod
    def safe_load(*_a, **_k):
        if not _YamlAbsent._logged:
            _YamlAbsent._logged = True
            try:
                from .._degraded import degraded
                degraded("l0.yaml_absent", "PyYAML 不可用：附加规则按空处理（内置判据仍在）")
            except Exception:
                # reason: 留痕模块不可用时只放弃留痕，不改变按「无 PyYAML→空规则」的判定
                pass
        return {}


if yaml is None:
    yaml = _YamlAbsent()


# ── S1：主机/路径/NAS/备份判据已迁 paths/rules.py（源 L1-385）──
from .paths.rules import (
    logger,
    WRITE_TOOLS,
    MOVE_TOOLS,
    TERMINAL_TOOLS,
    CODE_TOOLS,
    _L0_HOSTS_FILE,
    _L0_HOST_KEYS,
    _load_l0_hosts,
    _L0_HOSTS,
    GEM12_IP,
    GEM12_HOST,
    NOTEBOOK_IP,
    NOTEBOOK_HOST,
    _load_extra_hosts,
    NOTEBOOK_HOSTS,
    AUDIT_URL_DEFAULT,
    LLM_SCAN_URL_DEFAULT,
    AUDIT_KEY_PATH,
    AUDIT_KEY_PATH_DEFAULT,
    _env_flag,
    _env_str,
    _audit_url,
    _scan_url,
    _audit_key_path,
    _credential_mode_warning,
    _read_audit_key,
    NOTEBOOK_ALLOWED,
    NOTEBOOK_ALLOW_SENTINEL,
    _notebook_channel_open,
    _SENTINEL_GUARD_MSG,
    SSH_ALLOW_HOSTS_FILE,
    SSH_ALLOW_HOSTS_BUILTIN,
    _host_allowed,
    EMOJI_RE,
    WIN_RESERVED,
    CONTROL_CHARS,
    TRAILING_SPACE_DOT,
    LEADING_HYPHEN,
    NAS_PREFIX,
    _NAS,
    _NAS_RE,
    _norm_path,
    _path_within,
    _BACKUP_PREFIXES,
    _is_nas_path,
    _is_backup_path,
    _NAS_WRITE_SIGNAL_RE,
    _ANY_NAS_REDIRECT_RE,
    _strip_non_nas_redirects,
)
# ── S2：NAS 只读判据 + VPN 自动连接 + §14 凭据扫描 + 子Agent落盘辅助 → paths/nas.py（源 L386-773 段）──
# 例外：入口 register(ctx) 按蓝图 §2「入口冻结」保留在根（钩子实现居 S3/S4），不随片移动。
from .paths.nas import (
    _PY_NAS_WRITE_RES,
    _CMD_PREFIXES,
    _TARGET_DIR_SHORT_RE,
    _squash_identifiers,
    _split_target_dir,
    _nas_read_only_source,
    _nas_write_in_shell,
    _nas_write_in_code,
    API_KEY_CONTENT_RE,
    CRED_NAME_RE,
    CRED_VALUE_RE,
    CRED_BEARER_RE,
    CRED_PLACEHOLDER_RE,
    API_KEY_FALSE_POSITIVE,
    _check_api_key_in_content,
    VPN_IDLE_TIMEOUT,
    VPN_FAIL_COOLDOWN,
    VPN_LEAK_TIMEOUT,
    NETWORK_TOOLS,
    _vpn_lock,
    _vpn_connect_inflight,
    _schedule_vpn_disconnect,
    _auto_connect_vpn,
    _kick_auto_connect_vpn,
    _cleanup_vpn,
    _DELEG_MAP,
    _L0_PATHS_FILE,
    _DEFAULT_OUTPUT_DIR,
    _load_subagent_output_dir,
    _OUTPUT_DIR,
    _DELEG_PREFIX,
)

# S2 可变全局（VPN 连接状态在 paths/nas.py 内重绑）——按模块对象动态读取，禁止 from 固化绑定
_S2_LIVE_STATE = {"_vpn_connected", "_vpn_we_connected", "_vpn_disconnect_timer", "_vpn_last_fail_time"}


def __getattr__(name):
    if name in _S2_LIVE_STATE:
        from .paths import nas as _nas_mod
        return getattr(_nas_mod, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")



def register(ctx):
    """注册 pre_tool_call + pre_llm_call + transform_llm_output + post_tool_call 钩子"""
    ctx.register_hook("pre_tool_call", _pre_tool_call)
    logger.info("gate-registered dir=l0-safety-guard")
    ctx.register_hook("pre_llm_call", _inject_quote_reminder)
    # ⚠️ transform_llm_output 由 output-orchestrator v3.5 统一编排（替代 7 个插件）
    # 不得在此重复注册——会导致 hook 冲突（first-win 或双倍调用）
    # ctx.register_hook("transform_llm_output", _transform_llm_output)
    ctx.register_hook("post_tool_call", _post_tool_call)
    logger.info("l0-safety-guard: registered 4 hooks")


# ── S3：NAS 闸门规则 / post_tool / 子Agent落盘 → checks/gate.py（源 L774-1125，逐字节）──
from .checks.gate import (  # noqa: F401
    _deleg_map_read,
    _deleg_map_write,
    _deleg_map_delete,
    _deleg_map_cleanup,
    _safe_slug,
    _write_output,
    _save_subagent_result_if_match,
    _inject_quote_reminder,
    _post_tool_call,
    NAS_GATE_RULES_PATH,
    _nas_gate_cache,
    _load_nas_gate_rules,
    _NAS_GATE_FALLBACK_RULES,
    _gate_payload_strings,
    _nas_gate_check,
)


# ── S4：pre_tool 判据步骤 → checks/pre_tool.py（源 L1126-1514，逐字节）──
from .checks.pre_tool import (  # noqa: F401
    GATE_NAME, _CONFIRM_CODE_RE, _SHELL_SEPS, _decide_block, _gate_lib,
    _pre_tool_call, _pre_tool_call_inner, _spec_host, _split_segments, _cmd_index,
    _ARGV_EXEC_CALLS, _is_argv_exec_call, _argv_from_node, _NET_COMMANDS,
    _REMOTE_LOGIN_COMMANDS, _DNS_COMMANDS, _CMD_PREFIX_VALUED, _DATA_COMMANDS, _IPV4_RE,
)



# ── S5：终端/代码远端目标解析 → shell/targets.py（源 L1515-1822，逐字节）──
from .shell.targets import (  # noqa: F401
    _code_argv_targets, _check_terminal_targets, _hostish, _proxy_targets,
    _ssh_option_targets, _remote_specs, _rsync_rsh_targets, _HOSTISH_RE,
    _PROXY_HOST_VALUED_OPTS, _PROXY_NOT_HOSTS, _PROXY_VALUED_OPTS,
    _SSH_HOST_VALUED_OPTS, _SSH_VALUED_OPTS,
)


# S6 → audit/model.py（逐字节搬移原 L1825-2170；根 re-export 保持既有引用面）
from .audit.model import (  # noqa: F401
    SCAN_TIMEOUT,
    LLM_CHAT_URL,
    LLM_KEY,
    LOG_PATH,
    TRIGGER_INDEX_PATH,
    TOPIC_TREE_PATH,
    _load_trigger_index,
    TRIGGER_INDEX,
    DOMAIN_DESCRIPTIONS,
    SCAN_PROMPT,
    RULES_REFERENCE,
    TAG_MAP,
    TOPIC_END_SIGNALS,
    _build_rule7_message,
    _get_session_state,
    _inject_session_context,
    _get_latest_user_message,
    _call_scan_model_flash,
    SKILL_ROUTING_SP,
    _skill_routing_prompt,
    V4_CONFIRM_PROMPT,
    _call_scan_model,
    _v4_prompt,
    _log_scan,
)


# S7 → output/post.py（逐字节搬移原 L2225-2605 + L2173-2223 合规序言；根 re-export 保持既有引用面）
from .output.post import (  # noqa: F401
    _compliance_re,
    _COMP_TIME_WORDS,
    _COMP_DATE_BLOCK,
    _COMP_TIMESTAMP,
    _COMP_KAAH_PATH,
    _COMP_TIME_LABELS,
    _COMP_FILE_RECEIVED,
    _COMP_OPTION_ASK,
    _COMP_CLAIM_N,
    _COMP_VERIFY_MARK,
    _COMP_CHINESE_NUM,
    _COMP_WORK_KEYWORDS,
    _L0_WORK_KW_FILE,
    _GENERIC_WORK_KEYWORDS,
    _load_work_keywords,
    _compliance_scan,
    _AUDIT_UNAVAILABLE,
    _AUDIT_UNAVAILABLE_TAG,
    _safe_exc_label,
    _HIGH_RISK_TOOLS,
    _HIGH_RISK_CMD_RE,
    _HIGH_RISK_CODE_RE,
    _WRITE_CONTENT_KEYS,
    _WRITE_LEAF_PATH_KEY,
    _write_payload_text,
    _is_high_risk_call,
    _call_audit_model,
    _transform_llm_output,
)

from .media.gate import (
    _append_rule19_events,
    MEMORY_LOG,
    MAX_TOPIC_CHARS,
    _TOPIC_REDACT_WORDS,
    _TOPIC_REDACT_PATTERNS,
    _topic_path,
    _sanitize_topic,
    _write_topic_snapshot,
    _read_topic_snapshot,
    _record_memory_access,
    _memory_flag_path,
    _mark_memory_read,
    _was_memory_read,
    _cleanup_stale_flags,
    _MEDIA_ALLOW_ROOTS,
    _MEDIA_DENY_ROOTS,
    _MEDIA_SENSITIVE_NAME_RE,
    _media_path_allowed,
    _MEDIA_TAG_RE,
    _MEDIA_TRAIL_STRIP,
    _resolve_media_candidate,
    _iter_media_paths,
    _MEDIA_CHECK_TIMEOUT,
    _media_gate,
)
