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

import requests
import yaml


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


def _append_rule19_events(violations, user_msg, session_id):
    """追加 Rule 19 触发事件到结构化 JSONL 日志。"""
    import json as _json
    from datetime import datetime, timezone, timedelta as _td
    try:
        log_path = os.path.expanduser("~/.hermes/state/rule19_events.jsonl")
        tz = timezone(_td(hours=8))
        ts = datetime.now(tz).isoformat()
        snippet = user_msg[:80].replace("\n", " ")

        RULE_MAP = {
            "⚡TENTH": ("TENTH", "logic"), "⚡SK": ("SK", "boundary"), "⚡QR": ("QR", "boundary"),
            "⚡E": ("E", "boundary"),
            "⚡R0": ("R0", "boundary"), "⚡R17": ("R17", "logic"),
            "⚡B": ("B", "hidden_hypothesis"), "⚡A": ("A", "logic"),
            "⚡C": ("C", "logic"), "⚡F": ("F", "boundary"),
            "⚡G": ("G", "boundary"), "⚡I": ("I", "boundary"),
        }

        with open(log_path, "a") as f:
            for v in violations:
                rule_id, category = "UNKNOWN", "logic"
                for prefix, (rid, cat) in RULE_MAP.items():
                    if v.startswith(prefix):
                        rule_id, category = rid, cat
                        break
                entry = _json.dumps({
                    "date": ts, "source": "rule19",
                    "rule_id": rule_id, "session_id": str(session_id),
                    "category": category, "trigger_snippet": snippet,
                    "violation": v[:200]
                }, ensure_ascii=False)
                f.write(entry + "\n")
    except Exception:
        pass


# ════════════════════════════════════════════
# P2-①: Memory Access Monitor
# ════════════════════════════════════════════

MEMORY_LOG = os.path.expanduser("~/.hermes/logs/memory_access.jsonl")

# ── 话题快照（2026-11-24 补：红灯日志无「当时涉及什么话题」，无法判断「该查没查」）──
# pre_llm_call 落盘当轮用户消息摘要 → post_tool_call / p08 写日志时回填 topic。
# 跨 hook IPC 与 _memory_flag_path 同款（文件、同名清洗规则、不哈希）。
MAX_TOPIC_CHARS = 40
_TOPIC_REDACT_WORDS = re.compile(
    r"(密码|口令|passw|token|api[_-]?key|secret|凭据|私钥|身份证|银行卡|信用卡|cvv|验证码|otp|"
    r"authorization|bearer)", re.I)
_TOPIC_REDACT_PATTERNS = re.compile(
    r"(sk-[A-Za-z0-9_\-]{8,}|gh[pousr]_[A-Za-z0-9]{8,}|AKIA[0-9A-Z]{12,}|"
    r"xox[bpas]-[A-Za-z0-9\-]{8,}|eyJ[A-Za-z0-9_\-]{10,}\.|[0-9a-fA-F]{32,}|\b\d{11}\b)")


def _topic_path(session_id) -> str:
    """话题快照路径（与 _memory_flag_path 同款清洗，防 session_id 带 ../ 越权写）。"""
    _s = re.sub(r'[^0-9A-Za-z_.-]', '_', str(session_id or ""))[:120]
    if _s in ("", ".", ".."):
        _s = "unknown"
    return f"/tmp/hermes_topic_{_s}"


def _sanitize_topic(msg) -> str:
    """用户消息 → 40 字话题；命中凭据/隐私特征则整体写 <redacted>（不截片段，防残留）。"""
    s = re.sub(r"\s+", " ", str(msg or "")).strip()
    if not s:
        return ""
    if _TOPIC_REDACT_WORDS.search(s) or _TOPIC_REDACT_PATTERNS.search(s):
        return "<redacted>"
    return s[:MAX_TOPIC_CHARS]


def _write_topic_snapshot(msg, session_id) -> None:
    """pre_llm_call 落盘话题快照（best-effort，失败不影响主链）；权限 0600。"""
    try:
        topic = _sanitize_topic(msg)
        if not topic:
            return
        p = _topic_path(session_id)
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, topic.encode("utf-8"))
        finally:
            os.close(fd)
    except Exception as _e:
        logger.debug("l0-safety-guard: 话题快照落盘失败: %s", _e)


def _read_topic_snapshot(session_id) -> str:
    """读当轮话题（<1800s 有效，防串到很久以前的会话）。缺文件/过期/读失败 → 空串（字段留空，不算通过）。"""
    out = ""
    try:
        p = _topic_path(session_id)
        if os.path.exists(p) and (time.time() - os.path.getmtime(p)) <= 1800:
            with open(p, encoding="utf-8") as f:
                out = f.read().strip()[:MAX_TOPIC_CHARS]
    except Exception as _e:  # pragma: no cover - 观测附加字段，缺失不影响主链
        logger.debug("l0-safety-guard: 话题快照读取失败: %s", _e)
    return out


def _record_memory_access(color: str, reason: str, session_id: str, extra: dict | None = None):
    """Append to memory_access.jsonl (shared file — also defined in p08_memory_access.py)

    2026-11-24 补：写入 topic（当轮话题摘要，脱敏后）+ 会话比例字段（extra）。
    老行没有这些键，消费者必须容忍缺字段。
    """
    try:
        os.makedirs(os.path.dirname(MEMORY_LOG), exist_ok=True)
        ts = time.strftime("%Y-%m-%d %H:%M:%S")
        rec = {
            "ts": ts, "session_id": str(session_id or ""),
            "color": color, "reason": reason,
            "topic": _read_topic_snapshot(session_id),
        }
        if extra:
            rec.update(extra)
        with open(MEMORY_LOG, "a") as f:
            fcntl.flock(f.fileno(), fcntl.LOCK_EX)
            json.dump(rec, f, ensure_ascii=False)
            f.write("\n")
            fcntl.flock(f.fileno(), fcntl.LOCK_UN)
    except Exception:
        pass


def _memory_flag_path(session_id) -> str:
    """跨 hook 标志文件名。2026-10-21 审查修（队列 2f0ecf53）：原实现把 session_id
    直接拼进 /tmp 路径 ⇒ 含 `../` 时写出 /tmp 之外（越权写/删）。只保留安全字符；
    正常 session_id（UUID/日期串）清洗后原样不变——p08_memory_access.py 依赖同名文件做
    IPC，故不能改成哈希。
    """
    _s = re.sub(r'[^0-9A-Za-z_.-]', '_', str(session_id or ""))[:120]
    if _s in ("", ".", ".."):
        _s = "unknown"
    return f"/tmp/hermes_mem_{_s}"


def _mark_memory_read(session_id: str):
    """Touch flag file with timestamp — memory(read) was called this turn.
    
    Cross-hook IPC design: l0-safety-guard writes flag → p08_memory_access reads+clears.
    Coupling: both hooks must agree on flag format, path, and freshness window (300s).
    If hook execution order changes, this IPC breaks silently."""
    try:
        with open(_memory_flag_path(session_id), "w") as f:
            f.write(str(_time.time()))
    except Exception:
        pass


def _was_memory_read(session_id: str) -> bool:
    """Check + clear flag file — returns True if memory was read this turn (flag <300s old)"""
    try:
        flag = _memory_flag_path(session_id)
        if os.path.exists(flag):
            mtime = os.path.getmtime(flag)
            os.remove(flag)
            return (_time.time() - mtime) < 300  # 5min freshness
    except Exception:
        pass
    return False


def _cleanup_stale_flags():
    """Remove stale memory access flag + counter files (>300s old) on session end."""
    import glob
    try:
        now = _time.time()
        for pattern in ["/tmp/hermes_mem_*", "/tmp/hermes_turn_*", "/tmp/hermes_rd_*"]:
            for f in glob.glob(pattern):
                if now - os.path.getmtime(f) > 300:
                    os.remove(f)
    except Exception:
        pass

atexit.register(_cleanup_stale_flags)


# 2026-11-23（DB-2214 C）：原实现把**整个家目录**列为允许根 ⇒ `MEDIA:~/.hermes/state.db`、
#   `MEDIA:~/.bashrc`、`MEDIA:~/.ssh/...` 默认可发，只靠 _MEDIA_DENY_ROOTS 黑名单兜（黑名单
#   永远追不上新出现的敏感文件）。改为「产出/下载类目录」白名单；黑名单保留作纵深防御。
#   家目录其余位置（尤其点目录）不显式落到下列目录即判不可发。
_MEDIA_ALLOW_ROOTS = (
    os.path.expanduser("~/hermes-media"),
    os.path.expanduser("~/hermes-local"),
    os.path.expanduser("~/kaah"),
    os.path.expanduser("~/Downloads"),
    os.path.expanduser("~/Documents"),
    os.path.expanduser("~/Desktop"),
    os.path.expanduser("~/Pictures"),
    "/tmp", "/var/tmp", "/mnt", "/media", "/run/media",
)
_MEDIA_DENY_ROOTS = (
    os.path.expanduser("~/.ssh"), os.path.expanduser("~/.gnupg"),
    os.path.expanduser("~/.hermes/credentials"),
    os.path.expanduser("~/.hermes/.llm_audit_key"),
    # DB-2044（2026-11-18）：与 send-media-safe.sh v3 的 DENY_SRC_ROOTS **同集**——
    #   插件层只出告警、脚本才是闸门；两边口径不一致时插件对 `~/.hermes/.env` 判「允许」，
    #   把判定全交给脚本，脚本缺失/被短路（DB-2048 同族）时即漏检。
    os.path.expanduser("~/.hermes/.env"),
    os.path.expanduser("~/.aws"), os.path.expanduser("~/.docker"),
    os.path.expanduser("~/.kube"),
    os.path.expanduser("~/.netrc"), os.path.expanduser("~/.npmrc"),
    os.path.expanduser("~/.pypirc"),
    os.path.expanduser("~/.config"),
    "/etc", "/root", "/proc", "/sys", "/dev", "/boot",
)

# DB-2044：脚本侧还按文件名拦私钥/凭据，插件侧补齐同集（公钥 .pub 除外）。
_MEDIA_SENSITIVE_NAME_RE = re.compile(
    r'(?:\.env|\.pem$|\.key$|\.p12$|\.pfx$|\.keystore$|\.jks$|\.kdbx$|'
    r'\.p8$|\.ppk$|\.ovpn$|\.asc$|^id_(?:rsa|dsa|ecdsa|ed25519)(?:$|\.))'
)


def _media_path_allowed(raw_path) -> bool:
    """MEDIA 源路径是否在允许目录内（realpath 判定，挡 ../ 与指向敏感文件的符号链接）。

    2026-10-21 审查修（队列 3e93f2dc）：MEDIA Gate 只验存在性，`MEDIA:../../etc/xxx.cnf`
    这类路径会被 send-media-safe.sh 复制到 hermes-media 并发送。这里先做源目录判定；
    send-media-safe.sh v3 同口径再加一道（插件只出告警，脚本才是真正的闸门）。
    """
    rp = _norm_path(raw_path)
    if not rp:
        return False
    for _d in _MEDIA_DENY_ROOTS:
        if _path_within(rp, _d):
            return False
    # DB-2044：按**文件名**拦凭据/私钥（~/.hermes/.env、id_rsa、*.pem…），公钥 .pub 放行。
    if _MEDIA_SENSITIVE_NAME_RE.search(os.path.basename(rp)) and not rp.endswith(".pub"):
        return False
    for _d in _MEDIA_ALLOW_ROOTS:
        if _path_within(rp, _d):
            return True
    return False


# DB-2043（2026-11-18）：原 `MEDIA:(\S+\.\w+)` 要求「无空白 + 点扩展名」⇒
#   ① `MEDIA:/etc/shadow`（无扩展名）**完全不匹配** = 敏感路径零告警；
#   ② `MEDIA:/a/my file.png`（含空格）整条不匹配或只截到 `/a/my` = 校验对象错位。
#   新判据不靠扩展名：MEDIA: 到行尾（遇下一条 MEDIA: 截断）→ 去尾部标点/引号 →
#   含空格时收敛到「最长且真实存在的前缀」。
_MEDIA_TAG_RE = re.compile(r'MEDIA:[ \t]*', re.IGNORECASE)
_MEDIA_TRAIL_STRIP = ' \t\r\n`"’”」』）)]}>,;:，。、'


def _resolve_media_candidate(cand: str) -> str:
    """含空格的候选：取「最长且真实存在」的空格前缀；都不存在就原样返回（交给存在性校验报红）。"""
    if " " in cand and not os.path.exists(os.path.expanduser(cand)):
        parts = cand.split()
        for k in range(len(parts) - 1, 0, -1):
            trial = " ".join(parts[:k])
            if os.path.exists(os.path.expanduser(trial)):
                return trial
    return cand


def _iter_media_paths(text: str):
    """逐个产出 MEDIA: 后面的路径（支持无扩展名 / 含空格 / 引号包裹）。"""
    text = text or ""
    for m in _MEDIA_TAG_RE.finditer(text):
        rest = text[m.end():].split("\n", 1)[0]
        nxt = _MEDIA_TAG_RE.search(rest)
        if nxt:                                  # 同一行多条 MEDIA：本条的路径到此为止
            rest = rest[:nxt.start()]
        cand = rest.strip().strip(_MEDIA_TRAIL_STRIP).strip()
        if not cand:
            continue
        if cand[0] in "\"'`":                     # 引号/反引号包裹：取引号内
            end = cand.find(cand[0], 1)
            if end > 0:
                cand = cand[1:end].strip()
        if not cand:
            continue
        # 纯文字说明（无 `/`、不存在、也无扩展名）不算路径——别把 "MEDIA: 见附件" 报成红。
        if ("/" not in cand and not os.path.exists(os.path.expanduser(cand))
                and not re.search(r'\.\w+$', cand)):
            continue
        yield _resolve_media_candidate(cand)


_MEDIA_CHECK_TIMEOUT = 5   # DB-2048：原 2s 在慢盘/大文件上过于苛刻，且超时静默


def _media_gate(response_text: str) -> list:
    """扫描响应中 MEDIA: 标签，验证文件存在性。纯 bash + 零 API 调用。"""
    # 2026-10-21 审查修（队列 5f3150d2）：先判「响应里有没有 MEDIA」再谈脚本可用性——
    #   脚本缺失不该让无关消息也背一条警告（当前顺序正确，用注释锁死）。
    if "MEDIA:" not in response_text:
        return []

    import subprocess

    SEND_MEDIA_SAFE = os.path.expanduser("~/.hermes/scripts/send-media-safe.sh")

    warnings = []
    # 2026-10-21 审查修（队列 f345e493）：脚本缺失/不可执行时原实现走 `except: continue`
    #   ⇒ 每个 MEDIA 都「闸门没跑」而报告零警告（fail-open 且不可见）。先探一次并出声。
    # 2026-11-23（DB-2214 C 组连带，独立审查 f34667b5a 邻案）：原实现探测失败**整段 return**
    #   ⇒ 连 _media_path_allowed（白名单/黑名单）也一起跳过，删掉 send-media-safe.sh 就能让
    #   `MEDIA:~/.ssh/...` 之类的路径只背一条「未校验」警告而绕过白名单。改为：
    #   白名单判定**恒执行**（与脚本可用性解耦），脚本缺失只降级「存在性校验」并逐条出声。
    _script_ok = os.path.isfile(SEND_MEDIA_SAFE) and os.access(SEND_MEDIA_SAFE, os.X_OK)
    if not _script_ok:
        logger.warning("l0-safety-guard: MEDIA Gate 脚本不可用（%s）⇒ 仅做白名单判定，未做存在性校验",
                       SEND_MEDIA_SAFE)
    seen = set()
    for path in _iter_media_paths(response_text):
        if path in seen:
            continue
        seen.add(path)
        if not _media_path_allowed(path):
            warnings.append(f"⚡ MEDIA Gate：`{path}` 不在允许目录（疑似路径穿越/敏感文件）")
            continue
        if not _script_ok:
            warnings.append(f"⚡ MEDIA Gate：校验脚本缺失（send-media-safe.sh），"
                            f"`{os.path.basename(path)}` 未做存在性校验")
            continue
        try:
            result = subprocess.run(
                [SEND_MEDIA_SAFE, path],
                capture_output=True, text=True, timeout=_MEDIA_CHECK_TIMEOUT
            )
        except subprocess.TimeoutExpired:
            # DB-2048（2026-11-18）：原 `except: continue` ⇒ 超时静默跳过该条 MEDIA（零告警）。
            logger.warning("l0-safety-guard: MEDIA Gate 校验超时（>%ss）: %s",
                           _MEDIA_CHECK_TIMEOUT, path)
            warnings.append(f"⚡ MEDIA Gate：`{os.path.basename(path)}` 校验超时"
                            f"（>{_MEDIA_CHECK_TIMEOUT}s，慢盘/大文件），本条 MEDIA 未校验")
            continue
        except Exception as e:                        # 出声，不再静默吞
            logger.warning("l0-safety-guard: MEDIA Gate 校验异常 %s: %s", type(e).__name__, e)
            warnings.append(f"⚡ MEDIA Gate：`{os.path.basename(path)}` 校验异常"
                            f"（{type(e).__name__}），本条 MEDIA 未校验")
            continue
        if result.returncode != 0:
            filename = os.path.basename(path)
            err = result.stderr.strip().split('\n')[-1] if result.stderr else "文件验证失败"
            warnings.append(f"⚡ MEDIA Gate：`{filename}` {err}")

    return warnings
