"""media.gate — MEDIA 白名单 + Rule 19 触发日志 + 记忆访问监测（S8 切片）。

源：__init__.py 原 L251-593（蓝图区间 2608-2950，行号漂移后按符号匹配定位），下文逐字节。
依赖方向：paths.rules → media.gate，本模块不 import 根（无环）。
可变状态：无模块级可变全局；`atexit.register(_cleanup_stale_flags)` 在导入期注册，
与搬移前根模块导入期注册等价（根加载时 import 本模块，注册时机不变）。
"""

import atexit
import json
import os
import re
import time
import time as _time

from .._platform_lock import lock_fd, unlock_fd
from ..paths.rules import _norm_path, _path_within, logger


def _append_rule19_events(violations, user_msg, session_id):
    """追加 Rule 19 触发事件到结构化 JSONL 日志。"""
    import json as _json
    from datetime import datetime, timezone, timedelta as _td
    try:
        log_path = os.path.expanduser("~/.hermes/state/rule19_events.jsonl")
        tz = timezone(_td(hours=8))
        ts = datetime.now(tz).isoformat()
        snippet = user_msg[:80].replace("\n", " ")

        with open(log_path, "a") as f:
            for v in violations:
                entry = _rule19_entry(_json, v, ts, snippet, session_id)
                f.write(entry + "\n")
    except Exception:
    # reason: 写媒体审核日志失败不抛：审核裁决已完成，日志属旁路证据
        pass


def _rule19_entry(_json, v, ts, snippet, session_id):
    """单条违规 → 一行 JSONL（字段与拆分前一致）。"""
    rule_id, category = _rule19_map(v)
    return _json.dumps({
        "date": ts, "source": "rule19",
        "rule_id": rule_id, "session_id": str(session_id),
        "category": category, "trigger_snippet": snippet,
        "violation": v[:200]
    }, ensure_ascii=False)


def _rule19_map(v):
    """违规文本前缀 → (规则号, 类别)；未知前缀仍记 UNKNOWN/logic。"""
    RULE_MAP = {
        "⚡TENTH": ("TENTH", "logic"), "⚡SK": ("SK", "boundary"), "⚡QR": ("QR", "boundary"),
        "⚡E": ("E", "boundary"),
        "⚡R0": ("R0", "boundary"), "⚡R17": ("R17", "logic"),
        "⚡B": ("B", "hidden_hypothesis"), "⚡A": ("A", "logic"),
        "⚡C": ("C", "logic"), "⚡F": ("F", "boundary"),
        "⚡G": ("G", "boundary"), "⚡I": ("I", "boundary"),
    }
    for prefix, (rid, cat) in RULE_MAP.items():
        if v.startswith(prefix):
            return rid, cat
    return "UNKNOWN", "logic"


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
    # reason: 仅记录日志，不改变后续流程（旁路降级）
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
    # reason: 仅记录日志，不改变后续流程（旁路降级）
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
            # 加锁走薄模块（Linux=flock / Windows=msvcrt），平台差异只在 _platform_lock.py 里。
            lock_fd(f.fileno())
            json.dump(rec, f, ensure_ascii=False)
            f.write("\n")
            unlock_fd(f.fileno())
    except Exception as _e:
    # reason: flock 解锁失败时 fd 随 with 关闭自动释放：显式解锁失败不等于锁泄漏（改为写降级留痕，不再静默）
        try:
            from .._degraded import degraded
            degraded("l0.flock_unlock", f"{type(_e).__name__}: {_e}")
        except Exception:
        # reason: 留痕模块自身不可用时只放弃留痕，不把锁问题升级成崩溃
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
    # reason: 写 memory flag 失败：flag 只用于跨轮记忆，缺失时下轮按「无记忆」重新判定（偏严）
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
    # reason: 读 mtime 失败按「flag 不新鲜」处理：返回 False，偏严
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
    # reason: 清理过期 flag 失败：纯清理，残留 flag 由下次调用再清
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
    "/etc",
    # 2026-12-25 修：HOME=/root（容器/CI 以 root 跑）时 ALLOW_ROOTS 全在 /root 下，
    # 静态 "/root" 拒绝根会把家目录允许根全部盖掉 → 全拒。当前用户自己的 $HOME 不算「别人的敏感家目录」；
    # ~/.ssh ~/.config 等仍逐条在 DENY_ROOTS 里。
    *([] if os.path.realpath(os.path.expanduser("~")) == "/root" else ["/root"]),
    "/proc", "/sys", "/dev", "/boot",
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


def _send_media_safe_path() -> str:
    """send-media-safe.sh 的本机安装路径。

    抽成函数是为了给夹具一个显式接缝：隔离 HOME（HOME=/tmp/isolated_home make test）下
    ~/.hermes/scripts/send-media-safe.sh 不存在，夹具可 monkeypatch 本函数指向桩脚本，
    不必把桩写进真实 HOME（写真实 HOME 会覆盖生产脚本）。生产路径不放行任何环境变量覆盖。
    """
    return os.path.expanduser("~/.hermes/scripts/send-media-safe.sh")


def _media_gate(response_text: str) -> list:
    """扫描响应中 MEDIA: 标签，验证文件存在性。纯 bash + 零 API 调用。"""
    # 2026-10-21 审查修（队列 5f3150d2）：先判「响应里有没有 MEDIA」再谈脚本可用性——
    #   脚本缺失不该让无关消息也背一条警告（当前顺序正确，用注释锁死）。
    if "MEDIA:" not in response_text:
        return []

    import subprocess

    SEND_MEDIA_SAFE = _send_media_safe_path()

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
        # reason: 仅记录日志，不改变后续流程（旁路降级）
            logger.warning("l0-safety-guard: MEDIA Gate 校验异常 %s: %s", type(e).__name__, e)
            warnings.append(f"⚡ MEDIA Gate：`{os.path.basename(path)}` 校验异常"
                            f"（{type(e).__name__}），本条 MEDIA 未校验")
            continue
        if result.returncode != 0:
            filename = os.path.basename(path)
            err = result.stderr.strip().split('\n')[-1] if result.stderr else "文件验证失败"
            warnings.append(f"⚡ MEDIA Gate：`{filename}` {err}")

    return warnings
