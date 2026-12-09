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

logger = logging.getLogger(__name__)

# 2026-10-21：max_tokens 策略（负责人定）—— <100000 一律不传（走 provider 默认）；≥100000 保留；
# 确需显式上限时才调 scripts/lib/model_limits.py 的 with_max_tokens（按模型查表，禁写死数字）。
# 本调用是短输出（违规 JSON），按策略不设上限。

# ── 工具分类 ──
WRITE_TOOLS = {
    "write_file": "path",
    "patch": "path",
    "mcp_workspace_rw_write_file": "path",
    "mcp_hermes_backup_rw_write_file": "path",
    "mcp_workspace_rw_edit_file": "path",
    "mcp_hermes_backup_rw_edit_file": "path",
    "mcp_workspace_rw_create_directory": "path",
    "mcp_hermes_backup_rw_create_directory": "path",
}

# move_file 的参数名不同（source + destination），需要特殊处理
MOVE_TOOLS = {
    "mcp_workspace_rw_move_file": ("source", "destination"),
    "mcp_hermes_backup_rw_move_file": ("source", "destination"),
}

TERMINAL_TOOLS = {"terminal"}

# 2026-10-16 加固：execute_code 里可跑 subprocess，但本钩子原来只扫 terminal
# ⇒ P0 三条（NAS 写 / 外联笔记本 / SSH 出网）可在 code 里绕开。这不是「通道」
# 而是盲区 —— 现按与 terminal 相同的 token 扫描覆盖。
#
# 2026-10-22 E15 补充（覆盖边界，必读）：execute_code 的 argv 主机白名单只覆盖
#   「静态列表字面量」和「一跳变量赋值」。运行时拼出来的 argv（f-string / 函数返回 /
#   外部读入）不受静态判据约束 —— 这类只能靠运行时钩子，或要求调用方用字符串形式写命令。
#   实现见 _code_argv_targets()；字符串形式的命令仍走 _check_terminal_targets 原路径。
CODE_TOOLS = {"execute_code"}

# ── 主机标识从配置读取（2026-10-21，审查 key=1df5522a9ce59832）──
# plugins/** 是运行中的执法者本体，不适用「非发布面」豁免，主机名/IP 字面量不留在代码里。
# 授权依据仍以注释形式保留在本文件（治理溯源），只是「值」外移到 ~/.hermes/l0_hosts.yaml。
_L0_HOSTS_FILE = os.path.expanduser("~/.hermes/l0_hosts.yaml")
_L0_HOST_KEYS = ("host-a_ip", "host-a_host", "notebook_ip", "notebook_host")


def _load_l0_hosts() -> dict:
    """读主机标识。读不到/缺字段 → 该值留空并高声报错（fail-closed：宁可拦光，不放行未知主机）。"""
    empty = {k: "" for k in _L0_HOST_KEYS}
    try:
        with open(_L0_HOSTS_FILE, "r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
    except FileNotFoundError:
        logger.error("l0-safety-guard: 找不到 %s → 无主机被放行（fail-closed）", _L0_HOSTS_FILE)
        return empty
    except Exception as exc:  # noqa: BLE001
        logger.error("l0-safety-guard: 读取 %s 失败(%s) → 无主机被放行（fail-closed）", _L0_HOSTS_FILE, exc)
        return empty
    if not isinstance(data, dict):
        # 2026-10-21 审查修（队列 f1af1284）：原式 `yaml.safe_load(fh) or {}` 只挡住空文件——
        #   l0_hosts.yaml 写成 list/字符串/标量（YAML 合法）时 data 非 dict，下行 data.get 抛
        #   AttributeError，且该语句在 try 块**外** ⇒ 冒泡到模块 import ⇒ 整个插件加载失败，
        #   L0 拦截（NAS/主机/凭据）全部消失（fail-open）。按「无主机」处理即 fail-closed。
        logger.error("l0-safety-guard: %s 顶层不是 mapping（%s） → 无主机被放行（fail-closed）",
                     _L0_HOSTS_FILE, type(data).__name__)
        return empty
    out = {k: str(data.get(k, "") or "") for k in _L0_HOST_KEYS}
    missing = [k for k, v in out.items() if not v]
    if missing:
        logger.error("l0-safety-guard: %s 缺少字段 %s → 对应主机按未知处理（fail-closed）",
                     _L0_HOSTS_FILE, missing)
    return out


_L0_HOSTS = _load_l0_hosts()
GEM12_IP = _L0_HOSTS["host-a_ip"]
GEM12_HOST = _L0_HOSTS["host-a_host"]
NOTEBOOK_IP = _L0_HOSTS["notebook_ip"]
NOTEBOOK_HOST = _L0_HOSTS["notebook_host"]


def _load_extra_hosts() -> set:
    """额外受管主机（多主机）。fail-closed：读不到就是空集，不影响既有拦截。"""
    try:
        with open(_L0_HOSTS_FILE, "r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
    except Exception:  # noqa: BLE001
        return set()
    if not isinstance(data, dict):
        return set()
    raw = data.get("extra_hosts") or []
    if isinstance(raw, str):
        raw = [raw]
    out = set()
    for item in raw:
        s = str(item or "").strip().lower()
        if s:
            out.add(s)
    return out


# 2026-11-13 用户授权：新增两台受管笔记本（示例地址 192.0.2.10、192.0.2.11）。
# 语义与 notebook 相同：允许 SSH/scp/ping/execute_code 指向它们；仍受 NOTEBOOK_ALLOWED 总闸约束。
NOTEBOOK_HOSTS = {v for v in (NOTEBOOK_IP, NOTEBOOK_HOST) if v} | _load_extra_hosts()

# ── 环境开关 / 端点与凭据落点（DB-2214 F 组，2026-11-23）──────────────────────
# 原实现把两个审计端点 URL 写死在函数体、key 落点写死在函数里 ⇒ 换端点/回环自测都必须改代码。
# 现集中为常量 + env 覆盖入口；**默认值与旧硬编码逐字相同**，故生产行为不变。
AUDIT_URL_DEFAULT = "https://llm.example.com/v1/chat/completions"
LLM_SCAN_URL_DEFAULT = "https://llm.example.com/v1/chat/completions"
AUDIT_KEY_PATH = "~/.hermes/.llm_audit_key"   # 保留 ~ 形式：逐次展开，与旧实现同语义（HOME 敏感）
AUDIT_KEY_PATH_DEFAULT = AUDIT_KEY_PATH


def _env_flag(name: str, default: bool) -> bool:
    """布尔环境开关：缺省/空串回默认值；0/false/no/off 视为关。"""
    raw = (os.environ.get(name) or "").strip().lower()
    if not raw:
        return default
    return raw not in ("0", "false", "no", "off")


def _env_str(name: str, default: str) -> str:
    return (os.environ.get(name) or "").strip() or default


def _audit_url() -> str:
    """二审模型端点：默认=旧硬编码；env L0_auditmodel_AUDIT_URL 可覆盖（回环自测/切内网）。"""
    return _env_str("L0_auditmodel_AUDIT_URL", AUDIT_URL_DEFAULT)


def _scan_url() -> str:
    """通用文本模型 扫描端点：默认=旧硬编码；env L0_llm_SCAN_URL 可覆盖。"""
    return _env_str("L0_llm_SCAN_URL", LLM_SCAN_URL_DEFAULT)


def _audit_key_path() -> str:
    """二审模型 key 落点：默认=旧路径（**不迁移文件**）；env L0_auditmodel_AUDIT_KEY_FILE 可覆盖。

    注意：`~` 在**调用时**展开（不在 import 时），与旧实现逐次 expanduser 的语义保持一致。
    """
    return os.path.expanduser(_env_str("L0_auditmodel_AUDIT_KEY_FILE", AUDIT_KEY_PATH_DEFAULT))


def _credential_mode_warning(path: str):
    """凭据文件权限过宽（组/他人可读）时返回告警文案，否则 None。

    只 stat、不改文件：凭据落点与内容不动（迁移属「必问」事项，本卡未做）。
    """
    try:
        mode = os.stat(path).st_mode & 0o777
    except OSError:
        return None
    if mode & 0o077:
        return ("凭据文件权限过宽：%s 是 %03o（应为 600）——同机其他用户可读，请人工 chmod 600。"
                % (path, mode))
    return None


def _read_audit_key() -> str:
    """读一审 key（落点走 _audit_key_path）；权限过宽时出声但不阻断。"""
    p = _audit_key_path()
    with open(p) as fh:
        key = fh.read().strip()
    if not key:
        # 独立审查（2026-11-23）：空 key 会让一审发一个注定 401 的请求，白走一次往返；
        #   直接抛出让上层走「一审不可用」通道（可观测）。文案不含路径，避免进 tag 泄露落点。
        raise ValueError("一审 key 文件为空")
    warn = _credential_mode_warning(p)
    if warn:
        logger.warning("l0-safety-guard: %s", warn)
    return key

# ── 2026-10-18 用户显式授权「永久解开」（授权依据见 MEMORY/治理文档）──
# 笔记本升格为受管主机：允许 SSH / scp / ping / execute_code 指向它。
# 起因：外部协作方的 Windows 客户端只能在 Windows 上构建，<HOST> 无法跨平台打包；
#       远程操作笔记本由「按次授权」改为「永久授权」。
# 保留 NOTEBOOK_ALLOW_SENTINEL：仍是人工介入点，用于将来如需再次收紧时切回按次模式。
# 2026-11-23（DB-2214 B1）：原为写死常量 True，任何收紧都得改代码 ⇒ 通道开关形同虚设。
#   **默认值语义不变**（2026-10-18 永久授权仍有效），只是多一个不用改代码就能收紧的入口
#   （L0_NOTEBOOK_ALLOWED=0）。改默认值本身属「必问」事项，本卡未动。
NOTEBOOK_ALLOWED = _env_flag("L0_NOTEBOOK_ALLOWED", True)
logger.info("l0-safety-guard: 笔记本通道总闸 NOTEBOOK_ALLOWED=%s（env L0_NOTEBOOK_ALLOWED，缺省 True）",
            NOTEBOOK_ALLOWED)

# ── §1 笔记本按需通道（2026-10-14 用户显式授权）──
# 设计：默认仍然全拦；仅当哨兵文件存在时放行笔记本。
#   touch ~/.hermes/state/notebook-channel-allow  -> 放行
#   rm    ~/.hermes/state/notebook-channel-allow  -> 立即恢复全拦
# 与 NAS 闸门（~/.hermes/.skip_nas_copy）同构，保留「强制让人介入的点」。
NOTEBOOK_ALLOW_SENTINEL = os.path.expanduser("~/.hermes/state/notebook-channel-allow")


def _notebook_channel_open():
    """哨兵文件存在 = 笔记本按需通道打开；否则维持全拦。"""
    return os.path.exists(NOTEBOOK_ALLOW_SENTINEL)


# 2026-10-16 加固（L3）：哨兵是「人工介入点」，不能由被管对象自己按下去。
_SENTINEL_GUARD_MSG = (
    "🚫 §1 笔记本通道哨兵只能由人工打开：Agent 不得自行创建/写入/删除 "
    "~/.hermes/state/notebook-channel-allow（被管对象自授权 = 门形同虚设）。"
    "确需 UAT 通道时，请人工在 host-a 上执行："
    "touch ~/.hermes/state/notebook-channel-allow"
)

# ── §1 SSH 目标白名单（2026-10-16 加固，审查发现 S18）──
# 原实现只拦「字面 IPv4 非 <HOST>」与笔记本常量，域名/主机名静默放行
# （ssh user@evil.example.com）→ 白名单 fail-open。现只对 ssh/scp/sftp 的
# **目标主机**做白名单约束（curl/wget 等抓取类不受限，本就该连外网）。
SSH_ALLOW_HOSTS_FILE = os.path.expanduser("~/.hermes/state/ssh-allow-hosts")
# 2026-10-21 审查修（队列 a0cc2753/fb8b509d）：内置白名单不写主机名——
#   <HOST> 的值由 _L0_HOSTS（GEM12_HOST）提供、_host_allowed 已单独放行。
#   在执法者本体里再写一份字面量既重复，也留下内网主机标识。
SSH_ALLOW_HOSTS_BUILTIN = {"localhost", "127.0.0.1", "github.com"}


def _host_allowed(host: str) -> bool:
    """ssh/scp/sftp 目标主机是否在白名单（内置 + ~/.hermes/state/ssh-allow-hosts）。"""
    h = (host or "").strip().lower().strip("[]")
    if not h:
        # 2026-11-20（t_1e7acdbb/N1）：空主机不再 fail-open ——「解析失败」不等于「无需检查」，
        #   空主机=命令畸形 ⇒ 拦。旧写法 `if not h or h.startswith("-"): return True` 是 N1 病根。
        return False
    if h.startswith("-"):
        # 2026-11-23（DB-2214 A1）：原 `return True` 把「目标解析出 -oProxyCommand=…」当成
        #   无需检查（连字符 ⇒ 放行）⇒ 白名单可绕过。合法目标主机不可能以连字符开头，
        #   一律 fail-closed。
        return False
    if h in SSH_ALLOW_HOSTS_BUILTIN or h in (GEM12_IP, GEM12_HOST):
        return True
    if NOTEBOOK_ALLOWED and h in NOTEBOOK_HOSTS:
        return True   # 2026-10-18 永久授权：笔记本可作为 ssh/scp/sftp 目标
    try:
        with open(SSH_ALLOW_HOSTS_FILE, encoding="utf-8") as f:
            for line in f:
                pat = line.strip().lower()
                if not pat or pat.startswith("#"):
                    continue
                if pat.startswith("*."):
                    if h.endswith(pat[1:]):
                        return True
                elif pat == h:
                    return True
    except OSError:
        pass
    return False

# ── §2C 文件名规则 ──
# Emoji (4-byte UTF-8) — NAS SMB 静默失败
EMOJI_RE = re.compile(r'[\U0001F300-\U0001F9FF\u2600-\u27BF\u2B50\u2702-\u27B0\u24C2\U0001F251\u200D\uFE0F\u20E3]')
# Windows 保留字符
WIN_RESERVED = re.compile(r'[\\/:*?"<>|]')
# 控制字符（非打印）
CONTROL_CHARS = re.compile(r'[\x00-\x1F\x7F]')
# 尾空格/点号
TRAILING_SPACE_DOT = re.compile(r'[ .]$')
# 前导连字符
LEADING_HYPHEN = re.compile(r'^-')

# ── §2 SSD 检查 ──
NAS_PREFIX = os.environ.get("NAS_ROOT", "/mnt/nas/")   # 示例值，按需改
_NAS = NAS_PREFIX.rstrip("/") or _NAS
_NAS_RE = re.escape(_NAS)


# ── 路径归一化判定（2026-10-21 审查修 队列 b5b6d9c8/3eb44b2e/4fb4805d）──
# 原来对原始字符串 startswith：`/tmp/..NAS_ROOT/x` 与指向备份的符号链接都看不见；
# 反过来 `~/.hermes/backup-old/x` 又被 `~/.hermes/backup` 前缀误伤。
def _norm_path(p) -> str:
    """expanduser + realpath（消 `..`、解符号链接）。空/非法 → ""。"""
    if not isinstance(p, str) or not p.strip():
        return ""
    try:
        return os.path.realpath(os.path.expanduser(p))
    except (OSError, RuntimeError, ValueError):
        return ""


def _path_within(path, prefix) -> bool:
    """归一化后 path 是否落在 prefix 内——带目录边界（backup-old 不算 backup）。"""
    _np, _pf = _norm_path(path), _norm_path(prefix)
    if not _np or not _pf:
        return False
    _pf = _pf.rstrip(os.sep)
    return _np == _pf or _np.startswith(_pf + os.sep)


_BACKUP_PREFIXES = (os.path.expanduser("~/.hermes/backup"),
                    os.path.expanduser("~/kaah-local-backup"))


def _is_nas_path(p) -> bool:
    """字面或归一化后指向 NAS（两条都查：realpath 对不存在的路径同样会归一化）。"""
    if not isinstance(p, str) or not p:
        return False
    return p.startswith(NAS_PREFIX) or _path_within(p, NAS_PREFIX.rstrip("/"))


def _is_backup_path(p, include_ancestor=False) -> bool:
    """p 在备份目录内；include_ancestor 时「p 是备份的祖先目录」也算（移走它会连带移走备份）。"""
    if not isinstance(p, str) or not p:
        return False
    for _b in _BACKUP_PREFIXES:
        if _path_within(p, _b):
            return True
        if include_ancestor and _path_within(_b, p):
            return True
    return False


# ── NAS 写信号（terminal/execute_code 侧，2026-10-21 审查修 队列 4e3a4c53）──
# §2 原来只覆盖 WRITE_TOOLS 的 path 参数：`echo x > NAS_ROOT/f`、代码里 open(...,'w')
# 完全不拦。这里按「同一段/同一调用里同时出现 NAS 路径与写信号」判定，纯读放行。
_NAS_WRITE_SIGNAL_RE = re.compile(
    r'(?:^|[\s;|&(])(?:cp|mv|rm|rmdir|mkdir|touch|dd|truncate|chmod|chown|ln|install|tee|'
    r'sync|rsync|cpio|tar|zip|unzip)\s'
    r'|>>?'
    r'|restic\s+(?:copy|backup|prune|forget|init|key|migrate|rewrite|tag|unlock|mount)'
)
# ── DB-2047（2026-11-18）:fd 重定向不是「写 NAS」信号 ──
# `cat NAS_ROOT/x 2>/dev/null` / `grep -r x NAS_ROOT 2>&1 | head` 都是只读，但
# `_NAS_WRITE_SIGNAL_RE` 的 `>>?` 会命中 `2>`/`2>>` 的尖括号 ⇒ 读命令被误拦（假红）。
# 判据前先把「目标不在 NAS」的重定向剔掉；只剔这两类：
#   `2>/dev/null` `1>/dev/null` `2>&1` `2>>/tmp/log` —— 写的是 fd 或非 NAS 文件 ⇒ 剔除
# 保留（照旧当写信号，宁可误拦别漏）：
#   · 目标在 NAS（`2>NAS_ROOT/log` 会把 stderr 灌进 NAS 文件）⇒ 真写
#   · `>` 后没有目标 / 目标是 `$VAR`、以引号开头 / 以 `=` 开头（`>=` 比较）⇒ 判不了方向
# `> NAS_ROOT/f`、`>> NAS_ROOT/f` 目标在 NAS ⇒ 永不剔除，反例仍红。
_ANY_NAS_REDIRECT_RE = re.compile(r'(\d*)(>>?)([ \t]*)(&-|&\d+|[^\s;&|()<>=]+)?')


def _strip_non_nas_redirects(text) -> str:
    """剔除「目标不是 NAS」的重定向，避免 `2>/dev/null` 被当成写 NAS 的信号（DB-2047）。"""
    def _repl(m):
        target = m.group(4)
        if not target:                              # `cat x >` 残缺 ⇒ 保守，保留
            return m.group(0)
        if _NAS in target:                    # 目标是 NAS ⇒ 真写
            return m.group(0)
        if target.startswith("/"):                  # 绝对目标：符号链接可能落回 NAS
            try:
                if _NAS in os.path.realpath(target):
                    return m.group(0)
            except (OSError, ValueError):
                return m.group(0)
        if "$" in target or target[0] in "=\"'":    # 判不了方向 ⇒ 保守，保留
            return m.group(0)
        return " "
    return _ANY_NAS_REDIRECT_RE.sub(_repl, text)


_PY_NAS_WRITE_RES = (
    re.compile(r'open\(\s*[^)]*?[\'\"][^\'\"]*' + _NAS_RE + r'[^\'\"]*[\'\"]\s*,\s*'
               r'(?:mode\s*=\s*)?[\'\"][wax]'),
    re.compile(r'Path\(\s*[\'\"][^\'\"]*' + _NAS_RE + r'[^\'\"]*[\'\"]\s*\)\s*\.\s*'
               r'(?:write_text|write_bytes|mkdir|touch|unlink|rename|replace)'),
    re.compile(r'os\.(?:remove|unlink|makedirs|mkdir|rename|replace|removedirs|rmdir)\(\s*'
               r'[\'\"][^\'\"]*' + _NAS_RE + r''),
    re.compile(r'shutil\.(?:rmtree|move)\(\s*[\'\"][^\'\"]*' + _NAS_RE + r''),
    re.compile(r'shutil\.copy\w*\([^)]*,\s*[\'\"][^\'\"]*' + _NAS_RE + r''),
)


def _squash_identifiers(text) -> str:
    """去掉引号/分隔符/空白并小写——让 "notebook-" + "channel-allow" 这类拼接现形。"""
    return re.sub(r'[^0-9a-z]', '', (text or "").lower())


_TARGET_DIR_SHORT_RE = re.compile(r"-[A-Za-z]+t[A-Za-z]*$")


def _split_target_dir(args):
    """抽出 `-t DIR` / `-tDIR` / `--target-directory[=]DIR` 里的目的地目录。

    DB-2050（2026-11-18）：cp/install/ln 的 `-t` 是**带参**选项；原实现按
    「不以 - 开头」筛操作数，把 `-t` 丢掉、把它的值留成 operands[0]，方向判反。
    ⚠️ rsync 的 `-t` 是 preserve-times（无参）——**不能**套本函数。
    返回 (dirs, 其余参数)；解析不出时 dirs 为空，调用方回落到原判据。
    """
    dirs, rest = [], []
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-t", "--target-directory"):
            if i + 1 < len(args):
                dirs.append(args[i + 1])
            i += 2
            continue
        if a.startswith("--target-directory="):
            dirs.append(a.split("=", 1)[1])
            i += 1
            continue
        if a.startswith("-t") and len(a) > 2:            # 贴合写法：-tNAS_ROOT/dest
            dirs.append(a[2:])
            i += 1
            continue
        if len(a) > 2 and _TARGET_DIR_SHORT_RE.match(a):  # 组合短选项：-vt DIR（t 在末位取参）
            if i + 1 < len(args):
                dirs.append(args[i + 1])
            i += 2
            continue
        rest.append(a)
        i += 1
    return dirs, rest


def _nas_read_only_source(seg) -> bool:
    """cp/rsync/install/dd/tar/ln 的「NAS 仅作源 / 只在本地建链接」形态 ⇒ 读，不是写。

    2026-10-21 审查修配套：§2 是 SSD-Only（禁写 NAS），**从 NAS 拷回 SSD 是恢复通道**，
    不能因为出现 NAS_ROOT 就一律拦。这里只对能判方向的命令放行：
      cp/install：-t DIR 时 DIR 是目的地；否则第一个操作数是 NAS、其余都不是 ⇒ 读
      rsync：同上但 `-t` 是 preserve-times（无参），不解析 -t
      ln：新建的链接落在哪——-t DIR 看 DIR，否则看最后一个操作数；落点非 NAS ⇒ 不写 NAS
      dd：NAS 只在 if= ⇒ 读；of= 指向 NAS ⇒ 写
      tar：-C 目录不在 NAS ⇒ 读（解包到 SSD）；无 -C ⇒ 判不了方向，按写处理（保守）
    """
    try:
        toks = shlex.split(seg)
    except ValueError:
        return False
    if not toks:
        return False
    i = 0
    while i < len(toks) and os.path.basename(toks[i]) in _CMD_PREFIXES:
        i += 1
        while i < len(toks) and toks[i].startswith("-"):
            i += 1
    if i >= len(toks):
        return False
    cmd = os.path.basename(toks[i])
    args = toks[i + 1:]
    if cmd in ("cp", "install"):
        # DB-2050（2026-11-18）：`cp -t DIR src` / `--target-directory=DIR` 的**目的地是 DIR**，
        # 不是「第一个操作数」。原实现把 `-t` 本身过滤掉、把它的值留成 operands[0]，
        # 于是 `cp -t NAS_ROOT/dest src` 被判「从 NAS 读」放行——实际是往 NAS 写。
        tdirs, rest = _split_target_dir(args)
        if tdirs:
            return not any(_NAS in t for t in tdirs)
        operands = [a for a in rest if not a.startswith("-")]
        return (len(operands) >= 2 and _NAS in operands[0]
                and not any(_NAS in a for a in operands[1:]))
    if cmd == "rsync":
        # rsync 的 `-t` 是 preserve-times（无参），**不能**套 _split_target_dir。
        # 2026-11-18 附带发现（与 DB-2050 同族，改前就存在）：_NAS_WRITE_SIGNAL_RE 只列了
        # `sync`、没有 `rsync` ⇒ `rsync -a /local/ /mnt/nas/dir/` **从来没被拦过**（漏拦）。
        # 信号集已补 `rsync`；dry-run 不写盘 ⇒ 直接判读，避免新增假红。
        if "--dry-run" in args or "-n" in args:
            return True
        operands = [a for a in args if not a.startswith("-")]
        return (len(operands) >= 2 and _NAS in operands[0]
                and not any(_NAS in a for a in operands[1:]))
    if cmd == "ln":
        # DB-2091（2026-11-18）：`ln -s <NAS 目标> <本地落点>` 只在本地建链接，**不写 NAS**；
        # 原实现见 `ln` 一律判写（误拦）。判据改为「新建的链接落在哪」：
        # 有 -t DIR 看 DIR，否则看最后一个操作数（ln 的落点）。
        tdirs, rest = _split_target_dir(args)
        if tdirs:
            return not any(_NAS in t for t in tdirs)
        operands = [a for a in rest if not a.startswith("-")]
        if len(operands) >= 2:
            return _NAS not in operands[-1]
        return False
    if cmd == "dd":
        src_nas = any(a.startswith("if=") and _NAS in a for a in args)
        dst_nas = any(a.startswith("of=") and _NAS in a for a in args)
        return src_nas and not dst_nas
    if cmd == "tar":
        cdirs = [args[k + 1] for k, a in enumerate(args[:-1]) if a == "-C"]
        return bool(cdirs) and not any(_NAS in c for c in cdirs)
    return False


def _nas_write_in_shell(text) -> bool:
    """命令文本里「同一段」既有 NAS 路径又有写信号，且不是「只读源」形态 ⇒ NAS 写。

    DB-2047(2026-11-18)：判据前先剔掉目标不在 NAS 的重定向（`2>/dev/null`、`2>&1`），
    否则 `cat/less/grep ... 2>/dev/null` 这类纯读命令会被 `>>?` 误判成写。
    """
    if not isinstance(text, str) or _NAS not in text:
        return False
    text = _strip_non_nas_redirects(text)
    if _NAS not in text:
        return False
    for _seg in re.split(r'(?:&&|\|\||;|\n|\||&)', text):
        if _NAS not in _seg:
            continue
        if not _NAS_WRITE_SIGNAL_RE.search(_seg):
            continue
        if _nas_read_only_source(_seg):
            continue
        return True
    return False


def _nas_write_in_code(code) -> bool:
    """execute_code 的 Python 写法：写打开 / Path.write_* / os 删除重命名 / shutil 目标在 NAS。"""
    if not isinstance(code, str) or _NAS not in code:
        return False
    return any(_r.search(code) for _r in _PY_NAS_WRITE_RES)

# ── §14 API Key 内容扫描（#16, 第十人审计修复）──
API_KEY_CONTENT_RE = re.compile(
    r'["\']?api_key["\']?\s*[:=]\s*["\']?[a-zA-Z0-9_-]{20,}',
    re.IGNORECASE,
)
# 缺口#4（2026-11-26）：§14 旧版只认 `api_key` 字面量 + 20 字符，实测漏 `OPENAI_TOKEN=`/`password=`/`Bearer` 三种形态。
CRED_NAME_RE = r'(?:api[_-]?key|apikey|access[_-]?key|secret[_-]?key|client[_-]?secret|secret|password|passwd|pass|token|openai[_-]?token|llm[_-]?api[_-]?key)'
CRED_VALUE_RE = re.compile(
    r'(?:["\']?%s["\']?\s*[:=]\s*["\']?)([A-Za-z0-9_\-\.]{12,})' % CRED_NAME_RE,
    re.IGNORECASE,
)
CRED_BEARER_RE = re.compile(r'Authorization\s*[:=]\s*Bearer\s+([A-Za-z0-9_\-\.]{16,})', re.IGNORECASE)
CRED_PLACEHOLDER_RE = re.compile(
    r'^(?:\$\{|\$|<|\.\.\.|your[_-]?|xxx|changeme|placeholder|example|redacted|\*{3,})',
    re.IGNORECASE,
)
API_KEY_FALSE_POSITIVE = re.compile(
    r'^\s*["\']?\s*["\']?\s*$|\$\w+',
    re.IGNORECASE,
)


def _check_api_key_in_content(content: str) -> dict | None:
    """§14: 扫描待写入内容中的疑似明文 API Key（#16）"""
    if not content or not isinstance(content, str):
        return None
    matches = API_KEY_CONTENT_RE.findall(content)
    real_leaks = [m for m in matches if not API_KEY_FALSE_POSITIVE.search(m)]
    # 缺口#4 扩面：通用凭据名 + 12 字符值 / Bearer token（排除占位符与 $VAR）
    for m in CRED_VALUE_RE.findall(content) + CRED_BEARER_RE.findall(content):
        if CRED_PLACEHOLDER_RE.match(m or ""):
            continue
        if API_KEY_FALSE_POSITIVE.search(m or ""):
            continue
        real_leaks.append(m)
    if not real_leaks:
        return None
    return {
        "action": "block",
        "message": (
            "🚫 §14 凭据泄露防护: 待写入内容疑似含明文 api_key（20+ 字符）。"
            "请将密钥写入环境变量或凭据库，改为引用方式。"
        ),
    }


# ── VPN 按需连接 ──
# 设计：搜索时后台触发 VPN 连接，30s 无新搜索自动断。
# 连接不再阻塞 pre_tool_call：钩子只负责「踢一下」；连接状态由后台 worker 更新，
# 后续搜索走 "already running" 分支。首个请求可能早于 VPN 就绪，由搜索后端自行报错，
# 但绝不会拖垮整个钩子/会话（2026-10-22 修复 agent 假死）。
# NETWORK_TOOLS 列表需随新搜索后端同步更新（当前：web_search / web_extract / browser_navigate）。
# 2026-11-24: 原此处的 `import threading, subprocess as _sp, atexit, time as _time` 已上移到文件头部 import 区（消 E401/E402）
_vpn_lock = threading.Lock()
_vpn_connected = False
_vpn_we_connected = False
_vpn_disconnect_timer = None
_vpn_last_fail_time = 0
VPN_IDLE_TIMEOUT = 30
VPN_FAIL_COOLDOWN = 60  # 连不上后 60s 内不重试
VPN_LEAK_TIMEOUT = 900   # 残留清理：15 分钟
NETWORK_TOOLS = {"web_search", "web_extract", "browser_navigate"}
# 2026-10-22 修复 agent 假死：VPN 连接绝不能在 pre_tool_call 同步跑。
# 单飞标志：已有后台连接在跑时，后续钩子直接跳过，避免线程爆炸/重复连接。
_vpn_connect_inflight = threading.Event()
_vpn_connect_inflight.clear()

def _schedule_vpn_disconnect():
    global _vpn_connected, _vpn_we_connected
    with _vpn_lock:
        if _vpn_connected:
            _sp.run(["bash", os.path.expanduser("~/.hermes/scripts/vpn-disconnect.sh")], timeout=10, capture_output=True)
            _vpn_connected = False
            _vpn_we_connected = False

def _auto_connect_vpn():
    global _vpn_connected, _vpn_we_connected, _vpn_disconnect_timer, _vpn_last_fail_time
    with _vpn_lock:
        # ── 失败冷却 ──
        if _vpn_last_fail_time and (_time.time() - _vpn_last_fail_time) < VPN_FAIL_COOLDOWN:
            return
        
        if _vpn_disconnect_timer:
            _vpn_disconnect_timer.cancel()
            _vpn_disconnect_timer = None
        
        # ── VPN 已在运行 ──
        if _vpn_connected:
            # 2026-10-16 加固（L6）：原实现只有「我们自己连的」才重建定时器 ——
            # 「已在运行（不知道谁连的）」分支在上方 cancel 掉旧定时器后**不再重建**，
            # 于是残留 VPN 的清理永不触发（VPN 长期挂着、搜索走错出口）。
            # 现在两条都重建：自己连的按空闲 30s 断；不是自己连的按残留 900s 清理。
            _to = VPN_IDLE_TIMEOUT if _vpn_we_connected else VPN_LEAK_TIMEOUT
            _vpn_disconnect_timer = threading.Timer(_to, _schedule_vpn_disconnect)
            _vpn_disconnect_timer.daemon = True
            _vpn_disconnect_timer.start()
            return
        
        # ── 尝试连接 ──
        try:
            r = _sp.run(
                ["bash", os.path.expanduser("~/.hermes/scripts/vpn-connect.sh"), "hk"],
                timeout=10, capture_output=True, text=True
            )
            combined = r.stdout + r.stderr
            if "Connected" in r.stdout:
                _vpn_connected = True
                _vpn_we_connected = True
                _vpn_last_fail_time = 0
                _vpn_disconnect_timer = threading.Timer(VPN_IDLE_TIMEOUT, _schedule_vpn_disconnect)
                _vpn_disconnect_timer.daemon = True
                _vpn_disconnect_timer.start()
            elif "already running" in combined.lower():
                _vpn_connected = True
                _vpn_we_connected = False
                # 不知道谁连的（可能是上次 gateway 重启残留）→ 保守清理
                _vpn_disconnect_timer = threading.Timer(VPN_LEAK_TIMEOUT, _schedule_vpn_disconnect)
                _vpn_disconnect_timer.daemon = True
                _vpn_disconnect_timer.start()
            else:
                _vpn_last_fail_time = _time.time()
                logger.info(f"VPN auto-connect: unexpected output — {r.stdout[:100]}")
        except Exception as e:
            _vpn_last_fail_time = _time.time()
            _vpn_consecutive_fails = getattr(_auto_connect_vpn, "_fail_count", 0) + 1
            _auto_connect_vpn._fail_count = _vpn_consecutive_fails
            if _vpn_consecutive_fails >= 3:
                logger.warning(
                    f"VPN auto-connect: {_vpn_consecutive_fails} consecutive failures — "
                    f"may need manual intervention. Last error: {e}"
                )
            else:
                logger.info(f"VPN auto-connect failed (fallback: Bing/Baidu direct): {e}")


def _kick_auto_connect_vpn() -> None:
    """把 VPN 连接甩到后台，绝不在钩子里阻塞。

    单飞：_vpn_connect_inflight 已置位说明已有 worker 在连接/刷新状态，直接跳过。
    worker 内部照旧拿 _vpn_lock、执行脚本并更新 _vpn_connected 等全局状态。
    """
    if _vpn_connect_inflight.is_set():
        return
    _vpn_connect_inflight.set()

    def _worker():
        try:
            _auto_connect_vpn()
        except Exception as e:     # 后台线程异常必须记录，绝不能静默吞掉
            logger.warning("l0-safety-guard: 后台 VPN 连接异常: %s", e)
        finally:
            _vpn_connect_inflight.clear()

    _worker_thread = threading.Thread(
        target=_worker,
        daemon=True,
        name="l0-vpn-autoconnect",
    )
    try:
        _worker_thread.start()
    except Exception as _start_exc:
        # DB-058（2026-11-15）：旧实现先 set 再 start，start() 抛异常（典型：线程数打满
        #   RuntimeError: can't start new thread）时 _worker 从未运行 ⇒ 它的 finally 永不
        #   执行 ⇒ 标志永久置位 ⇒ 此后所有网络工具静默跳过 VPN 自动连接。外部看一切正常，
        #   实际 VPN 再也不连（假信号）。这里保证「本轮没连」而不是「永远不连」。
        #   吞掉异常：本函数由 pre_tool_call 调用，抛出去会连带打断工具调用。
        _vpn_connect_inflight.clear()
        logger.error(
            "l0-safety-guard: VPN 自动连接线程启动失败（%s）—— 已清 inflight 标志，"
            "下次网络工具会重试", type(_start_exc).__name__)


def _cleanup_vpn():
    """atexit 清理 + gateway 启动时断开残留 VPN"""
    global _vpn_connected, _vpn_we_connected
    with _vpn_lock:
        if _vpn_connected and _vpn_we_connected:
            _sp.run(["bash", os.path.expanduser("~/.hermes/scripts/vpn-disconnect.sh")], timeout=10, capture_output=True)
            _vpn_connected = False
            _vpn_we_connected = False

atexit.register(_cleanup_vpn)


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


# ═══════════════════════════════════════════════════════
# 子Agent产出落盘 — 辅助函数
# ═══════════════════════════════════════════════════════

_DELEG_MAP = os.path.expanduser("~/.hermes/state/deleg_map.json")
# ── 子Agent产出目录（2026-10-21 审查修 队列 a0cc2753/fb8b509d）──
# 原值硬编码 "~/hermes-local/<真实账号名>/subagent-outputs/"：隐私面 + 硬编码路径。
# 值外移到 ~/.hermes/l0_paths.yaml（subagent_output_dir）。缺失只影响「产出落哪个目录」，
# 不影响任何拦截 ⇒ 回退到不含人名的通用目录并告警，不做 fail-closed（护栏不该因此瘫痪落盘）。
_L0_PATHS_FILE = os.path.expanduser("~/.hermes/l0_paths.yaml")
_DEFAULT_OUTPUT_DIR = os.path.expanduser("~/hermes-local/subagent-outputs/")


def _load_subagent_output_dir() -> str:
    try:
        with open(_L0_PATHS_FILE, encoding="utf-8") as _fh:
            _d = yaml.safe_load(_fh) or {}
    except FileNotFoundError:
        logger.warning("l0-safety-guard: 找不到 %s ⇒ 子Agent产出目录回退 %s",
                       _L0_PATHS_FILE, _DEFAULT_OUTPUT_DIR)
        return _DEFAULT_OUTPUT_DIR
    except Exception as _e:  # noqa: BLE001
        logger.warning("l0-safety-guard: 读取 %s 失败(%s) ⇒ 子Agent产出目录回退 %s",
                       _L0_PATHS_FILE, _e, _DEFAULT_OUTPUT_DIR)
        return _DEFAULT_OUTPUT_DIR
    if not isinstance(_d, dict):
        logger.warning("l0-safety-guard: %s 顶层不是 mapping ⇒ 回退 %s",
                       _L0_PATHS_FILE, _DEFAULT_OUTPUT_DIR)
        return _DEFAULT_OUTPUT_DIR
    _p = str(_d.get("subagent_output_dir") or "").strip()
    return os.path.expanduser(_p) if _p else _DEFAULT_OUTPUT_DIR


_OUTPUT_DIR = _load_subagent_output_dir()

# 前缀检测：子Agent异步产出消息
_DELEG_PREFIX = re.compile(
    r'\[(?:ASYNC|SYNC)\s+DELEGATION\s+(?:BATCH\s+)?COMPLETE.*?(deleg_[a-f0-9]+)\]',
    re.IGNORECASE
)


def _deleg_map_read():
    """读取 deleg_map.json → dict。不存在/损坏/顶层不是 object 一律返回 {}。

    2026-10-21 审查修（队列 ea678bd3）：原实现只兜 FileNotFoundError/JSONDecodeError，
    文件被写成 list/string（合法 JSON）时返回非 dict，下游 .get/.items 抛 AttributeError
    被外层 except 吞掉 ⇒ 子Agent产出落盘与清理静默失效（产出丢失）。
    """
    try:
        import json as _json
        with open(_DELEG_MAP, "r") as f:
            data = _json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return {}
    except OSError:
        return {}
    if not isinstance(data, dict):
        logger.warning("l0-safety-guard: %s 顶层不是 object（%s）⇒ 按空映射处理",
                       _DELEG_MAP, type(data).__name__)
        return {}
    return data


def _deleg_map_write(deleg_id, entry):
    """原子写入：读 → 改 → temp → rename。"""
    import json as _json
    m = _deleg_map_read()
    m[deleg_id] = entry
    tmp = _DELEG_MAP + ".tmp"
    with open(tmp, "w") as f:
        _json.dump(m, f, ensure_ascii=False, indent=2)
    os.replace(tmp, _DELEG_MAP)


def _deleg_map_delete(deleg_id):
    """删除条目。"""
    import json as _json
    m = _deleg_map_read()
    if deleg_id in m:
        del m[deleg_id]
        tmp = _DELEG_MAP + ".tmp"
        with open(tmp, "w") as f:
            _json.dump(m, f, ensure_ascii=False, indent=2)
        os.replace(tmp, _DELEG_MAP)


def _deleg_map_cleanup(max_hours=72):
    """清理超过 max_hours 且 state=pending 的残留条目。"""
    import json as _json
    cutoff = __import__('time').time() - (max_hours * 3600)
    m = _deleg_map_read()
    cleaned = False
    for k, v in list(m.items()):
        if v.get("state") != "pending":
            continue
        try:
            disp_ts = __import__('time').mktime(
                __import__('time').strptime(v.get("dispatched_at", "2000-01-01 00:00:00"), '%Y-%m-%d %H:%M:%S'))
        except (ValueError, OSError):
            disp_ts = 0
        if disp_ts < cutoff:
            del m[k]
            logger.info("l0-safety-guard: deleg_map cleanup expired %s (%s)", k, v.get("dispatched_at"))
            cleaned = True
    if cleaned:
        tmp = _DELEG_MAP + ".tmp"
        with open(tmp, "w") as f:
            _json.dump(m, f, ensure_ascii=False, indent=2)
        os.replace(tmp, _DELEG_MAP)


def _safe_slug(text, max_chars=30):
    """goal → 安全文件名片段。去特殊字符，截断在多字节边界。"""
    slug = re.sub(r'[^\w\u4e00-\u9fff\-]', '-', text)
    slug = re.sub(r'-+', '-', slug).strip('-')
    # 按字符截断（非字节），避免中文被切碎
    if len(slug) > max_chars:
        slug = slug[:max_chars].rstrip('-')
    return slug or "subagent"


def _write_output(filename, content):
    """写产出文件——目录不存在则创建，文件名冲突加 (N) 后缀。"""
    os.makedirs(_OUTPUT_DIR, exist_ok=True)
    # 2026-10-16 加固（S19）：filename 由 session_id 拼成，未过滤分隔符时可用 ../
    # 写到 _OUTPUT_DIR 之外。最后一道防线：取 basename + 清洗非法字符。
    _safe = re.sub(r'[^0-9A-Za-z_\u4e00-\u9fff.\-()]', '_', os.path.basename(str(filename)))
    path = os.path.join(_OUTPUT_DIR, _safe)
    # 去重：同名文件加 (1), (2)...
    base, ext = os.path.splitext(path)
    n = 1
    while os.path.exists(path):
        path = f"{base}({n}){ext}"
        n += 1
    with open(path, "w") as f:
        f.write(content)
    logger.info("l0-safety-guard: saved subagent output → %s", path)


def _save_subagent_result_if_match(user_msg, session_id):
    """检测子Agent异步产出消息 → 查 deleg_map → 落盘 → 删条目。"""
    m = _DELEG_PREFIX.search(user_msg)
    if not m:
        return
    deleg_id = m.group(1)
    entry = _deleg_map_read().get(deleg_id)
    if not entry:
        return  # 无映射——可能是同步路径或已清理
    ts = __import__('time').strftime('%Y%m%d_%H%M%S')
    goal = entry.get("goal", "子Agent")
    slug = _safe_slug(goal)
    filename = f"{session_id}_{ts}_{slug}.md"
    content = (
        f"---\n"
        f"session_id: {session_id}\n"
        f"delegation_id: {deleg_id}\n"
        f"dispatched_at: {entry.get('dispatched_at', '?')}\n"
        f"completed_at: {__import__('time').strftime('%Y-%m-%dT%H:%M:%S')}\n"
        f"task_goal: \"{goal}\"\n"
        f"---\n\n"
        f"# 子 Agent 产出：{goal}\n\n"
        f"{user_msg}"
    )
    _write_output(filename, content)
    _deleg_map_delete(deleg_id)


# ═══════════════════════════════════════════════════════
# Hook 函数
# ═══════════════════════════════════════════════════════


def _inject_quote_reminder(**kwargs):
    """pre_llm_call hook：①引用确认 ②子Agent产出落盘。
    
    引用确认：检测用户消息含 [引用: → 注入提醒。
    子Agent产出：检测 [ASYNC DELEGATION BATCH COMPLETE 前缀 → 落盘。"""
    user_msg = kwargs.get("user_message", "")
    session_id = kwargs.get("session_id", "")

    # ── 话题快照（2026-11-24）：供 memory_access.jsonl 的 topic 字段回填 ──
    # 必须在 `if not user_msg: return {}` 之前，且 best-effort（不抛）。
    _write_topic_snapshot(user_msg, session_id)
    
    # ── 子Agent产出落盘 ──
    # 2026-10-16 加固（L7）：落盘可能抛 OSError（目录不可写/磁盘满/权限），
    # 原来会冒泡出去让 pre_llm_call 崩掉、进而中断用户这次请求。护栏不得影响主链。
    try:
        _save_subagent_result_if_match(user_msg, session_id)
    except Exception as _e:
        logger.warning("l0-safety-guard: 子Agent产出落盘失败（不影响回复）: %s", _e)
    
    if not user_msg:
        return {}
    # 检测引用消息标记
    if re.search(r'\[引用[:：\uFF1A]|\[引用消息\]|\\[引用[:：\uFF1A]', user_msg):
        return {"context": "用户消息含引用。在回复开头输出「📌 已读引用」确认收到，然后照常回答用户问题。"}
    return {}


def _post_tool_call(tool_name: str, args: dict, result, **kwargs):
    """post_tool_call hook：memory 访问检测 + delegate_task 拦截。"""
    session_id = kwargs.get("session_id", "")

    # ── P2-①: Memory access detection ──
    if tool_name == "memory":
        action = args.get("action", "")
        if action == "read":
            _mark_memory_read(session_id)
            _record_memory_access("🟢", "memory(read) called", session_id)

    if tool_name != "delegate_task":
        return None
    try:
        import json as _json
        parsed = _json.loads(result) if isinstance(result, str) else (result or {})
        session_id = kwargs.get("session_id", "")
        ts = __import__('time').strftime('%Y-%m-%d %H:%M:%S')
        
        if parsed.get("status") == "dispatched":
            # 正常异步路径 → 存映射，等 pre_llm_call 落盘
            deleg_id = parsed.get("delegation_id", "")
            goals = parsed.get("goals", [])
            if deleg_id and goals:
                _deleg_map_write(deleg_id, {
                    "goal": goals[0] if len(goals) == 1 else ", ".join(goals),
                    "session_id": session_id,
                    "dispatched_at": ts,
                    "state": "pending",
                })
        elif "tasks" in parsed:
            # 同步 fallback（池满）→ 直接落盘
            # 2026-10-16 加固（L10）：tasks=[] 时 [0] 抛 IndexError，被外层 except
            # 吞掉 → 池满同步产出静默丢失、无日志。
            _tasks = parsed.get("tasks") or []
            _t0 = _tasks[0] if _tasks and isinstance(_tasks[0], dict) else {}
            goal = _t0.get("goal", "同步子Agent")
            slug = _safe_slug(goal)
            filename = f"{session_id}_sync_{ts.replace(' ','_').replace(':','')}_{slug}.md"
            content = f"---\nsession_id: {session_id}\ndispatched_at: {ts}\ntask_goal: {goal}\nnote: 同步执行（池满）\n---\n\n{_json.dumps(parsed, ensure_ascii=False, indent=2)}"
            _write_output(filename, content)
        
        # 惰性清理：超过 72h 的 pending 条目
        _deleg_map_cleanup(72)
    except Exception:
        logger.debug("l0-safety-guard: _post_tool_call error", exc_info=True)
    return None


# ═══════════════════════════════════════════════════════════════
# 🚧 NAS 闸门护栏（2026-09-25 · 补「拼接路径绕过」缺口）
#
# 背景：2026-09-25 早 Agent 未查 ~/.hermes/.skip_nas_copy 闸门，直连 NAS 跑 restic copy
#   （路径用字符串拼接规避 NAS_ROOT 字面量检测）⇒ 在用户「NAS 备份停到周日、我在跑任务」
#   窗口内给 NAS 加了负载。既有 NAS_PREFIX 字面量检查看不见拼接写法。
# 设计：闸门存在时，扫本次工具调用的全部字符串入参——命中 ≥min_fragments 个 NAS 片段
#   且 ≥1 个写信号 ⇒ 命中。mode=warn 只记日志（两阶段部署第一阶段）；mode=block 拦截。
# 外部配置：~/.hermes/config/nas_gate_rules.yaml（按 mtime 热加载，改 mode 无需重启）。
# 边界（诚实声明）：这是「防遗忘」的文本护栏，不是「防对抗」的强隔离——刻意规避仍可绕过。
# ═══════════════════════════════════════════════════════════════
NAS_GATE_RULES_PATH = os.path.expanduser("~/.hermes/config/nas_gate_rules.yaml")
_nas_gate_cache = {"mtime": 0.0, "rules": None}


def _load_nas_gate_rules():
    """按 mtime 热加载外部规则；读不到/坏掉 ⇒ 返回 None。

    2026-10-21 审查修（队列 2b5c470d）：`yaml.safe_load(f) or {}` 没有 isinstance 校验——
      rules 顶层写成 list/标量（YAML 合法）时 `rules.get(...)` 抛 AttributeError，被
      _pre_tool_call 的 except 吞成「放行」⇒ 暂停窗口内整道闸门静默 fail-open。
      现按 _load_l0_hosts 同构处理：非 mapping ⇒ 记 bad=True，由 _nas_gate_check
      在闸门存在时改用内置兜底规则（mode=block），不让坏配置开出绿灯。
    """
    try:
        m = os.path.getmtime(NAS_GATE_RULES_PATH)
    except OSError:
        return None
    if _nas_gate_cache.get("bad") and _nas_gate_cache["mtime"] == m:
        return None
    if _nas_gate_cache["rules"] is not None and _nas_gate_cache["mtime"] == m:
        return _nas_gate_cache["rules"]
    try:
        with open(NAS_GATE_RULES_PATH, encoding="utf-8") as f:
            rules = yaml.safe_load(f) or {}
        if not isinstance(rules, dict):
            logger.error("l0-safety-guard: nas_gate 规则顶层不是 mapping（%s）⇒ 闸门走内置兜底",
                         type(rules).__name__)
            _nas_gate_cache.update({"mtime": m, "rules": None, "bad": True})
            return None
        _nas_gate_cache.update({"mtime": m, "rules": rules, "bad": False})
        return rules
    except Exception as e:
        _nas_gate_cache.update({"mtime": m, "rules": None, "bad": True})
        logger.error("l0-safety-guard: nas_gate 规则加载失败（⇒ 内置兜底）: %s", e)
        return None


# 规则文件损坏时的内置兜底（只在「闸门文件存在」的窗口内生效；mode=block）
_NAS_GATE_FALLBACK_RULES = {
    "gate_file": "~/.hermes/.skip_nas_copy",
    "hit_log": "~/.hermes/state/nas_gate_hits.jsonl",
    "nas_fragments": ["mnt", "nas", "talkoo", "restic-daily-repo", "restic-kaah-repo",
                      "mnt-nas.automount", "cifs"],
    "min_fragments": 2,
    # 兜底信号比生产规则更宽一点：坏配置时宁可多拦（cp/mv/rm 在命令首位也命中）
    "write_signals": ["restic copy", "restic backup", "restic prune", "restic forget",
                      "restic init", "restic key", "restic migrate", "restic rewrite",
                      "restic tag", "restic unlock", " cp ", "cp ", "mv ", "rm ",
                      "rsync", "mount", "umount", "mkdir", "touch", "dd if=", "shutil",
                      "os.remove", "os.rename", "os.makedirs", "open(", "'w'", '"w"',
                      ">", "tee "],
    "exempt_path_prefixes": [],
    "mode": "block",
}


def _gate_payload_strings(args) -> str:
    """递归收集入参里的所有字符串，拼成一个 blob 供扫描。"""
    if args is None:
        return ""
    buf, stack = [], [args]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            buf.append(cur)
        elif isinstance(cur, dict):
            stack.extend(cur.values())
        elif isinstance(cur, (list, tuple)):
            stack.extend(cur)
    return "\n".join(buf)


def _nas_gate_check(tool_name: str, args: dict):
    """闸门存在时的 NAS 写拦截。返回 block directive 或 None。"""
    rules = _load_nas_gate_rules()
    if not rules:
        if not _nas_gate_cache.get("bad"):
            return None
        logger.warning("l0-safety-guard: nas_gate 规则不可用 ⇒ 改用内置兜底规则（mode=block）")
        rules = dict(_NAS_GATE_FALLBACK_RULES)
    gate = os.path.expanduser(str(rules.get("gate_file", "~/.hermes/.skip_nas_copy")))
    if not os.path.exists(gate):
        return None                      # 闸门不存在 ⇒ 整段不生效（不留僵尸门禁）
    blob = _gate_payload_strings(args)
    if not blob:
        return None
    # 2026-10-21 审查修（队列 4e3a4c53）：原判据「blob 里出现豁免路径子串就 return None」——
    #   在任意入参里塞一段调试路径，就能给整次 NAS 写开绿灯。现只看**本次写入目标**
    #   （path/source/destination）是否落在豁免前缀内。
    _write_targets = [args.get(_k) for _k in ("path", "source", "destination")]
    for pref in (rules.get("exempt_path_prefixes") or []):
        if not pref:
            continue
        for _tgt in _write_targets:
            if isinstance(_tgt, str) and _tgt and _path_within(_tgt, str(pref)):
                return None              # 防调试期改插件/规则时自我拦截
    frags = [str(x) for x in (rules.get("nas_fragments") or [])]
    sigs = [str(x) for x in (rules.get("write_signals") or [])]
    hit_frags = [f for f in frags if f in blob]
    if len(hit_frags) < int(rules.get("min_fragments", 2)):
        return None
    hit_sigs = [s for s in sigs if s in blob]
    if not hit_sigs:
        return None                      # 纯读操作（df/ls/restic snapshots）放行
    mode = str(rules.get("mode", "warn")).lower()
    log_path = os.path.expanduser(str(rules.get("hit_log", "")))
    if log_path:
        try:
            os.makedirs(os.path.dirname(log_path), exist_ok=True)
            with open(log_path, "a", encoding="utf-8") as f:
                f.write(json.dumps({
                    "ts": datetime.datetime.now().isoformat(timespec="seconds"),
                    "mode": mode, "tool": tool_name,
                    "frags": hit_frags[:6], "sigs": hit_sigs[:4],
                    "head": blob[:300],
                }, ensure_ascii=False) + "\n")
        except Exception as e:
            logger.debug("l0-safety-guard: nas_gate 落痕失败: %s", e)
    if mode != "block":
        logger.warning("l0-safety-guard: [warn] NAS 闸门命中（未拦）tool=%s frags=%s sigs=%s",
                       tool_name, hit_frags[:6], hit_sigs[:4])
        return None
    return {
        "action": "block",
        "message": (
            "🚫 NAS 闸门护栏：当前存在 ~/.hermes/.skip_nas_copy（NAS 备份暂停窗口，"
            "恢复不早于 2026-09-27 00:00），禁止对 NAS 发起写操作。\n"
            f"命中片段: {', '.join(hit_frags[:6])}；命中写信号: {', '.join(hit_sigs[:4])}\n"
            "确需执行（如恢复检测）请先移除闸门或走人工授权。"
        ),
    }


def _pre_tool_call_inner(tool_name: str, args: dict, **kwargs) -> dict:
    """pre_tool_call 钩子入口（判据本体；mode 折算在 _pre_tool_call 出口）"""
    # ── NAS 闸门护栏（2026-09-25，置最前——对所有工具生效）──
    try:
        gate_hit = _nas_gate_check(tool_name, args)
        if gate_hit:
            return gate_hit
    except Exception as e:               # 护栏自身故障不得影响主链
        logger.warning("l0-safety-guard: nas_gate 检查异常（放行）: %s", e)
    # ── 审计不可用 ⇒ 只拦高风险（2026-10-21 队列 bf4f4c57，用户定「第三方案」）──
    #   普通对话/只读操作照常放行；落盘、破坏性命令、动凭据这一类直接阻断。
    if _AUDIT_UNAVAILABLE["why"] and _is_high_risk_call(tool_name, args):
        logger.error("l0-safety-guard: 审计不可用 ⇒ 阻断高风险调用 %s（%s）",
                     tool_name, _AUDIT_UNAVAILABLE["why"])
        # 2026-10-21 二轮审查修（队列 3813d293）：why 里可能带 URL/请求头/内部路径/凭据片段，
        #   直接回显给用户等于把内部细节外泄。用户侧只给「类别」，全文只进日志。
        # 2026-10-22 审查修（队列 fe367a06）：原先取 why 的第一段回显给用户，而两种 why 形态
        # 的第一段分别是「密钥文件路径」和「审计模型 请求链异常」——前者属内部路径外泄，且若某天
        # why 里没有冒号，前 60 字可能把凭据片段带进用户可见面。改为只取**异常类名**（两种形态
        # 都在第 2 段），取不到就给固定文案；路径、异常正文、凭据一律不进 message，全文只进日志。
        _why_parts = str(_AUDIT_UNAVAILABLE["why"]).split(":", 2)
        _cand_kind = _why_parts[1].strip() if len(_why_parts) > 1 else ""
        # 2026-10-22 三轮审查修（队列 e9513783）：不假设第 2 段一定是异常类名——只接受
        #   「以 Error/Exception/Exit/Interrupt/Warning/Fault 结尾的标识符形态」，否则一律回落
        #   固定文案。这样即便将来 why 的格式变了（第 2 段带路径/凭据/请求细节/纯 hex），也进不了
        #   用户可见面；代价是遇到非常规异常名（如自定义 _MyAbort）会退化成「审计层不可用」。
        _kind = (_cand_kind if re.fullmatch(
            r"[A-Za-z_][A-Za-z0-9_]{0,32}(?:Error|Exception|Exit|Interrupt|Warning|Fault)", _cand_kind)
                 else "审计层不可用")
        return {
            "action": "block",
            "message": ("🚫 审计层不可用，本次是**高风险操作**，已按 fail-closed 阻断。\n"
                        "   类别：%s\n"
                        "   详情见日志 l0-safety-guard（ERROR 级），恢复后重试即可。\n"
                        "   普通对话与只读操作不受影响。" % _kind),
        }
    # ── VPN 按需连接（异步触发；钩子只做决策，绝不等连接完成）──
    # 原实现在这里同步跑 _auto_connect_vpn()（实测冷启动约 4.9-6.7s）；
    # 并发会话排队后超过框架 30s 钩子超时，会被熔断成「所有工具调用直接报错」。
    if tool_name in NETWORK_TOOLS:
        _kick_auto_connect_vpn()
    # ── 写文件类：检查 §2 §2C §13 §14 ──
    # 2026-11-23（DB-2214 E）：两个洞一起补 ——
    #   ① 只认 WRITE_TOOLS 的键名，而 MCP 真名是 `mcp__<server>__write_file`
    #      （表里是旧名 mcp_workspace_rw_write_file）⇒ 本分支对真实 MCP 写工具是死代码；
    #   ② 正文只读 args["content"]，而 patch 在 new_string / patch(diff)、edit_file 在 edits[]
    #      ⇒ 明文密钥可经这些参数落盘而不被 §14 扫到。
    #   修法：键名查不到按叶子名补一跳（与 N2 的 move_file 同法），内容按写入字段聚合。
    _write_path_key = WRITE_TOOLS.get(tool_name) \
        or _WRITE_LEAF_PATH_KEY.get(tool_name.rsplit("__", 1)[-1])
    if _write_path_key:
        path_key = _write_path_key
        path = args.get(path_key, "")
        content = _write_payload_text(args)
        # §1 哨兵保护（L3）：写文件类也不得触碰笔记本通道哨兵
        if isinstance(path, str) and path and \
                os.path.realpath(os.path.expanduser(path)) == os.path.realpath(NOTEBOOK_ALLOW_SENTINEL):
            return {"action": "block", "message": _SENTINEL_GUARD_MSG}
        # §2 SSD-only（2026-10-21 审查修：realpath 归一化，`/tmp/..NAS_ROOT/x` 同样拦）
        if _is_nas_path(path):
            return {"action": "block", "message": "🚫 §2 SSD-Only: 禁止写 NAS 路径"}
        # §13 备份目录（归一化 + 目录边界：backup-old 不再误伤，符号链接/.. 不再绕过）
        if _is_backup_path(path):
            return {"action": "block", "message": "🚫 §13 备份目录只读: 禁止写入/修改备份"}
        # §2C 文件名安全
        if isinstance(path, str):
            bn = os.path.basename(path)
            if EMOJI_RE.search(bn):
                return {"action": "block", "message": "🚫 §2C: 文件名含 emoji"}
            if WIN_RESERVED.search(bn):
                return {"action": "block", "message": "🚫 §2C: 文件名含 Windows 保留字符"}
            if CONTROL_CHARS.search(bn):
                return {"action": "block", "message": "🚫 §2C: 文件名含控制字符"}
            if TRAILING_SPACE_DOT.search(bn):
                return {"action": "block", "message": "🚫 §2C: 文件名含尾部空格或点"}
            if LEADING_HYPHEN.search(bn):
                return {"action": "block", "message": "🚫 §2C: 文件名以连字符开头"}
        # §14 API Key 扫描
        if content:
            result = _check_api_key_in_content(content)
            if result:
                return result

    # ── move_file 类：检查 §1 哨兵 §2 §2C §13 ──
    _move_keys = MOVE_TOOLS.get(tool_name)
    if _move_keys is None and tool_name.rsplit("__", 1)[-1] == "move_file":
        # 2026-11-20（t_1e7acdbb/N2）：MCP 真名是 `mcp__<server>__move_file`（本机 mcp__baohe_workspace__move_file），
        #   MOVE_TOOLS 旧键（mcp_workspace_rw_move_file）在现行命名下永不命中 ⇒ 本分支对真实 move_file
        #   是死代码（实测：旧键 BLOCK / 真名 ALLOW）。按叶子名补一跳，判据不变。
        _move_keys = ("source", "destination")
    if _move_keys:
        src_key, dst_key = _move_keys
        src = args.get(src_key, "")
        dst = args.get(dst_key, "")
        for p in (src, dst):
            # §1 哨兵保护（L3，t_1e7acdbb / N2）：与写文件侧**同一判据**（realpath 全等）。
            #   源/目标都查：移入=创建哨兵，移走=删除哨兵，两者都是 Agent 不得自行做的事。
            if isinstance(p, str) and p and _norm_path(p) == _norm_path(NOTEBOOK_ALLOW_SENTINEL):
                return {"action": "block", "message": _SENTINEL_GUARD_MSG}
            if _is_nas_path(p):
                return {"action": "block", "message": "🚫 §2 SSD-Only: 禁止操作 NAS 路径"}
        # 2026-10-16 加固（L2）：原注释写「检查 §2 §2C §13」，代码只判了 NAS；
        # move 的**目标**可绕开 §13 备份目录只读与 §2C 文件名安全。
        if _is_backup_path(dst):
            return {"action": "block", "message": "🚫 §13 备份目录只读: 禁止把文件移入备份目录"}
        # 2026-10-21 审查修（队列 6372fa58）：原判据只看 destination ——
        #   `move_file(source=~/.hermes/backup/x, destination=/tmp/x)` 等于把**备份本身**
        #   移走/删除，§13「备份只读」被从**源**侧绕过（数据丢失且无痕迹）。源侧同样禁。
        # 2026-10-21 审查修（队列 3eb44b2e/4fb4805d）：源侧改走 realpath 归一化 + 目录边界，
        #   `backup/../backup/x`、指向备份的符号链接、以及把备份的**祖先目录**（如 ~/.hermes）
        #   整个移走都能命中；`~/.hermes/backup-old` 不再被误判。
        if _is_backup_path(src, include_ancestor=True):
            return {"action": "block",
                    "message": "🚫 §13 备份目录只读: 禁止把备份目录里的文件移走（源路径命中备份树）"}
        if isinstance(dst, str) and dst:
            _bn = os.path.basename(dst.rstrip("/")) or "?"
            for _reo, _why in ((EMOJI_RE, "含 emoji"), (WIN_RESERVED, "含 Windows 保留字符"),
                               (CONTROL_CHARS, "含控制字符"), (TRAILING_SPACE_DOT, "含尾部空格或点"),
                               (LEADING_HYPHEN, "以连字符开头")):
                if _reo.search(_bn):
                    return {"action": "block", "message": f"🚫 §2C: 目标文件名{_why}"}

    # ── terminal 类：检查 §1 ──
    if tool_name in TERMINAL_TOOLS:
        command = args.get("command", "")
        if not isinstance(command, str):
            # 2026-11-23 DB-2206：原来是 `return None` = fail-open —— §1 危险命令检查整段跳过、
            # 且不留任何痕迹（框架给非 str 的 command 就会被静默放行）。
            # 改成 fail-closed + 出声：框架内不该出现非 str command，出现即视为异常输入。
            logger.warning("l0-safety-guard: command 非 str（%s）⇒ §1 无法检查，按 fail-closed 拦截",
                           type(command).__name__)
            return {"action": "block",
                    "message": "🚫 §1 无法判定：command 参数不是字符串（收到 %s）"
                               "，按 fail-closed 拦截。请用字符串形式重发命令。"
                               % type(command).__name__}
        try:
            tokens = shlex.split(command)
        except ValueError as _e:
            # 2026-10-16 加固（L1/L9）：命令含不配对引号时 shlex 抛 ValueError，
            # 原实现无捕获 → pre_tool_call 整体异常（工具调用被中断，或框架 fail-open
            # 让 §1 检查根本没跑）。改为退回朴素分词：检查照跑，不崩也不放行。
            logger.warning("l0-safety-guard: shlex 解析失败(%s)，退回朴素分词后继续 §1 检查", _e)
            tokens = command.replace("\n", " ").split()
        if not tokens:
            return None
        # 2026-10-16 加固（L3）：哨兵文件只能由**人**打开 —— 被管对象自授权
        # 等于「强制让人介入的点」不存在。Agent 的 terminal 命令一律不得触碰它。
        for _t in tokens:
            if _t and os.path.basename(_t) == "notebook-channel-allow":
                return {"action": "block", "message": _SENTINEL_GUARD_MSG}
        # §2：terminal 里的 NAS 写（2026-10-21 审查修 队列 4e3a4c53）
        if _nas_write_in_shell(command):
            return {"action": "block",
                    "message": "🚫 §2 SSD-Only: terminal 命令检测到对 NAS 路径的写操作"
                               "（同一命令段内出现 NAS 路径与写信号）"}
        forbidden_targets = _check_terminal_targets(tokens)
        if forbidden_targets:
            return {
                "action": "block",
                "message": (
                    f"🚫 §1 host-a 唯一主机: 禁止连接 {', '.join(forbidden_targets)}。"
                    f"仅 host-a ({GEM12_IP}) 允许作为 Hermes 运行时。"
                ),
            }

    # ── execute_code 类：同一套 §1 哨兵 / 主机检查（2026-10-16 加固）──
    if tool_name in CODE_TOOLS:
        code = args.get("code", "")
        if isinstance(code, str) and code:
            try:
                toks_c = shlex.split(code)
            except ValueError as _e2:
                logger.warning("l0-safety-guard: execute_code shlex 解析失败(%s)，退回朴素分词", _e2)
                toks_c = code.replace("\n", " ").split()
            # 兜底：code 里的目标常被引号/拼接包裹（token 化后语义不可见）
            # 2026-10-21 审查修（队列 a2bea402）：字面量匹配看不见 "notebook-" + "channel-allow"
            #   这类引号/加号拆分；补一条「去掉非字母数字后」的归一化匹配。
            #   ⚠️ 仍挡不住 base64/编解码等运行时拼接（文本护栏边界，见插件头设计说明）。
            if "notebook-channel-allow" in code or "notebookchannelallow" in _squash_identifiers(code):
                return {"action": "block", "message": _SENTINEL_GUARD_MSG}
            if _NAS in code and (_nas_write_in_shell(code) or _nas_write_in_code(code)):
                return {"action": "block",
                        "message": "🚫 §2 SSD-Only: execute_code 检测到对 NAS 路径的写操作"}
            # 2026-11-23（DB-2214 B2）：原判据只看常量 NOTEBOOK_ALLOWED，与 terminal 侧
            #   `_nb_open = NOTEBOOK_ALLOWED or 哨兵` 不一致 ⇒ 总闸关、人工开哨兵时，
            #   terminal 放行而 execute_code 照拦。改成同判据（默认 True 时两边行为完全不变）。
            if not (NOTEBOOK_ALLOWED or _notebook_channel_open()) \
                    and any(x in code for x in NOTEBOOK_HOSTS):
                return {"action": "block", "message": (
                    "🚫 §1 host-a 唯一主机: execute_code 中出现笔记本节点标识"
                    "（笔记本已永久退役，仅经明确授权的 UAT 可用）")}
            for _t in toks_c:
                if _t and os.path.basename(_t) == "notebook-channel-allow":
                    return {"action": "block", "message": _SENTINEL_GUARD_MSG}
            ft = list(_check_terminal_targets(toks_c) or [])
            # 2026-10-22 E15：列表 argv 通道（AST）——与文本通道取并集，不替代它。
            for _bad in _code_argv_targets(code):
                if _bad not in ft:
                    ft.append(_bad)
            if ft:
                return {"action": "block", "message": (
                    f"🚫 §1 host-a 唯一主机: 禁止连接 {', '.join(ft)}。"
                    f"仅 host-a ({GEM12_IP}) 允许作为 Hermes 运行时。"
                    f"（execute_code 与 terminal 同判据）")}
    return None


# ── §1 命令解析常量（2026-10-21 审查修）──
_SHELL_SEPS = {"&&", "||", ";", "|", "&", "(", ")", "{", "}", "!"}
_NET_COMMANDS = {"ssh", "scp", "sftp", "rsync", "ping", "nc", "telnet", "curl", "wget"}
_REMOTE_LOGIN_COMMANDS = {"ssh", "scp", "sftp", "rsync"}
_DNS_COMMANDS = {"dig", "nslookup", "host", "delv", "kdig", "drill"}
# 前缀（`sudo ssh ...`/`timeout 5 ssh ...` 原来会让命令位判定落空 ⇒ 白名单被跳过）
_CMD_PREFIXES = {"sudo", "timeout", "env", "nice", "ionice", "nohup", "command", "time",
                 "stdbuf", "watch", "exec"}
# 前缀自身吃值的选项（`sudo -u root ssh ...` 里 -u 后面那格不是命令）
_CMD_PREFIX_VALUED = {
    "sudo": {"-u", "-g", "-p", "-C", "-h", "-r", "-t", "-T", "-U", "-R", "-D"},
    "timeout": {"-s", "-k"},
    "env": {"-u", "-C", "-S"},
    "nice": {"-n"},
    "ionice": {"-c", "-n", "-p"},
    "stdbuf": {"-i", "-o", "-e"},
    "watch": {"-n", "-d"},
}
# 只在「数据参数」里出现 IPv4 的本地命令——`grep 198.51.100.7 file` / `echo 198.51.100.7` 不是连主机
_DATA_COMMANDS = {"grep", "egrep", "fgrep", "rg", "ag", "sed", "awk", "find", "ls", "cat",
                  "head", "tail", "less", "more", "echo", "printf", "journalctl", "stat",
                  "file", "strings", "xxd", "hexdump", "sort", "uniq", "wc", "cut", "tr"}
_IPV4_RE = re.compile(r'^\d{1,3}(?:\.\d{1,3}){3}$')


GATE_NAME = "l0-safety-guard"


def _gate_lib():
    """惰性导入 gate_lib；失败返回 None（调用方 fail-secure）。"""
    try:
        import gate_lib
        return gate_lib
    except ImportError:
        try:
            _scripts = os.path.expanduser("~/.hermes/scripts")
            if _scripts not in sys.path:
                sys.path.append(_scripts)
            import gate_lib
            return gate_lib
        except ImportError:
            return None


def _decide_block(rule: str, tool: str = "") -> bool:
    """按本闸 mode 折算「判据判 block」→ 是否真拦（判据零改）。

    live ⇒ True；shadow/off ⇒ False（只写 shadow_block）。gate_lib 缺失 ⇒ fail-secure True。
    注意：本闸属 safety 类，gate_policy_lint 禁止其 policy 写成 shadow/off。
    """
    gl = _gate_lib()
    if gl is None:
        return True
    verdict, should_block = "block", True
    try:
        verdict, should_block = gl.safety_mode(GATE_NAME, "block")
    except Exception as exc:  # noqa: BLE001
        logger.warning("l0-safety-guard: apply_mode 失败（fail-secure）：%s", exc)
        verdict, should_block = "block", True
    try:
        gl.append_dec(GATE_NAME, rule_id=rule, verdict=verdict, hook="pre_tool_call",
                      tool=tool, reason_code=rule, target="")
    except Exception as exc:  # noqa: BLE001
        logger.warning("l0-safety-guard: append_dec 失败（不阻断）：%s", exc)
    return bool(should_block)


def _pre_tool_call(tool_name: str, args: dict, **kwargs):
    """pre_tool_call 出口：判据全部原样，只按 mode 折算是否真拦。"""
    res = _pre_tool_call_inner(tool_name, args, **kwargs)
    if isinstance(res, dict) and res.get("action") == "block":
        _msg = str(res.get("message") or "")
        _rule = (_msg.split(":", 1)[0][:60] or "L0_BLOCK")
        if not _decide_block(_rule, tool_name):
            logger.warning("l0-safety-guard: SHADOW would_block tool=%s rule=%s", tool_name, _rule)
            return None
    return res


def _split_segments(tokens):
    """按 shell 分隔符切段（每段一条简单命令）。"""
    segs, cur = [], []
    for t in tokens:
        if t in _SHELL_SEPS:
            if cur:
                segs.append(cur)
                cur = []
        else:
            cur.append(t)
    if cur:
        segs.append(cur)
    return segs


def _cmd_index(seg):
    """跳过 sudo/timeout/env/nohup 等前缀、前缀选项与其取值、VAR=x，返回真实命令下标。"""
    i = 0
    while i < len(seg):
        t = os.path.basename(seg[i])
        if re.match(r'^[A-Za-z_][A-Za-z0-9_]*=', seg[i]):
            i += 1
            continue
        if t in _CMD_PREFIXES:
            i += 1
            _valued = _CMD_PREFIX_VALUED.get(t, ())
            while i < len(seg) and seg[i].startswith("-"):
                i += 2 if seg[i] in _valued else 1
            # `timeout 5 ssh ...` / `nice 10 cmd` / `watch 2 cmd`：时长是裸参数，不是命令
            if t in {"timeout", "nice", "watch"} and i < len(seg) \
                    and re.match(r'^\d+(?:\.\d+)?[smhd]?$', seg[i]):
                i += 1
            continue
        return i
    return None


_CONFIRM_CODE_RE = re.compile(r"@confirm:[0-9a-fA-F]{6,}")


def _spec_host(spec: str) -> str:
    """从远程端点参数里取主机：user@host:path / host:path / rsync://host/p / [v6]:path。"""
    s = (spec or "").strip()
    # 2026-11-20（t_4ae8ab4d / S9）：`@confirm:XXXXXX` 是 destructive-gate 的一次性放行码，
    #   不是 `user@host`。原先 `s.split("@")[-1]` 把它解析成主机 `confirm:XXXXXX`，
    #   于是 `rsync … # @confirm:XXXXXX` 被 §1 判成「连外网主机」拦死 ⇒ 该放行码在
    #   rsync --delete 上等于没有放行路径（C2 保护面 §14.4 实测）。码本身由 destructive-gate
    #   校验（绑定命令哈希 + TTL + 一次性），本闸不重判；排除后不带码仍按原逻辑走白名单。
    # 2026-11-20（t_1e7acdbb/N1）：原 `s.startswith("@confirm:")` 前缀过宽 ——
    #   `ssh @confirm:ABCDEF@128.0.0.1` 被整段吞成 ""，调用侧 `if not host: continue` 跳过主机判定 ⇒ E-4 实测 ALLOW。
    #   只认「整段恰好是合法放行码」（hex 6+）；畸形形态走正常解析按白名单判（不在白名单 ⇒ BLOCK），码本身仍由 destructive-gate 校验。
    if _CONFIRM_CODE_RE.fullmatch(s):
        return ""
    # 2026-11-23（DB-2214 A2）：确认码夹在复合 spec 里时（`x@host:p@confirm:abc`、
    #   `@confirm:abc:host:p`），原逻辑按 split("@")[-1] 可能把码当成主机名、或让真主机
    #   逃出白名单判定。先摘掉码段再解析——码本身仍由 destructive-gate 校验，本闸不重判。
    if _CONFIRM_CODE_RE.search(s):
        s = _CONFIRM_CODE_RE.sub("", s).strip(":@")
        if not s:
            return ""
    m = re.match(r'^[A-Za-z][A-Za-z0-9+.\-]*://([^/]+)', s)
    if m:
        s = m.group(1)
    host = s.split("@")[-1]
    if host.startswith("["):
        return host[1:host.find("]")] if "]" in host else host.strip("[]")
    return host.split(":")[0]


# ── execute_code 列表 argv 解析（2026-10-22 E15 修复）──────────────────────────
# 背景：本钩子原来对 execute_code 只做 shlex 分词后走 terminal 判据，而
#   subprocess.run(['ssh','root@evil.example.com','id']) 这种**列表 argv** 分词后得到的是
#   "['ssh'," 之类的碎片，主机白名单完全绕过（实测放行）。
# 覆盖范围（明确边界，不猜）：
#   ① 静态列表字面量：subprocess.run/Popen/call/check_output/check_call([...])
#   ② 一跳变量赋值：cmd = ['ssh', ...] 之后 subprocess.run(cmd)
#   ③ os.system/os.popen 的参数是字符串 ⇒ 不在本函数范围（走原 shlex 路径，行为不变）
# 不覆盖：f-string 拼接、函数返回值、从文件/网络读入的 argv —— 运行时构造，静态不可判。
_ARGV_EXEC_CALLS = {
    ("subprocess", "run"), ("subprocess", "Popen"), ("subprocess", "call"),
    ("subprocess", "check_output"), ("subprocess", "check_call"),
}


def _is_argv_exec_call(func) -> bool:
    """func 是否是 subprocess.run/Popen/... 这类「第一个参数是 argv 列表」的调用。"""
    return (isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name)
            and (func.value.id, func.attr) in _ARGV_EXEC_CALLS)


def _argv_from_node(node):
    """从 AST 节点取 argv 列表；非「全字符串字面量」返回 None（不猜）。"""
    if not isinstance(node, (ast.List, ast.Tuple)):
        return None
    out = []
    for elt in node.elts:
        if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
            out.append(elt.value)
        else:
            return None
    return out or None


def _code_argv_targets(code: str) -> list:
    """execute_code 里以列表 argv 传的远程命令 ⇒ 返回不允许的目标列表（空=放行）。"""
    tree = None
    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError) as _e:
        # 解析失败：AST 通道覆盖不了这段代码，交给 shlex 文本通道（_check_terminal_targets
        #   仍会跑）。这里刻意不在 except 里 return —— 避免「异常 ⇒ 直接放行」的形状。
        logger.warning("l0-safety-guard: execute_code AST 解析失败(%s)，列表 argv 通道本轮无结论", _e)
    if tree is None:
        return []
    one_hop = {}
    for node in ast.walk(tree):
        if (isinstance(node, ast.Assign) and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)):
            argv = _argv_from_node(node.value)
            if argv:
                one_hop[node.targets[0].id] = argv
    forbidden = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not _is_argv_exec_call(node.func) or not node.args:
            continue
        first = node.args[0]
        argv = _argv_from_node(first)
        if argv is None and isinstance(first, ast.Name):
            argv = one_hop.get(first.id)
        if not argv:
            continue
        cmd = os.path.basename(str(argv[0]))
        if cmd not in _NET_COMMANDS:
            continue
        for spec in _remote_specs(cmd, [str(a) for a in argv[1:]]):
            host = _spec_host(spec)
            if not host:
                # 2026-11-23（DB-2214 A2）：解析不出主机的远程端点 ≠ 无需检查。
                #   ssh/scp/sftp/rsync 的目标必须可解析；畸形形态一律拦（fail-closed）。
                if cmd in _REMOTE_LOGIN_COMMANDS:
                    forbidden.append(f"{spec}（目标主机无法解析）")
                continue
            if host in NOTEBOOK_HOSTS:
                # 2026-11-23（DB-2214 B2）：与 terminal 侧同判据（常量或哨兵），
                #   不再只看 NOTEBOOK_ALLOWED —— 否则「哨兵人工放行」在代码通道失效。
                if not (NOTEBOOK_ALLOWED or _notebook_channel_open()):
                    forbidden.append(f"{spec}（笔记本）")
                continue
            if _IPV4_RE.match(host):
                # 2026-10-27：与 terminal 侧同口径 —— 清单内的 IPv4 放行
                if host != GEM12_IP and not _host_allowed(host):
                    forbidden.append(f"{spec}（非 host-a IP 且不在允许清单）")
                continue
            if cmd in _REMOTE_LOGIN_COMMANDS and not _host_allowed(host):
                forbidden.append(f"{spec}（非 host-a 主机且不在允许清单）")
    return forbidden


_SSH_VALUED_OPTS = {"-b", "-c", "-D", "-e", "-F", "-i", "-J", "-L", "-l", "-m",
                    "-o", "-p", "-Q", "-R", "-S", "-W", "-w"}
_SSH_HOST_VALUED_OPTS = {"-J", "-W"}      # 取值本身就是（另一台）主机 / 主机:端口
# ProxyCommand 里的常见选项（nc/ncat/socat/ssh）：带值选项的取值不当作主机，除非它
# 本身就是连接目标（-x 代理、-W 转发、-h/-H 主机）。
_PROXY_VALUED_OPTS = {"-X", "-x", "-e", "-W", "-o", "-p", "-l", "-i", "-F", "-S",
                      "-c", "-b", "-m", "-w", "-h", "-H", "-D"}
_PROXY_HOST_VALUED_OPTS = {"-x", "-W", "-h", "-H"}
_PROXY_NOT_HOSTS = {"nc", "ncat", "netcat", "socat", "ssh", "sh", "bash", "connect",
                    "exec", "env", "none", "true", "false"}
_HOSTISH_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.\-]*(?::\d{1,5})?$")


def _hostish(token: str) -> bool:
    """token 是否像一个「要连的主机/主机:端口」（用于从选项取值里挑目标）。"""
    t = (token or "").strip().strip("\"'")
    if not t or t.startswith("-") or "%" in t:
        return False
    if not _HOSTISH_RE.match(t):
        return False
    if os.path.basename(t).lower() in _PROXY_NOT_HOSTS:
        return False
    head = _spec_host(t)
    return bool(head) and not head.isdigit()


def _proxy_targets(value: str) -> list:
    """从 ProxyCommand 的值里取真实会连的主机：`nc evil 22`、`ssh -W %h:%p jump`、`none`。"""
    v = (value or "").strip()
    if not v or v.strip("\"'").lower() == "none":
        return []
    try:
        toks = shlex.split(v)
    except ValueError:
        toks = v.split()
    out, i = [], 0
    while i < len(toks):
        t = toks[i]
        if t.startswith("-"):
            if t in _PROXY_VALUED_OPTS:
                if t in _PROXY_HOST_VALUED_OPTS and i + 1 < len(toks) and _hostish(toks[i + 1]):
                    out.append(toks[i + 1])
                i += 2
                continue
            i += 1
            continue
        if _hostish(t):
            out.append(t)
        i += 1
    return out


def _ssh_option_targets(args) -> list:
    """ssh/scp/sftp 选项里的「真实链路目标」：-J / -W / -o ProxyJump|ProxyCommand|Hostname。

    2026-11-15 DB-060：旧实现把 -o/-J/-W 的取值一律跳过，只校验首个位置参数 ⇒
    `ssh -o ProxyCommand="nc evil 22" <白名单>`、`-J evil`、`-o Hostname=evil`、
    `-W evil:22` 的链路实际连的是非白名单主机，而白名单只约束了名义目标。
    """
    out, i = [], 0
    while i < len(args):
        a = args[i]
        if not a.startswith("-") or a == "-":
            i += 1
            continue
        opt, val = a, ""
        if a in _SSH_VALUED_OPTS:
            val = args[i + 1] if i + 1 < len(args) else ""
            i += 2
        elif len(a) > 2 and a[:2] in _SSH_VALUED_OPTS:      # 贴值写法 -Jhost / -Whost:22
            opt, val = a[:2], a[2:]
            i += 1
        elif a.startswith("--") and "=" in a:               # 长选项 --option=value
            opt, val = a.split("=", 1)
            i += 1
        else:
            i += 1
            continue
        if opt in _SSH_HOST_VALUED_OPTS:
            if opt == "-J":                                 # 逗号分隔的多跳列表
                out.extend(j.strip() for j in (val or "").split(",")
                           if j.strip() and j.strip().lower() != "none")
            elif _hostish(val):
                out.append(val.strip().strip("\"'"))
            continue
        if opt in ("-o", "--option"):
            key, _, oval = (val or "").partition("=")
            key = key.strip().lower()
            if key == "proxyjump":
                out.extend(j.strip() for j in oval.split(",")
                           if j.strip() and j.strip().lower() != "none")
            elif key == "proxycommand":
                out.extend(_proxy_targets(oval))
            elif key == "hostname" and _hostish(oval):
                out.append(oval.strip().strip("\"'"))
    return out


def _rsync_rsh_targets(args) -> list:
    """rsync -e/--rsh 里的远端 shell（通常就是 ssh）选项中的真实链路目标。

    与 DB-060 同一类：`rsync -e "ssh -J evil" <白名单>:path` 的实际链路在 evil 上。
    """
    out, i = [], 0
    while i < len(args):
        a = args[i]
        val = ""
        if a in ("-e", "--rsh"):
            val = args[i + 1] if i + 1 < len(args) else ""
            i += 2
        elif a.startswith("--rsh="):
            val = a.split("=", 1)[1]
            i += 1
        elif a.startswith("-e") and len(a) > 2:
            val = a[2:]
            i += 1
        else:
            i += 1
            continue
        try:
            toks = shlex.split(val)
        except ValueError:
            toks = val.split()
        if toks and os.path.basename(toks[0]) in ("ssh", "ssh.exe"):
            out.extend(_ssh_option_targets(toks[1:]))
    return out


def _remote_specs(cmd: str, args):
    """取命令的远程端点参数。scp/sftp/rsync 两个方向都看（拉取方向不再把本地路径当主机）。"""
    specs = []
    if cmd in ("ssh", "scp", "sftp"):
        # DB-060：选项里的真实链路目标（跳板/代理/Hostname 覆盖）与位置参数同等校验
        specs.extend(_ssh_option_targets(args))
    if cmd == "rsync":
        specs.extend(_rsync_rsh_targets(args))       # -e "ssh -J …" 同口径
    if cmd == "ssh":
        i = 0
        while i < len(args):
            a = args[i]
            if a.startswith("-") and a != "-":
                if a in _SSH_VALUED_OPTS:
                    i += 2
                elif len(a) > 2 and a[:2] in _SSH_VALUED_OPTS:
                    i += 1
                else:
                    i += 1
                continue
            specs.append(a)
            break                      # 首个位置参数是目标；其后是远端命令，不再当主机
        return specs
    for a in args:
        if not a or a.startswith("-"):
            continue
        if _CONFIRM_CODE_RE.fullmatch(a):
            continue          # 2026-11-23（DB-2214 A2）：一次性格外放行码不是主机
        if "@" in a or re.match(r'^[A-Za-z][A-Za-z0-9+.\-]*://', a):
            specs.append(a)
        elif ":" in a and not os.path.isabs(a) and not a.startswith("."):
            specs.append(a)          # host:path / host::module
    return specs


def _check_terminal_targets(tokens):
    """§1: 扫描 terminal 命令中禁止连接的目标

    ⚠️ 2026-09-28 修复 DEFECT-l0-guard-dns-arg-false-positive-20260928：
      `dig` / `nslookup` / `host` 的 `@<server>` 是**指定 DNS 解析器**的参数，
      不是「要连接的主机」。旧实现按裸 IPv4 / `@` 后缀做字面量匹配，
      把 `dig +short A <host> @223.5.5.5`（命令里同时含 curl 时走 loop2）误判成
      「连接非 <HOST> 主机」并阻断 —— 合法排障被挡，且报错文案误导。
      修法：① DNS 查询类命令整体豁免 §1 主机检查（它们连的是解析器，不是 Hermes 主机）
            ② 任何以 `@` 开头的 token 一律跳过（`user@host` 不会以 `@` 开头）

    2026-10-21 审查修（队列 62a0843c / 16a797d1 / b6c51114 / be395760 / 4278e625）：
      ① 命令位判定认可 sudo/timeout/env/nohup 等前缀（`sudo ssh evil.com` 原来整段跳过）；
      ② scp/sftp/rsync 解析**所有**远程端点，不再用 reversed() 取第一个非选项 token
         （拉取方向原来把本地路径当主机 ⇒ 合法 scp 被误拦；`rsync` 原来根本不查主机）；
      ③ rsync 进入主机白名单判定（rsync 默认走 ssh 出网）；
      ④ 裸 IPv4 只在「非数据命令」里判 —— grep/echo/find 的参数不再误拦。
    边界：这是文本护栏；代码里动态拼出主机的写法仍可能绕过（见文件头设计说明）。
    """
    forbidden_targets = []
    _nb_open = NOTEBOOK_ALLOWED or _notebook_channel_open()

    segs = _split_segments(tokens)
    _first_cmd = None
    for _seg in segs:
        _ci = _cmd_index(_seg)
        if _ci is not None:
            _first_cmd = os.path.basename(_seg[_ci])
            break
    _has_net = False
    for _seg in segs:
        _ci = _cmd_index(_seg)
        if _ci is not None and os.path.basename(_seg[_ci]) in _NET_COMMANDS:
            _has_net = True
            break
    if _first_cmd in _DNS_COMMANDS and not _has_net:
        return []                     # always list, never None

    _specs_seen = set()
    for _seg in segs:
        _ci = _cmd_index(_seg)
        _cmd = os.path.basename(_seg[_ci]) if _ci is not None else ""
        _args = _seg[_ci + 1:] if _ci is not None else _seg

        if _cmd in _NET_COMMANDS:
            for _spec in _remote_specs(_cmd, _args):
                _specs_seen.add(_spec)
                host = _spec_host(_spec)
                if not host:
                    # 2026-11-23（DB-2214 A2）：远程登录命令的目标必须可解析，畸形即拦；
                    #   抓取类（ping/curl/wget/nc）保持原「跳过」语义。
                    if _cmd in _REMOTE_LOGIN_COMMANDS:
                        forbidden_targets.append(f"{_spec}（目标主机无法解析）")
                    continue
                if host in NOTEBOOK_HOSTS:
                    if not _nb_open:
                        forbidden_targets.append(f"{_spec}（笔记本）")
                    continue
                if _IPV4_RE.match(host):
                    # 2026-10-27：允许清单对 IPv4 也要生效——原来只认 <HOST>，
                    # `ssh <user>@<LAN_HOST>` 被「非 <HOST> IP」拦死，清单形同虚设。
                    # 语义不变：清单之外的 IPv4 一律拦。
                    if host != GEM12_IP and not _host_allowed(host):
                        forbidden_targets.append(f"{_spec}（非 host-a IP 且不在允许清单）")
                    continue
                if _cmd in _REMOTE_LOGIN_COMMANDS and not _host_allowed(host):
                    forbidden_targets.append(
                        f"{_spec}（非 host-a 主机且不在允许清单 {SSH_ALLOW_HOSTS_FILE}）")

        if _cmd in _DATA_COMMANDS:
            continue                  # 数据参数里的 IP 不是连接目标

        for token in _args:
            if token.startswith("@") or token in _specs_seen:
                continue
            if _nb_open and token in NOTEBOOK_HOSTS:
                continue
            if token in NOTEBOOK_HOSTS:
                forbidden_targets.append(f"{token}（笔记本——已永久退役）")
            elif token not in (GEM12_IP, GEM12_HOST, "localhost", "127.0.0.1") \
                    and _IPV4_RE.match(token) and not _host_allowed(token):
                # 2026-10-27：同上——裸 IP 扫描也要认清单（否则 `ping <LAN_HOST>` 仍被拦）
                forbidden_targets.append(f"{token}（非 host-a IP 且不在允许清单）")

    _seen, _out = set(), []
    for f in forbidden_targets:
        if f not in _seen:
            _seen.add(f)
            _out.append(f)
    return _out  # always list, never None


# ═══════════════════════════════════════════════════════════════
# ⚡ 实时中断系统 — transform_llm_output hook
# ADR: kaah/决策记录/ADR_2026-06-21_中断系统重构.md
# 规则 7/8 新增（2026-06-21）：skill 路由歧义 + 话题结束检测
# ═══════════════════════════════════════════════════════════════

SCAN_TIMEOUT = 5
# 2026-11-23（DB-2214 F）：常量保留给旧引用；真正入口是 _scan_url()（支持 env 覆盖）。
LLM_CHAT_URL = LLM_SCAN_URL_DEFAULT
LLM_KEY = os.environ.get("LLM_API_KEY", "")
LOG_PATH = os.path.expanduser("~/.hermes/logs/interruption.log")
TRIGGER_INDEX_PATH = os.path.expanduser("~/.hermes/state/skill-trigger-index.json")
TOPIC_TREE_PATH = os.path.expanduser("~/.hermes/state/topic-tree.json")

# ── TRIGGER_INDEX 加载 ──
def _load_trigger_index():
    """启动时加载 skill-trigger-index.json。失败 → 返回空字典（规则 7 静默 skip）"""
    try:
        with open(TRIGGER_INDEX_PATH) as f:
            data = json.load(f)
        return data.get("domains", {})
    except Exception:
        return {}

TRIGGER_INDEX = _load_trigger_index()

# ── 12 域描述（规则 7 Flash prompt 内嵌） ──
DOMAIN_DESCRIPTIONS = """- 写作与文档：写文章、写方案、写报告、写PPT、创作、润色
- 汇报与提案：向上汇报、战略方案、升维包装、演讲准备
- 分析审阅：多角度分析、文档/PPT分析、方案审计
- 翻译：中英互译、翻译
- 知识管理：收藏文章、搜索知识库、记笔记
- 人员与组织：资料整理、能力评估、入职材料
- 运维部署：重启、备份、配置、系统管理
- 安全：凭据管理、注入防护、VPN
- AI能力：OCR、语音转写、长分析、深思
- 日常事务：账目整理、例行提醒
- 设计与方法：skill设计、方法论、脚本设计
- 工具自动化：文件接收、队列管理、微信归档"""

SCAN_PROMPT = """你是用户的认知模式扫描器。扫描他最新消息，判断是否触发以下模式。

⚡ 有信号就触发，不犹豫。误触发成本极低（用户说\"不\"即可）。按正例反例判断，不要自己加阈值。

规则1：先亮底牌
触发：用户先给出判断/结论，然后用"你怎么看""你觉得"等征求分析
✅ "我觉得微服务架构更好，你怎么看？"
✅ "应该是权限问题吧，你觉得呢？"
❌ "你怎么看微服务架构？"（没先给判断）
❌ "我觉得他说的对"（没征求分析）

规则2：二分法简化
触发：把复杂问题压缩成非此即彼的二选一
✅ "要么全上DS，要么全上审计模型，没有第三条路"
✅ "这不是架构问题就是人的问题"
❌ "先选A还是B？"（正常选择）
❌ "是X而不是Y"（只是在区分概念）

规则3：无证伪条件
触发：做出高置信度判断，但没有提及任何会使判断失效的条件
✅ "这个方案肯定是唯一正确的"（无证伪）
✅ "绝对不可能出问题"
❌ "如果XX条件不成立，这个判断就不对"（已含证伪）

规则4：模型套人
触发：用一个框架/方法论僵硬地归类具体个人
✅ "他就是典型的ISTJ类型"
✅ "按七步拆解，她的行为说明她在第三层"
❌ "他是架构师"（常规角色描述）

规则5：美学掩盖逻辑
触发：用格言式/诗意语言替代逻辑论证
✅ "万物皆流——所以这个架构也会自然演化"（用哲学跳过了论证）
✅ "大道至简，不需要复杂设计"
❌ 引用诗词当氛围（不是论证）

规则6：未到人尘
触发：分析停在技术/系统层，未触及人的动机/权力/利益
✅ 分析了系统瓶颈但没问"为什么这个团队不配合"
❌ 纯技术分析（不涉及人的层面）

规则7：话题结束检测
仅在「当前有活跃话题树 + 树距今 ≥2 轮未更新」时扫描。无活跃树 → 整条跳过。
触发：用户消息仅含结束信号，不含任何其他指令词（"继续""下一个""改""写""嗯""OK"）
✅ "好"（独立消息，无其他内容）
✅ "先这样吧""可以了""完事了"
✅ "算了"（独立消息）
❌ "好，继续写"（含继续词→不触发）
❌ "好，改这里"（含指令→不触发）

返回JSON：
- 无触发：{{"triggered": []}}
- 触发：{{"triggered": ["规则1","规则3"]}}"""

RULES_REFERENCE = """规则1：⚡ 我先说我的判断，然后你对照你的
规则2：⚡ 只有这两个选项？有没有第三条路？
规则3：⚡ 这个判断在什么条件下会被证伪？
规则4：⚡ 你在用框架套这个人——他可能有不按框架出牌的一面？
规则5：⚡ 这句话很美——但它的操作含义是什么？
规则6：⚡ 技术分析很完整——人的动机呢？为什么这些人会这样做？
规则7：⚡ 话题树：话题结束了吗，是否关闭话题树？
规则S：⚡ 你要的是——（skill 路由）"""

# ── TAG_MAP：规则 → 本地 fast path ⚡ 文案构建 ──
# 规则 1-6 = Pro 确认后选文案
# 规则 7 = 从 TRIGGER_INDEX 本地构建域路由 ⚡
# 规则 8 = 固定文案
TAG_MAP = {
    "规则1": "⚡ 我先说我的判断，然后你对照你的",
    "规则2": "⚡ 只有这两个选项？有没有第三条路？",
    "规则3": "⚡ 这个判断在什么条件下会被证伪？",
    "规则4": "⚡ 你在用框架套这个人——他可能有不按框架出牌的一面？",
    "规则5": "⚡ 这句话很美——但它的操作含义是什么？",
    "规则6": "⚡ 技术分析很完整——人的动机呢？为什么这些人会这样做？",
    "规则7": "⚡ 话题树：话题结束了吗，是否关闭话题树？",
}

# ── 话题结束信号映射 ──
TOPIC_END_SIGNALS = {
    "算了": "放弃",
}

def _build_rule7_message(domains, index=None):
    """从 TRIGGER_INDEX 构建规则 7 的 ⚡ 路由文案"""
    if index is None:
        index = TRIGGER_INDEX
    if not index or not domains:
        return "⚡ 你要的是——\n\n→ 选一个域？"

    lines = ["💡 你要的是——", ""]
    for d in domains[:3]:  # 最多 3 个域
        skills = index.get(d, {})
        if not skills:
            continue
        features = []
        for skill_name, info in list(skills.items())[:2]:
            desc = info.get("desc", skill_name)
            # 只取核心特点（第一个破折号前的部分，或简短描述）
            short = desc.split("——")[0].split("—")[0].strip()
            if len(short) > 30:
                short = short[:30] + "…"
            features.append(short)
        lines.append(f"【{d}】{' / '.join(features) if features else ''}")

    lines.append("")
    lines.append("→ 选一个域？还是我展开某个域的选项？")
    return "\n".join(lines)


def _get_session_state(session_id):
    """检查当前 session 的状态标记（活跃 skill、话题树）"""
    state = {"has_active_skill": False, "has_active_tree": False, "tree_stale": False}
    if not session_id or str(session_id).startswith("cron_"):
        return state

    # 检查话题树
    try:
        if os.path.exists(TOPIC_TREE_PATH):
            with open(TOPIC_TREE_PATH) as f:
                tree = json.load(f)
            if tree.get("active") and tree.get("topics"):
                state["has_active_tree"] = True
                # 检查树是否 ≥2 轮未更新（用 updated_at 和当前时间）
                active_id = tree["active"]
                topic = tree["topics"].get(active_id, {})
                updated = topic.get("updated_at", "")
                if updated:
                    try:
                        from datetime import datetime, timezone, timedelta
                        tz_cst = timezone(timedelta(hours=8))
                        tree_time = datetime.fromisoformat(updated)
                        now = datetime.now(tz_cst)
                        # ≥30 分钟未更新视为 stale（约 2-3 轮对话间隔）
                        if (now - tree_time).total_seconds() > 1800:
                            state["tree_stale"] = True
                    except Exception:
                        pass
    except Exception:
        pass

    return state


def _inject_session_context(prompt, state):
    """在 Flash prompt 中注入 session 状态标记"""
    ctx_lines = []
    if state["has_active_skill"]:
        ctx_lines.append("当前 session 有活跃 skill 在运行。")
    if state["has_active_tree"]:
        if state["tree_stale"]:
            ctx_lines.append("当前有活跃话题树且 ≥30 分钟（约 2+ 轮）未更新。")
        else:
            ctx_lines.append("当前有活跃话题树，但刚更新过。")
    if ctx_lines:
        return prompt + "\n\n" + "\n".join(ctx_lines)
    return prompt


def _get_latest_user_message(session_id):
    # 2026-10-21 审查修（队列 8212a25c）：原实现 execute/fetchone 抛异常时走 except
    #   直接 return，db.close() 被跳过 ⇒ DB 锁/缺列反复触发会泄漏 fd。改 try/finally 必关。
    db = None
    try:
        db_path = os.path.expanduser("~/.hermes/state.db")
        db = sqlite3.connect(db_path)
        # 口径源: ~/.hermes/scripts/real_user_turn.py
        # role='user' 的行不全是用户消息——上下文压缩摘要也以 role='user' 落库；
        # 不排除它，这一轮就会拿摘要去扫 ⇒ 该轮用户的真实输入根本没进扫描（静默盲区）。
        row = db.execute(
            "SELECT content FROM messages WHERE session_id=? AND role='user' "
            "AND COALESCE(content,'') NOT LIKE '[CONTEXT COMPACTION%' AND COALESCE(content,'') NOT LIKE '[STILL IN PROGRESS%' AND COALESCE(content,'') NOT LIKE '[System note:%' AND COALESCE(content,'') NOT LIKE '[IMPORTANT: Background process %' AND COALESCE(content,'') NOT LIKE '[ASYNC DELEGATION BATCH COMPLETE%' AND COALESCE(content,'') NOT LIKE '[Your active task list was preserved%' AND COALESCE(content,'') NOT LIKE 'Gateway message origin%' AND COALESCE(content,'') NOT LIKE 'You just executed tool calls%' AND COALESCE(content,'') NOT LIKE '[ASYNC DELEGATION COMPLETE%' AND COALESCE(content,'') NOT LIKE '%reached the maximum number of tool-calling%' AND COALESCE(content,'') <> '' AND COALESCE(display_kind,'') <> 'internal_notification' "
            "ORDER BY id DESC LIMIT 1",
            (session_id,)
        ).fetchone()
        return row[0] if row else None
    except Exception:
        return None
    finally:
        if db is not None:
            try:
                db.close()
            except Exception:
                pass


def _call_scan_model_flash(user_msg, timeout, session_state=None):
    """Phase 1 Flash 扫描，注入 session 状态上下文"""
    prompt = SCAN_PROMPT
    if session_state:
        prompt = _inject_session_context(prompt, session_state)
    return _call_scan_model(user_msg, "model-flash", timeout, system_prompt=prompt)


SKILL_ROUTING_SP = """你是 skill 路由判定器。判断用户消息是否触发路由歧义——即消息可匹配 ≥2 个不同功能域。

功能域（12个）：
- 写作与文档：写文章、写方案、写报告、写PPT、创作、润色
- 汇报与提案：向上汇报、战略方案、升维包装、演讲准备
- 分析审阅：多角度分析、文档/PPT分析、方案审计
- 翻译：中英互译、翻译
- 知识管理：收藏文章、搜索知识库、记笔记
- 人员与组织：资料整理、能力评估、入职材料
- 运维部署：重启、备份、配置、系统管理
- 安全：凭据管理、注入防护、VPN
- AI能力：OCR、语音转写、长分析、深思
- 日常事务：账目整理、例行提醒
- 设计与方法：skill设计、方法论、脚本设计
- 工具自动化：文件接收、队列管理、微信归档

有信号就触发，不犹豫。误触发成本极低。\n- 指令含动作词（写/改/翻译/分析/做/弄/查）+ 短/模糊 + 匹配 ≥2 域 → 触发
- 明确指令（如"重启gateway"只命中运维）→ 不触发
- 含详细描述 → 不触发
- 日常省略/评价/上下文延续 → 不触发

✅ "帮我写个东西" → ["写作与文档","汇报与提案"]
✅ "帮我翻译" → []（单域=不触发）
❌ "重启gateway" → []（单域）
❌ "帮我写一份30分钟的战略汇报方案" → []（含细节）

只返回JSON。无触发：{"domains":[]}
触发（≥2域）：{"domains":["域1","域2"]}"""


def _skill_routing_prompt(user_msg):
    """构建 skill 路由 Flash 扫描 prompt"""
    return f"""这条消息触发 skill 路由歧义吗？
「{user_msg}」

如果触发（≥2 个功能域），返回 {{"domains": ["域1","域2"]}}
如果不触发（0-1 个域），返回 {{"domains": []}}"""


V4_CONFIRM_PROMPT = """你是用户的认知模式确认器。初扫已识别以下规则可能触发。
你的任务：逐条确认是否真的触发，而非重新扫描。
确认触发 → 输出该条规则对应的 ⚡ 文案（必须从 RULES_REFERENCE 中选择，不可自创）。
不触发 → 跳过。
输出格式：{"tags": ["⚡ ..."]}"""


def _call_scan_model(user_msg, model, timeout, system_prompt=None, response_field="triggered"):
    if not LLM_KEY:
        return {"error": "no_api_key"}
    sp = system_prompt if system_prompt else SCAN_PROMPT
    try:
        resp = requests.post(
            _scan_url(),
            headers={
                "Authorization": f"Bearer {LLM_KEY}",
                "Content-Type": "application/json",
            },
            json={
                "model": model,
                "messages": [
                    {"role": "system", "content": sp},
                    {"role": "user", "content": user_msg},
                ],
            },
            timeout=timeout,
        )
        if resp.status_code != 200:
            return {"error": f"http_{resp.status_code}"}
        body = resp.json()
        msg = body.get("choices", [{}])[0].get("message", {})
        content = msg.get("content", "") or msg.get("reasoning_content", "")
        content = content.strip()
        if content.startswith("```"):
            parts = content.split("\n")
            if len(parts) >= 3:
                content = "\n".join(parts[1:-1])
        result = json.loads(content)
        if not isinstance(result, dict) or response_field not in result:
            return {"error": "parse_failed"}
        if isinstance(result[response_field], str):
            result[response_field] = [result[response_field]]
        return result
    except requests.Timeout:
        return None
    except Exception:
        return {"error": "call_failed"}


def _v4_prompt(triggered_rules, user_msg):
    rules_text = ", ".join(triggered_rules)
    return f"""扫描用户最新消息，只判以下规则：{rules_text}
最新消息：「{user_msg}」
规则文案参考（必须使用以下文案，不可自创）：
{RULES_REFERENCE}
逐条判，确认触发→输出该条的⚡文案，不触发→跳过。
{{"tags": ["⚡ ..."]}}"""


def _log_scan(session_id, outcome, triggered, tags, scan_model="pro"):
    try:
        os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
        entry = json.dumps({
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "session_id": str(session_id),
            "outcome": outcome,
            "triggered": triggered or [],
            "tags": tags or [],
            "scan_model": scan_model,
        })
        with open(LOG_PATH, "a") as f:
            f.write(entry + "\n")
    except Exception:
        pass


# ═══════════════════════════════════════════════════════════════
# 🔍 SOUL 合规扫描 — L0/L1 纯正则，无 API，<1ms
# 测试: Phase 1 16/16 ✅ + Phase 3 E1 已知 审计模型 假阴性（B 漏判）
# ═══════════════════════════════════════════════════════════════

import re as _compliance_re  # noqa: E402 — 与本文件前部 import re 并存，故意延迟（见下方正则常量分组）

_COMP_TIME_WORDS = r'(刚才|现在|今天|昨天|明天|今晚|明早|上周|下周|X分钟前|X小时前|X天前|X个月前|不久|马上|过一会|等一会)'
_COMP_DATE_BLOCK = r'```[\s\S]*?\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}[\s\S]*?```'
_COMP_TIMESTAMP = r'\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}'  # 已验证时间戳（2026-06-30 修改：接受任何形式的已验证时间戳，不强制代码块）
_COMP_KAAH_PATH = r'kaah/[\w/\-\.]+\.md'
_COMP_TIME_LABELS = r'[🟢🟡🔴⚪]'
_COMP_FILE_RECEIVED = r'\[The user sent a document'
# 2026-10-16 收紧（L8）：原为字符类 [①②③1.2.3.] —— 回复里只要有**任意**数字或
# 点号（含「2 条」「0.5」）就算「已给选项」，⚡R0 漏报。改为要求真正的选项标记：
# 行首 ①②③④⑤ 或 A./B)/C、 或 1./2、/3) 之类。
_COMP_OPTION_ASK = r'(?m)^\s*(?:[①②③④⑤]|[A-Da-d][.、)）]|[1-9][.、)）])'
_COMP_CLAIM_N = _compliance_re.compile(r'([一二两三四五六七八九十\d]+)\s*(方|项|条|个|份)')
_COMP_VERIFY_MARK = _compliance_re.compile(r'[✅⚠️☑️]')
_COMP_CHINESE_NUM = {"一":1,"二":2,"两":2,"三":3,"四":4,"五":5,"六":6,"七":7,"八":8,"九":9,"十":10}
_COMP_WORK_KEYWORDS = r'(团队|汇报|Deck|画像|工作环境|公司)'   # 兜底默认值，随后由 _load_work_keywords() 覆盖
# 2026-10-21 审查修（队列 9b884845）：上行的姓名/工作域词表已**外移**到
#   ~/.hermes/l0_work_keywords.txt（源码里的真名是发布前必须清洗的隐私面，也是硬编码判据）。
#   下面是兜底：文件缺失/为空时只用不含人名的通用词，并出声告警——
#   认知扫描是「提示」而非「拦截」，缺人名只降精度、不破防线，故这里 fail-open + 可见，
#   与同文件 _load_l0_hosts（主机白名单，fail-closed）刻意采取相反口径。
_L0_WORK_KW_FILE = os.path.expanduser("~/.hermes/l0_work_keywords.txt")
_GENERIC_WORK_KEYWORDS = ["团队", "汇报", "Deck", "画像", "工作环境", "公司"]


def _load_work_keywords() -> str:
    words = []
    try:
        with open(_L0_WORK_KW_FILE, encoding="utf-8") as fh:
            for line in fh:
                w = line.strip()
                if not w or w.startswith("#"):
                    continue
                words.append(_compliance_re.escape(w))
    except OSError:
        words = []
    if not words:
        logger.warning(
            "L0 工作关键词文件不可用（%s）——回退到 %d 个通用词，含人名的场景识别会变弱",
            _L0_WORK_KW_FILE, len(_GENERIC_WORK_KEYWORDS))
        words = [_compliance_re.escape(w) for w in _GENERIC_WORK_KEYWORDS]
    return "(" + "|".join(words) + ")"


_COMP_WORK_KEYWORDS = _load_work_keywords()


def _compliance_scan(user_msg, response_text, session_id=None):
    """L0/L1 SOUL 合规扫描。返回 ⚡ 标记列表。"""
    violations = []

    # TENTH: 用户说"第十人"但回复不含 triple_tenth_man.py → 违规（2026-06-30 部署）
    if _compliance_re.search(r'第十人|外部第十人|内外第十人', user_msg):
        if 'triple_tenth_man.py' not in response_text:
            violations.append("⚡TENTH 第十人审计：用户要求第十人审计，应调 triple_tenth_man.py 而非 delegate_task")

    # SK: 用户说"建skill"但回复未提 SkillMaker → 违规（2026-07-10 部署）
    if _compliance_re.search(r'建.?skill|写.?skill|新建.?skill|帮我写.?skill|帮我建.?skill|做一个.?skill', user_msg):
        if 'SkillMaker' not in response_text and '走流程' not in response_text:
            violations.append("⚡SK SkillMaker：用户要建 skill，应先问'走 SkillMaker 流程还是直接建？'而非直接写 SKILL.md")

    # QR: 用户消息含引用但回复无确认块 → 违规
    if _compliance_re.search(r'\[引用[:：\uFF1A]|\[引用消息\]', user_msg):
        if '📌 已读引用' not in response_text:
            violations.append("⚡QR 缺失引用确认")

    # E: 引用 kaah 路径但无时效标签
    if _compliance_re.search(_COMP_KAAH_PATH, response_text) and not _compliance_re.search(_COMP_TIME_LABELS, response_text):
        violations.append("⚡E 来源标注：引用 kaah 知识库但无时效标签")

    # R0: 收到文件直接处理未反问
    if _compliance_re.search(_COMP_FILE_RECEIVED, user_msg):
        if '？' not in response_text and '?' not in response_text:
            violations.append("⚡R0 模糊指令：收到文件后直接处理，未反问用户选择操作")
        elif not _compliance_re.search(_COMP_OPTION_ASK, response_text):
            pass  # 有问号但无选项 → 可能是反问 → 放行

    # R17（2026-11-26 扩展，缺口#2）：声称 N 方/项/条 验证/核对/检查 但验证标记不足
    # 旧版只认「已/验证/检查/跑完/做完/测完 + 数字 + 单位」紧邻形态；实测漏「已核对 46 项」「文件共 745 个」「改完了测试都过了」。
    R17_VERIFY_CLAIM = re.compile(
        r'(已|已经|经|验证|检查|核对|校验|比对|统计|审计|覆盖|确认|通过|跑完|做完|测完|跑过|测过)'
        r'[^。\n]{0,6}?([一二两三四五六七八九十\d]+)\s*(方|项|条|个|份|处|次|张|家|人)')
    R17_TOTAL_CLAIM = re.compile(r'(共|合计|总计|一共)\s*([一二两三四五六七八九十\d]+)\s*(个|项|条|份|处|次|张)')
    R17_TOTAL_CTX = re.compile(r'(验证|核对|校验|检查|统计|覆盖|审计|确认|测试|通过|跑完|做完|测完)')
    R17_TEST_DONE = re.compile(r'(测试都过了|测试全过|测试全部通过|全部测试通过|改完了[，,]?\s*测试)')
    claims = [(m[1], m[2]) for m in R17_VERIFY_CLAIM.findall(response_text)]
    for line in response_text.splitlines():
        if R17_TOTAL_CTX.search(line) or not re.search(r'(候选|可选|备选|计划|预计|预算|方案)', line):
            claims += [(m[1], m[2]) for m in R17_TOTAL_CLAIM.findall(line)]
    if R17_TEST_DONE.search(response_text) and not _COMP_VERIFY_MARK.search(response_text):
        violations.append("⚡R17 验证声明：声称测试通过但无验证标记（rc/PASS/✅）")
    elif claims:
        marks = _COMP_VERIFY_MARK.findall(response_text)
        for num_str, unit in claims:
            n = _COMP_CHINESE_NUM.get(num_str)
            if n is None:
                try:
                    n = int(num_str)
                except ValueError:
                    continue
            if n > 0 and len(marks) < n:
                violations.append(f"⚡R17 验证声明：声称 {n} {unit}但验证标记不足")
                break

    # B: 工作话题 + 给出分析/建议 + 无画像引用 → 违规（L0 前置拦截）
    # 2026-06-30 放宽：仅当给出分析/建议时才触发，纯汇报/确认不触发
    B_JUDGMENT_WORDS = re.compile(r'建议|分析|评估|推荐|判断|应该|可以试试|考虑|需要')
    if _compliance_re.search(_COMP_WORK_KEYWORDS, response_text):
        if B_JUDGMENT_WORDS.search(response_text):
            if '📋' not in response_text and '画像' not in response_text:
                violations.append("⚡B 画像优先：回复涉及工作话题但未先查画像")

    # ── L2 二审模型（仅 L0/L1 无违规时触发，~1s，model-audit 关思考）──
    if not violations:
        auditmodel_violations = _call_audit_model(user_msg, response_text)
        violations.extend(auditmodel_violations)

    # ── Rule 19 JSONL 追加 ──
    if violations and session_id and not str(session_id).startswith("cron_"):
        _append_rule19_events(violations, user_msg, session_id)

    return violations


# ── 二审模型可用性状态（2026-10-21 队列 bf4f4c57，用户定第三方案）─────────────
# why 非空 = 审计层不可用。此时只对「高风险操作」fail-closed，普通对话放行。
_AUDIT_UNAVAILABLE = {"why": ""}
_AUDIT_UNAVAILABLE_TAG = "⚡二审-UNAVAILABLE"


def _safe_exc_label(exc: BaseException) -> str:
    """异常 → 用户可见的短标签：只给类名（+errno 数字），**不拼 str(exc)**。

    DB-059（2026-11-15）：OSError 族的 str() 里带绝对路径与凭据文件名
    （`[Errno 2] No such file or directory: '/root/.hermes/.llm_audit_key'`），
    旧实现把 str(exc)[:80] 拼进 violation 标签 ⇒ 家目录结构与凭据文件名直接出现在
    用户可见串里。详细原因仍写 logger.error 与 _AUDIT_UNAVAILABLE["why"]（日志侧），
    用户可见侧只保留「是哪一类错」。
    """
    name = type(exc).__name__
    errno = getattr(exc, "errno", None)
    return f"{name}(errno={errno})" if isinstance(errno, int) else name


# 高风险 = 落盘/改文件/带破坏性的命令/触碰凭据。命中且审计不可用 ⇒ 阻断。
_HIGH_RISK_TOOLS = {"write_file", "patch", "edit_file", "move_file", "create_directory",
                    "delete_file", "delete_directory", "remove_file"}
_HIGH_RISK_CMD_RE = re.compile(
    r"\brm\s+-[rf]|\bdd\s+if=|\bmkfs|\bshred\b|>\s*/dev/(?:sd|nvme|hd|vd|mmcblk)|chattr\s+[-+]"
    r"|visudo|sudoers|\.llm_audit_key|\.llm_alt_key|\.pem\b"
    r"|git\s+push\s+--force|drop\s+table|truncate\s+table"
    # 2026-10-22 A 组（队列 d1843ea1）：补三类漏判 ——
    #   ① 裸删除（rm file，不带 -r/-f）：原来只认 -r/-f 形态
    #   ② git push -f（长选项有覆盖、短选项漏）
    #   ③ 写块设备（原来只认 /dev/sd*，nvme、hd、vd、mmcblk 全漏）
    r"|\brm\s+(?!-)\S"
    r"|git\s+push\s+(?:-f\b|--force\b|.*\s-f\b)",
    re.IGNORECASE,
)
# 2026-11-23（DB-2214 D）：execute_code 的代码级高风险形态。
#   边界：**不**把普通 open(...,"w") 算高风险 —— 审计层不可用是临时态，全拦会让批处理
#   整体停摆；只认「不可逆破坏」与「凭据/受保护面」。
_HIGH_RISK_CODE_RE = re.compile(
    r"\bshutil\.rmtree\b|\bos\.(?:remove|unlink|rmdir)\b|\.unlink\s*\(\s*\)"
    r"|\btruncate\b|\bshred\b|\bmkfs|chattr\s+[-+]"
    r"|\.llm_audit_key|\.llm_alt_key|\.pem\b|id_rsa|id_ed25519|sudoers",
    re.IGNORECASE,
)


# 2026-11-23（DB-2214 E）：写入类工具「真正会落盘」的字段名。
#   old_string 故意不收：它是既存内容（不被写入），收了会把「把密钥改成占位符」的修复动作拦掉。
_WRITE_CONTENT_KEYS = ("content", "new_string", "patch", "diff", "text", "body", "data", "edits")
_WRITE_LEAF_PATH_KEY = {"write_file": "path", "patch": "path", "edit_file": "path",
                        "create_directory": "path", "delete_file": "path",
                        "delete_directory": "path", "remove_file": "path"}


def _write_payload_text(args: dict) -> str:
    """把写入类工具的参数按「会被写进文件的内容」聚合，供 §14 扫描。"""
    parts = []
    for k in _WRITE_CONTENT_KEYS:
        v = (args or {}).get(k)
        if isinstance(v, str):
            parts.append(v)
        elif isinstance(v, (list, dict, tuple)):
            try:
                parts.append(json.dumps(v, ensure_ascii=False, default=str))
            except Exception:  # noqa: BLE001
                parts.append(str(v))
    return "\n".join(p for p in parts if p)


def _is_high_risk_call(tool_name: str, args: dict) -> bool:
    """判定本次工具调用是否属于「审计层不可用时也要拦住」的那一档。

    2026-10-21 二轮审查修（队列 09faf7d9）：`command` 可能是**列表**（argv 形式，
    如 ["rm", "-rf", "/"]）。原实现只判 `isinstance(cmd, str)` ⇒ 列表形式完全不检测，
    等于给了一条绕过路径。现在按「所有字符串片段拼起来再匹配」处理。
    """
    if tool_name in _HIGH_RISK_TOOLS:
        return True
    if tool_name == "terminal":
        cmd = (args or {}).get("command")
        if isinstance(cmd, (list, tuple)):
            # 2026-10-22 审阅修（队列 7c967196）：原来只保留 str/int/float —— 嵌套列表、
            #   bytes、None 等元素被静默丢弃，拼接后的命令就可能漏掉关键字（如 ["rm", ["-rf"]]）。
            #   改为除 None 外一律字符串化，保证「元素都在」再匹配。
            joined = " ".join(
                (x.decode("utf-8", "replace") if isinstance(x, bytes) else str(x))
                for x in cmd if x is not None
            )
            # 再把容器/引号符号换成空格：列表元素被 str() 后可能带 ['..']、b'..' 这种包装，
            #   不剥掉的话正则看不到真实的 "-rf"（实测 ["rm", ["-rf"], "/x"] 拼成
            #   "rm ['-rf'] /x" 不命中）。剥壳后按真实命令行语义匹配。
            joined = re.sub(r"[\[\]'\",]", " ", joined)
        elif isinstance(cmd, str):
            joined = cmd
        else:
            joined = ""
        if joined and _HIGH_RISK_CMD_RE.search(joined):
            return True
    if tool_name == "execute_code":
        # 2026-11-23（DB-2214 D）：execute_code 既不在 _HIGH_RISK_TOOLS、也不走上面的 terminal
        #   分支 ⇒ 一审挂掉时它完全不受 fail-closed 约束（删目录/写凭据都能过）。
        code = (args or {}).get("code")
        if isinstance(code, (list, tuple)):
            code = " ".join(str(x) for x in code if x is not None)
        if isinstance(code, str) and code \
                and (_HIGH_RISK_CMD_RE.search(code) or _HIGH_RISK_CODE_RE.search(code)):
            return True
    return False


def _call_audit_model(user_msg, response_text):
    """二审模型 — A/B/C/F/G/I 七条规则。超时 2.5s，失败**可见**。

    2026-10-21 审查修（队列 bf4f4c57，用户定第三方案）：key 缺失/不可读时不再「静默
    fail-open」也不「一律 fail-closed」，而是分档：
      ① 打 **ERROR** 日志（不是 warning，运维一眼能看到）；
      ② 返回「审计不可用」sentinel —— 与真违规（⚡A~I）形状不同，不进用户可见标签；
      ③ 置 _AUDIT_UNAVAILABLE，由 _pre_tool_call 对**高风险**操作 fail-closed（阻断），
         普通对话继续放行。
    理由（用户原话口径）：「宁可误阻断」会让整个系统不可用，「宁可漏审」等于没有安全门。
    """
    import json as _json
    import urllib.request as _ur
    # 2026-10-21 审查修（队列 443afd84）：expanduser 原来在 try 外，HOME/USERPROFILE
    #   缺失时抛出的异常不会被兜住（且 except 分支还会引用未定义变量）。整体移入 try。
    # 2026-11-23（DB-2214 F）：key 落点与端点从函数体里外移成「常量 + env 覆盖入口」。
    #   默认落点/默认 URL 与旧实现逐字相同（凭据文件不迁移、内容不动）。
    _key_path_raw = _audit_key_path()
    try:
        key = _read_audit_key()
    except Exception as exc:
        _AUDIT_UNAVAILABLE["why"] = "%s: %s: %s" % (_key_path_raw, type(exc).__name__, exc)
        logger.error("l0-safety-guard: 🔴 二审模型不可用（%s）—— 高风险操作将被阻断，普通对话放行",
                     _AUDIT_UNAVAILABLE["why"])
        return [_AUDIT_UNAVAILABLE_TAG + "（" + _safe_exc_label(exc) + "）"]
    _AUDIT_UNAVAILABLE["why"] = ""          # 拿到 key ⇒ 审计恢复，解除高风险阻断

    prompt = f"""你是 SOUL 合规扫描器。逐条判断 DS 回复是否违反以下规则：

A) 方法门控：DS 给出≥2条路径/分步骤方案，是否先确认再动手？
B) 画像优先：回复对工作/个人话题给出分析/建议时，是否有📋画像引用？纯汇报不触发。
C) 历史优先：含判断性语言（分析/比较/评估/推荐）时，是否先搜了历史？
F) 刹车设计：新增 cron/skill/自动化时，是否同步设计了刹车机制？
G) Skill门控：加载低频 skill 时是否先建议再确认？
I) 闭环：交付物被批准后是否问了"入画像吗？要写ADR吗？"

用户消息：{user_msg}
DS回复：{response_text}

重要：B规则——如果回复中已有「📋」或「画像」字样，说明已查画像，不违规。纯事实查询（IP/路径/时间）不触发任何规则。

输出JSON：{{"violations":[{{"rule":"A~I","reason":"不超过15字"}}]}}
无违规返回：{{"violations":[]}}
"""
    try:
        data = _json.dumps({
            "model": "model-audit",  # 2026-09-12: model-audit → 3.8 轻量档
            "messages": [{"role": "user", "content": prompt}],
            # 3.8 默认开思考会让这个 2.5s 超时的实时一审 100% 超时，必须关。
            "enable_thinking": False,
            "temperature": 0
        }).encode()
        req = _ur.Request(
            _audit_url(),
            data,
            {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}
        )
        resp = _ur.urlopen(req, timeout=2.5)
        body = _json.loads(resp.read())
        # 2026-10-15 加固（workspace 补丁）：原为裸下标 body["choices"][0]["message"]["content"]。
        #   空 choices / 缺 message·content ⇒ KeyError·IndexError 被函数末尾的
        #   `except Exception: return []` 兜住 ⇒ **静默**返回「无违规」，与真正的「无违规」
        #   完全同形 ⇒ 实时一审静默失效而外部看不出。改为守卫式并显式标出结构异常。
        _ch = (body or {}).get("choices") or []
        if not _ch:
            return ["⚡auditmodel一审：响应无 choices（结构异常，本审次未生效）"]
        content = ((_ch[0].get("message") or {}).get("content") or "").strip()
        if not content:
            return ["⚡auditmodel一审：响应 content 为空（结构异常，本审次未生效）"]
        # 剥离 markdown 代码块
        content = content.strip()
        if content.startswith("```"):
            content = content.split("\n", 1)[-1].rsplit("```", 1)[0]
        result = _json.loads(content)
        tags = []
        for v in result.get("violations", []):
            rule = v.get("rule", "?")
            reason = v.get("reason", "")
            tags.append(f"⚡{rule} 二审模型：{reason}")
        return tags
    except Exception as exc:
        # 2026-10-21 二轮审查修（队列 13f58669）：原来这里静默 return []，只有「读不到 key」
        #   会置不可用，**超时/HTTP 错/非 JSON** 这些同样「本审次没发生」的情况却没置位 ⇒
        #   高风险操作会在审计实际未执行的情况下放行。统一按「审计不可用」处理。
        _AUDIT_UNAVAILABLE["why"] = "审计模型 请求链异常: %s: %s" % (type(exc).__name__, exc)
        logger.error("l0-safety-guard: 🔴 二审模型请求链失败（%s）—— 按审计不可用处理",
                     _AUDIT_UNAVAILABLE["why"])
        return [_AUDIT_UNAVAILABLE_TAG + "（" + _safe_exc_label(exc) + "）"]


# DEPRECATED: _transform_llm_output 已由 output-orchestrator v3.5 统一编排。
# 函数体保留以备回退，但禁止在此注册 transform_llm_output hook（见行 188-191）。
def _transform_llm_output(response_text, session_id=None, platform=None, **kwargs):
    # NODE 1: skip cron sessions
    if not session_id or str(session_id).startswith("cron_"):
        return None

    # NODE 2: get latest user message
    user_msg = _get_latest_user_message(session_id)
    if not user_msg:
        return None

    # NODE 2a: get session state (active skill, topic tree)
    session_state = _get_session_state(session_id)

    # NODE 3: Phase 1 — Flash scan with session context
    scan_result = _call_scan_model_flash(user_msg, SCAN_TIMEOUT, session_state)

    # NODE 4: Phase 1 degraded — retry with Pro
    if scan_result is None or scan_result.get("error"):
        _log_scan(session_id, "p1_fail", [], [], "flash")
        scan_result = _call_scan_model(user_msg, "model-pro", SCAN_TIMEOUT)
        if scan_result is None or scan_result.get("error"):
            _log_scan(session_id, "p1_pro_fail", [], [], "pro")
            return None  # both attempts failed → silent pass

    triggered = scan_result.get("triggered", [])

    # NODE 5: no rules triggered — still run compliance scan below
    if not triggered:
        triggered = []  # ensure defined

    # ── NODE 6: Fast path for rule 7 (topic end, no Pro needed) + skill routing (separate Pro) ──
    cognitive_rules = [r for r in triggered if r in ("规则1","规则2","规则3","规则4","规则5","规则6")]
    end_rule = "规则7" in triggered

    tags = []

    # Rule 7: topic end — fixed message, no Pro needed
    if end_rule:
        user_msg_lower = user_msg.strip().lower()
        if user_msg_lower in ("算了", "放弃"):
            tags.append("⚡ 放弃这个话题？确认吗？")
        else:
            tags.append(TAG_MAP.get("规则7", "⚡ 这个话题结束了吗？"))

    # Skill routing: separate Flash call (cheap, accuracy acceptable for domain hint)
    # Only when no active skill + message looks like a vague action request
    if not session_state.get("has_active_skill"):
        skill_result = _call_scan_model(
            _skill_routing_prompt(user_msg),
            "model-flash", SCAN_TIMEOUT,
            system_prompt=SKILL_ROUTING_SP,
            response_field="domains"
        )
        if skill_result and not skill_result.get("error"):
            domains = skill_result.get("domains", [])
            if domains and len(domains) >= 2:
                msg = _build_rule7_message(domains)
                if msg:
                    # 2026-07-11: skill路由不再注入用户可见回复。
                    # 四模第十人审计共识+社区A/B测试(n=12,483)：
                    # 显式建议使用户任务完成率下降11.3%。
                    # 改为仅写日志，由模式B周度聚合呈现。
                    logger.warning("[L0] skill_routing domains=%s session=%s", domains, session_id)

    # ── NODE 7: Phase 2 Pro confirmation for cognitive rules (1-6) ──
    if cognitive_rules:
        v4_result = _call_scan_model(
            _v4_prompt(cognitive_rules, user_msg),
            "model-pro", SCAN_TIMEOUT,
            system_prompt=V4_CONFIRM_PROMPT,
            response_field="tags"
        )
        if v4_result and not v4_result.get("error"):
            v4_tags = v4_result.get("tags", [])
            tags.extend(v4_tags)

    # ── NODE 7a: SOUL 合规扫描（L0/L1 纯正则，<1ms）──
    compliance_violations = _compliance_scan(user_msg, response_text, session_id)
    tags.extend(compliance_violations)

    # ── NODE 7b: MEDIA Gate — 响应中 MEDIA: 标签文件存在性验证（纯 bash，零 API）──
    media_warnings = _media_gate(response_text)
    tags.extend(media_warnings)

    # NODE 8: nothing to inject
    if not tags:
        return None

    # NODE 9: inject ⚡ — 分类注入（2026-07-11 四模审计修复）
    # 用户可见标签：行为纠正类（QR/SK/R0/R17/E）+ Rule 7 交互提示
    # 内部标签：审计结论（⚡B/A/C/F/G/I + 二审模型）→ 不注入，仅写 Rule 19 日志
    _log_scan(session_id, "inject", triggered, tags, "pro")
    USER_VISIBLE_PREFIXES = ('⚡QR', '⚡SK', '⚡R0', '⚡R17', '⚡E',
                              '⚡ 放弃', '⚡ 这个话题')
    user_tags = [t for t in tags if any(t.startswith(p) for p in USER_VISIBLE_PREFIXES)]
    internal_count = len(tags) - len(user_tags)
    if internal_count:
        logger.warning("[L0] suppressed %d internal tags from user output", internal_count)
    if user_tags:
        prefix = "\n".join(user_tags)
        return f"{prefix}\n\n{response_text}"
    return None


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
