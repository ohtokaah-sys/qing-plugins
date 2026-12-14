# 自 __init__.py L1-385 无损搬移（S1：主机清单/路径归一/NAS/备份判定）。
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
            # reason: 留痕模块不可用时只放弃留痕，不改变「无 PyYAML 则按空规则处理」的判定
                pass  # reason: 留痕模块不可用时只放弃留痕，不改变「返回空规则」这个判定
        return {}


if yaml is None:
    yaml = _YamlAbsent()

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
# 2026-12-13：配置键改中性名（prod_ip/prod_host），公开源码不再出现主机标识。
#   已部署的私有 l0_hosts.yaml 若仍用旧键名，prod_* 缺失时按通用规则回读：
#   从同一份配置里按 key 排序，取第一个非空的 *_ip / *_host（排除 neutral 键）。
_L0_HOST_KEYS = ("prod_ip", "prod_host", "notebook_ip", "notebook_host")


def _generic_host_fallback(data: dict, suffix: str) -> str:
    """prod 键缺失时，取同后缀的第一个非空旧键值（不依赖具体主机名）。

    排除中性配置键 prod_* / notebook_*；按 key 排序保证 YAML 键序不同也不漂移。
    """
    for key in sorted(k for k in data if isinstance(k, str)):
        if not key.endswith(suffix) or key.startswith(("prod_", "notebook_")):
            continue
        value = data.get(key, "")
        if value:
            return str(value)
    return ""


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
    # reason: 仅记录日志，不改变后续流程（旁路降级）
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
    for key, suffix in (("prod_ip", "_ip"), ("prod_host", "_host")):
        if not out[key]:  # 中性键缺失 → 通用旧键兜底（兼容已部署的私有配置）
            out[key] = _generic_host_fallback(data, suffix)
    missing = [k for k, v in out.items() if not v]
    if missing:
        logger.error("l0-safety-guard: %s 缺少字段 %s → 对应主机按未知处理（fail-closed）",
                     _L0_HOSTS_FILE, missing)
    return out


_L0_HOSTS = _load_l0_hosts()
PROD_IP = _L0_HOSTS["prod_ip"]
PROD_HOST = _L0_HOSTS["prod_host"]
NOTEBOOK_IP = _L0_HOSTS["notebook_ip"]
NOTEBOOK_HOST = _L0_HOSTS["notebook_host"]

# 旧符号名兼容（PEP 562）：下游仍 import 旧名（<主机大写>_IP / <主机大写>_HOST）时，运行时
# 映射到配置里的生产主机常量。
# 原实现是 {"<字面主机名>_IP": ...} 字典——公开源码里落主机标识，而且字符串常量会原样留在
# .pyc 里（strings 一行就还原，拆串等于没拆）。现在前缀由配置的 prod_host 推导、后缀走白名单：
# 源码与字节码都不含具体主机名；前缀对不上（例如拼错成别的名字）仍然 AttributeError，
# 不会静默返回生产地址。
_LEGACY_RX = re.compile(r"^([A-Z][A-Z0-9]{1,15})_(IP|HOST)$")


def __getattr__(name):
    m = _LEGACY_RX.match(name)
    host = str(PROD_HOST or "").strip()
    if m and host and m.group(1) == host.upper().replace("-", ""):
        return PROD_IP if m.group(2) == "IP" else PROD_HOST
    raise AttributeError(name)


def _load_extra_hosts() -> set:
    """额外受管主机（多主机）。fail-closed：读不到就是空集，不影响既有拦截。"""
    try:
        with open(_L0_HOSTS_FILE, "r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
    except Exception:  # noqa: BLE001
    # reason: NAS 路径规则读不到返回空集：内置判据仍在，附加规则缺失不影响拦截主链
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
# 起因：外部协作环境的 Windows 客户端只能在 Windows 上构建，<HOST> 无法跨平台打包；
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
    "确需 UAT 通道时，请人工在 <生产主机> 上执行："
    "touch ~/.hermes/state/notebook-channel-allow"
)

# ── §1 SSH 目标白名单（2026-10-16 加固，审查发现 S18）──
# 原实现只拦「字面 IPv4 非 <HOST>」与笔记本常量，域名/主机名静默放行
# （ssh user@evil.example.com）→ 白名单 fail-open。现只对 ssh/scp/sftp 的
# **目标主机**做白名单约束（curl/wget 等抓取类不受限，本就该连外网）。
SSH_ALLOW_HOSTS_FILE = os.path.expanduser("~/.hermes/state/ssh-allow-hosts")
# 2026-10-21 审查修（队列 a0cc2753/fb8b509d）：内置白名单不写主机名——
#   <HOST> 的值由 _L0_HOSTS（PROD_HOST）提供、_host_allowed 已单独放行。
#   在执法者本体里再写一份字面量既重复，也留下内网主机标识。
SSH_ALLOW_HOSTS_BUILTIN = {"localhost", "127.0.0.1", "github.com"}


def _host_allowed(host: str) -> bool:
    """ssh/scp/sftp 目标主机是否在白名单（内置 + ~/.hermes/state/ssh-allow-hosts）。"""
    h = _normalized_host(host)
    if not h:
        return False
    if h in SSH_ALLOW_HOSTS_BUILTIN or h in (PROD_IP, PROD_HOST):
        return True
    if NOTEBOOK_ALLOWED and h in NOTEBOOK_HOSTS:
        return True   # 2026-10-18 永久授权：笔记本可作为 ssh/scp/sftp 目标
    return _allow_file_matches(h)


def _normalized_host(host):
    """归一主机名；空 / 以连字符开头 ⇒ 返回空串（调用方一律 fail-closed）。"""
    h = (host or "").strip().lower().strip("[]")
    if not h:
        # 2026-11-20（t_1e7acdbb/N1）：空主机不再 fail-open ——「解析失败」不等于「无需检查」，
        #   空主机=命令畸形 ⇒ 拦。旧写法 `if not h or h.startswith("-"): return True` 是 N1 病根。
        return ""
    if h.startswith("-"):
        # 2026-11-23（DB-2214 A1）：原 `return True` 把「目标解析出 -oProxyCommand=…」当成
        #   无需检查（连字符 ⇒ 放行）⇒ 白名单可绕过。合法目标主机不可能以连字符开头，
        #   一律 fail-closed。
        return ""
    return h


def _allow_file_matches(h):
    """state/ssh-allow-hosts 逐行匹配（`*.x.y` 通配或全等）；读不到 ⇒ 不匹配。"""
    try:
        with open(SSH_ALLOW_HOSTS_FILE, encoding="utf-8") as f:
            for line in f:
                if _allow_pat_matches(line, h):
                    return True
    except OSError:
        pass
    return False


def _allow_pat_matches(line, h):
    """单行规则匹配（注释/空行跳过）。"""
    pat = line.strip().lower()
    if not pat or pat.startswith("#"):
        return False
    if pat.startswith("*."):
        if h.endswith(pat[1:]):
            return True
        return False
    return pat == h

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

# 前缀（`sudo ssh ...`/`timeout 5 ssh ...` 原来会让命令位判定落空 ⇒ 白名单被跳过）
_CMD_PREFIXES = {"sudo", "timeout", "env", "nice", "ionice", "nohup", "command", "time",
                 "stdbuf", "watch", "exec"}
