"""判据表加载 + 根目录解析（自 __init__.py L1-185 无损搬移）。"""
"""
destructive-gate v3 — 破坏性操作门禁 + 技术强制层（root 域配置 + fail-secure + 随机码 override）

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
from pathlib import Path
from datetime import datetime
from typing import Any, Optional
try:
    import yaml  # optional: 无 PyYAML 时走随仓 patterns.json 镜像
except ImportError:  # pragma: no cover - 干净环境分支
    yaml = None

logger = logging.getLogger(__name__)

# ── root 域配置（AI 不可写，root:root 0444 + chattr +i）──
# 2026-12-24 G3：root 域可用 env 覆盖（便携安装/夹具不读本机 /etc）；缺省仍为 root:root 0444 的 /etc 布局
# 2026-12-24 G3/review：root 域默认=包内 patterns（便携/夹具 hermetic）；host 的 /etc 覆盖必须显式设 HERMES_DG_ROOT_DIR
ROOT_DIR = Path(os.environ.get("HERMES_DG_ROOT_DIR") or Path(__file__).resolve().parents[1])
ROOT_PATTERNS = ROOT_DIR / "patterns.yaml"
ROOT_FLAG = ROOT_DIR / "risk_enabled.flag"
LOCAL_PATTERNS = Path(__file__).resolve().parents[1] / "patterns.yaml"  # 包根（本文件在 rules/ 下）
# 迭代10-T2：唯一可信根 accessor 在 rules/trustroot.py（passwd 锚定，不读 HERMES_HOME/HOME）。
# 这里只做名字兼容再导出，不再有第二份实现。
from .trustroot import hermes_home as _hermes_root


OVERRIDE_LOG = Path(os.environ.get("HERMES_RISK_OVERRIDE_LOG") or os.path.join(_hermes_root(), "state", "risk_overrides.log"))
_FS_CHECK_OFF = os.environ.get("DESTRUCTIVE_GATE_FS_CHECK_OFF", "").lower() in ("1", "true", "yes")

# 随机码配置
OVERRIDE_CODE_LEN = 6
OVERRIDE_TTL_SECONDS = 600  # 10 分钟（用户指定；2026-10-10 中性化，不再写具体人名）
OVERRIDE_MAX_ATTEMPTS = 5
# 当前待确认的 override 请求（进程内状态）
_pending_override: dict[str, dict] = {}  # code -> {cmd_hash, expires_at, attempts, cmd_preview}


def _unavailable_rules():
    """判据库不可用时的兜底规则集（fail-closed，只拦写入/执行类工具）。

    历史实现里三条失败路径都是 `return []`（=零规则=全部放行），属真 fail-open：
    ① 无 patterns 文件 ② 两源解析均失败 ③ 无 PyYAML 且 JSON 镜像也不可读。
    """
    logger.critical("destructive-gate: 判据库不可用，按 fail-closed 拒绝写入/执行类工具")
    return [{
        'id': 'LIB-UNAVAILABLE',
        'desc': '判据库加载失败，按 fail-closed 拒绝写入/执行类工具',
        'tools': ['terminal', 'write_file', 'patch', 'edit_file', 'execute_code'],
        'regex': r'(?s).*',
        'extract_path': None,
        'block': True,
        'guide': '判据库加载失败。修复 /etc/hermes/destructive-gate/patterns.yaml 或仓内 '
                 'packages/destructive-gate/patterns.yaml / patterns.json 后重试。',
        'compiled': re.compile(r'(?s).*', re.IGNORECASE | re.DOTALL),
    }]


# ── T12-6b：production_assets 来自 policy.contract，不写死部署路径 ──
_DEFAULT_PRODUCTION_ASSETS = ("production.index", "production.db", "production_meta.db")
_ASSET_RE = re.compile(r"\{\{(prod_asset(?::\d+)?|prod_assets_alt)\}\}")


def _policy_roots():
    """候选 repo 根：显式 HERMES_DG_REPO_ROOT 优先，其次包所在仓根（parents[3]）。"""
    roots = []
    env_root = os.environ.get("HERMES_DG_REPO_ROOT")
    if env_root:
        roots.append(env_root)
    roots.append(str(Path(__file__).resolve().parents[3]))
    return roots


def production_assets():
    """从 policy.contract.production_assets 读；缺省返回通用占位（不硬编码部署资产）。"""
    for root in _policy_roots():
        pp = os.path.join(root, "gate-policy.json")
        if not os.path.isfile(pp):
            continue
        try:
            obj = json.load(open(pp, encoding="utf-8"))
            c = obj.get("contract") if isinstance(obj, dict) else None
            vals = c.get("production_assets") if isinstance(c, dict) else None
            out = [str(x).strip() for x in vals if isinstance(x, str) and str(x).strip()] if isinstance(vals, list) else []
        except (OSError, ValueError):
            out = []
        if out:
            return out
    return list(_DEFAULT_PRODUCTION_ASSETS)


def _asset_value(token, assets, escaped):
    if token == "prod_assets_alt":
        vals = [re.escape(a) if escaped else a for a in assets]
        return ("(?:" + "|".join(vals) + ")") if escaped else " / ".join(vals)
    idx = 0
    if ":" in token:
        try:
            idx = int(token.split(":", 1)[1])
        except ValueError:
            idx = 0
    val = assets[idx] if idx < len(assets) else _DEFAULT_PRODUCTION_ASSETS[idx % len(_DEFAULT_PRODUCTION_ASSETS)]
    return re.escape(val) if escaped else val


def render_pattern_text(text, assets=None, escaped=True):
    """把 {{prod_asset:N}} / {{prod_assets_alt}} 渲染为 policy 提供的生产资产（缺省通用占位）。"""
    if not isinstance(text, str) or "{{" not in text:
        return text
    vals = list(assets) if assets is not None else production_assets()
    return _ASSET_RE.sub(lambda m: _asset_value(m.group(1), vals, escaped), text)


def _host_rules_enabled() -> bool:
    """host_only 规则（依赖本机特定挂载/路径，如 /mnt/nas）默认不加载；显式开启才启用。"""
    return os.environ.get("HERMES_DG_HOST_RULES", "").strip().lower() in ("1", "true", "yes", "on")


def _read_patterns_source(source, host_on: bool) -> tuple[list[dict[str, Any]], str]:
    """读一个 patterns 源并构造规则表；返回 (规则表, 实际来源)。"""
    if yaml is None:  # 零依赖环境：随仓 JSON 镜像（与 patterns.yaml 同源，由 CI 校验一致）
        data = json.loads(LOCAL_PATTERNS.with_suffix('.json').read_text(encoding='utf-8'))
        source = str(LOCAL_PATTERNS.with_suffix('.json'))
    else:
        with open(source, encoding='utf-8') as f:
            data = yaml.safe_load(f)
    patterns = []
    assets = production_assets()
    for p in (data or {}).get('patterns', []):
        if p.get('host_only') and not host_on:
            continue
        rendered_re = render_pattern_text(p['regex'], assets, escaped=True)
        patterns.append({
            'id': p['id'],
            'desc': render_pattern_text(p['desc'], assets, escaped=False),
            'tools': p['tools'],
            'regex': rendered_re,
            'extract_path': p.get('extract_path'),
            'block': p.get('block', True),
            'guide': render_pattern_text(p.get('guide', '联系用户确认操作后再执行。'), assets, escaped=False),
            'compiled': re.compile(rendered_re, re.IGNORECASE | re.DOTALL),
        })
    return patterns, str(source)


def _load_patterns() -> list[dict[str, Any]]:
    """优先读 root 域 patterns.yaml，缺失 fallback 本地（fail-safe，不 fail-closed）。"""
    host_on = _host_rules_enabled()
    source = ROOT_PATTERNS if ROOT_PATTERNS.exists() else LOCAL_PATTERNS
    if not source.exists():
        logger.critical("destructive-gate: 没有 patterns 文件（root=%s local=%s），按 fail-closed 处理",
                        ROOT_PATTERNS, LOCAL_PATTERNS)
        return _unavailable_rules()
    try:
        patterns, used = _read_patterns_source(source, host_on)
        logger.info("destructive-gate v3: loaded %d patterns from %s (FS check %s)",
                    len(patterns), used, "OFF" if _FS_CHECK_OFF else "ON")
        return patterns
    except Exception as e:
        # reason: 主源加载失败先记 error 并尝试另一源；两源都失败走下方 fail-closed 兜底规则
        logger.error("destructive-gate: failed to load patterns from %s: %s", source, e)
    alt = LOCAL_PATTERNS if source == ROOT_PATTERNS else ROOT_PATTERNS
    if alt.exists() and alt != source:
        try:
            patterns, _ = _read_patterns_source(alt, host_on)
            logger.warning("destructive-gate: fallback to %s (%d patterns)", alt, len(patterns))
            return patterns
        except Exception as e2:
            # reason: 兜底源也失败：不再 return []（那等于全部放行），改为返回兜底规则
            logger.error("destructive-gate: fallback also failed: %s", e2)
    # 两源都失败＝判据库不可用 ⇒ fail-closed：只针对写入/执行类工具一律 block。
    logger.critical("destructive-gate: 判据库不可用（两源皆失败），按 fail-closed 拒绝写入/执行类工具")
    return _unavailable_rules()


def _is_enabled() -> tuple[bool, str]:
    """fail-secure：保护**设计上不可关闭** —— 当前实现恒返回 True。

    flag 语义（ROOT_FLAG = risk_enabled.flag）：
      · 缺失 / 内容非 '1' / 读取失败 ⇒ 返回 True + 告警文案
      · 内容 == '1'                 ⇒ 返回 True，无告警

    2026-10-04 改（review 记录）：原 docstring 写「只有 flag 内容='1' 才正常启用」，
      易被读成「存在关闭通道」，而实现里没有任何路径返回 False ⇒ 调用方
      `if not enabled:` 实为死分支。保留 (bool, str) 签名与调用面不变（便于日后
      真的引入受控关闭通道时无需改动调用点），但把语义在此写清楚。
    """
    if not ROOT_FLAG.exists():
        return True, "🚨 fail-secure: risk_enabled.flag 缺失，保护已强制启用（root 域）"
    try:
        content = ROOT_FLAG.read_text().strip()
        if content == "1":
            return True, ""
        return True, "🚨 fail-secure: risk_enabled.flag 内容异常（%r），保护已强制启用" % content
    except OSError as e:
        return True, f"🚨 fail-secure: risk_enabled.flag 读取失败（{e}），保护已强制启用"


_patterns = _load_patterns()


# ── 2026-10-18 NET 规则求值器根因修复 ─────────────────────────────────
# 背景：NET-001/002/005 的正则只看 "ssh" 后紧跟的第一个 token，导致三类误拦：
#   ① `ssh -i key user@host` → 把 `-i` 当主机
#   ② 命令里出现 `~/.ssh &&` 或 `.ssh:path` 片段 → 把 `&&` 当主机
#   ③ 远程脚本里的 `@{...}` 哈希表 → 把整段当主机名
# 规则表在 root 域（0444 + chattr +i），只能 root 修改；因此在**求值器**侧修正：
# 只有「确实是一条远程登录命令」且「目标不在允许清单」时，才交给原正则判定。
NET_RULE_IDS = {"NET-001", "NET-002", "NET-005"}
# 2026-10-21：允许清单外移到配置文件（审查 key=45659178fb1e1825 —— plugins/** 是执法者本体，
# 不适用「非发布面」豁免，主机名/IP 字面量不留在代码里）。
# 代码侧只保留无歧义的本地回环；真实主机名与内网 IP 放 ~/.hermes/net_allow_hosts.txt（一行一个，# 注释）。
_NET_ALLOW_FILE = os.path.join(_hermes_root(), "net_allow_hosts.txt")


def _load_net_allow_hosts() -> set:
    hosts = {"localhost", "127.0.0.1"}
    try:
        with open(_NET_ALLOW_FILE, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line and not line.startswith("#"):
                    hosts.add(line)
    except OSError:
        logger.warning("destructive-gate: %s 缺失/不可读，NET 放行清单只用本地回环", _NET_ALLOW_FILE)
    return hosts


NET_ALLOW_HOSTS = _load_net_allow_hosts()
# 2026-11-12（t_7a2279ef / D14）：mosh / rsh 同样是远端命令位，而 root 域规则表里没有它们，
# 唯一能覆盖的位置就是求值器本身（patterns.yaml 不在本卡范围，硬约束 4）。
_NET_CMDS = {"ssh", "scp", "sftp", "rsync", "mosh", "rsh"}
# 语法与 ssh 同族（落点主机 + 其后是远端要执行的命令）：下面递归求值用。
_NET_REMOTE_EXEC_CMDS = {"ssh", "rsh"}
_NET_OPTS_WITH_VALUE = {"-b", "-c", "-D", "-e", "-F", "-i", "-J", "-L", "-l", "-m",
                        "-o", "-p", "-P", "-Q", "-R", "-S", "-W", "-w"}
# 2026-10-21：命令包装器。`sudo ssh h` / `timeout 60 ssh h` / `env ssh h` 同样是远程登录，
# 但原实现只认「段首或紧跟分隔符/=」⇒ 这些形态被误判成本地命令直接放行（fail-open）。
_NET_WRAPPERS = {"sudo", "doas", "env", "timeout", "nohup", "exec", "command",
                 "builtin", "xargs", "watch", "sshpass", "setsid", "strace"}


def _host_of(tok: str) -> str:
    """从 ssh/scp 目标串里取主机：user@host:path / [v6]:path / host。"""
    t = tok.split("@")[-1]
    if t.startswith("["):
        return t[1:].split("]")[0]
    return t.split(":")[0]


# ---- 以下为自 __init__.py 逐字节搬移的原文（不含任何改写）----

_S2D_GATE_SCRIPT = os.path.join(_hermes_root(), "scripts", "s2d_gate.py")
