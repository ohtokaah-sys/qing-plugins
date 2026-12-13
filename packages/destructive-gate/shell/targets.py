"""写目标解析（自 __init__.py 按符号名无损搬移：5 函数 + 2 常量）。"""
"""
destructive-gate v3 — 破坏性操作门禁 + 技术强制层（root 域配置 + fail-secure + 随机码 override）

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
try:
    import yaml  # optional: 零第三方依赖环境下由各调用点降级（patterns 走 fail-closed）
except ImportError:  # pragma: no cover - 干净环境分支
    yaml = None
from ..rules.patterns import (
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
from ..shell.tokens import _shlex_tokens



from ..rules.net import (
    _net_positionals,
    _net_jump_hosts,
    _net_hosts,
    _PROXY_CMD_NAMES,
    _PROXY_NON_HOST_SUFFIX,
    _net_proxy_hosts,
    _net_offenders,
    _net_exempt,
)

_S2D_WRITE_TOOLS = ("execute_code", "terminal")

# 2026-11-01 修（独立审查 B1）：MCP 写工具（mcp__<server>__write_file 等）此前整类漏判。
# patterns.yaml 在 /etc（root 只读）里写死了本机不存在的 server 名，无法靠改配置覆盖 ⇒ 在此归一。
_MCP_WRITE_RE = re.compile(r"^mcp__.+__(write_file|edit_file|move_file|create_directory)$")


def _is_write_tool(name: str) -> bool:
    return name in _S2D_WRITE_TOOLS or bool(_MCP_WRITE_RE.match(name or ""))


def _tool_name_candidates(name: str) -> set:
    """规则匹配用的候选名：原样 + MCP 工具的操作名（mcp__x__write_file → write_file）。"""
    names = {name}
    if name and name.startswith("mcp__") and "__" in name:
        op = name.rsplit("__", 1)[-1]
        names.add(op)
        # 2026-11-01（B1 补）：FILE-004 的 tools 只列 write_file/patch，
        # 编辑/移动/建目录等效属「改既有文件」，一并归到 write_file 语义下执法。
        if op in ("edit_file", "move_file", "create_directory"):
            names.add("write_file")
    return names
_S2D_WRITE_ENABLED = os.environ.get("DESTRUCTIVE_GATE_S2D_WRITE", "1").lower() not in ("0", "false", "no")
_WRITE_TARGET_RES = (
    # Python: open(p, 'w'|'a'|'x'|'wb') / open(p, mode='w')
    re.compile(r"""open\(\s*(['"])([^'"\n]+)\1\s*,\s*(?:mode\s*=\s*)?['"][wax]"""),
    # Python: Path(p).write_text(...) / Path(p).write_bytes(...) / Path(p).open('w')
    re.compile(r"""Path\(\s*(['"])([^'"\n]+)\1\s*\)\s*\.\s*write_(?:text|bytes)\s*\("""),
    re.compile(r"""Path\(\s*(['"])([^'"\n]+)\1\s*\)\s*\.\s*open\(\s*['"][wax]"""),
    # Python: shutil.copy/copy2/copyfile/move(src, dst) —— 取 dst
    re.compile(r"""shutil\.(?:copy2?|copyfile|move)\([^)\n]*?,\s*(['"])([^'"\n]+)\1"""),
    # shell: > file / >> file（排除 2>/dev/null 等 fd 重定向）
    re.compile(r"""(?<![0-9&>])>>?\s*(['"]?)([^\s'"|;&<>]+)\1"""),
    # shell: tee [-a] / truncate -s N / dd of=
    re.compile(r"""\btee\s+(?:-a\s+)?(['"]?)([^\s'"|;&]+)\1"""),
    re.compile(r"""\btruncate\s+-s\s+\S+\s+(['"]?)([^\s'"|;&]+)\1"""),
    re.compile(r"""\bdd\b[^\n]*?\bof=(['"]?)([^\s'"|;&]+)\1"""),
)
# shell: rm/mv/cp/install/sed -i 的最后一个「像路径的」参数 = 写入/删除目标
# 2026-10-10 审查 bef4c5b3 修（同族第 4 处）：原 `[^\n|;&]*` 遇**引号内的 `|`** 即截断——
#   `sed -i 's|/a|/b|' /c/f.txt` 是最常见写法之一 ⇒ head 断在 `s`，目标 /c/f.txt 提取不到（该文件免检）。
#   改为「引号段整体吃掉，其余仍以 | ; & 与换行为界」：引号内的 | 不再截断，管道/分号语义不变。
_WRITE_LASTARG_RE = re.compile(r"""\b(?:rm|mv|cp|install|sed)\b((?:'[^']*'|"[^"]*"|[^\n|;&])*)""")


def _all_path_tokens(seg: str) -> list:
    """取命令片段中**全部**「像路径」的 token（2026-10-10 审查 bef4c5b3 新增）。

    原实现只取最后一个 ⇒ `rm /a /b` 只校验 /b，/a 可绕过 §2D（fail-open）。
    调用方按命令语义选：rm/mv 要**全部**（每个操作数都会被改动），cp/install/sed -i 只要最后一个
    （`cp a b` 里 a 是**只读**源，把它当写入目标会误拦正常作业）。
    """
    out = []
    for tok in seg.replace("'", " ").replace('"', " ").split():
        # 2026-10-12 修（s2d-tail-slash-root 假拦的**根因**）：引号被换成空格后，
        # 「引号内的路径 + 引号外的尾斜杠」会裂成两个 token —— `"$VAR"/` ⇒ `/abs/path` + `/`。
        # 原实现取「最后一个 path token」就取到了**孤立 `/`（文件系统根）**，
        # 而根目录永不可能有 §2D 台账记录 ⇒ 该命令被**永久硬拦**（实测复现，任何 prepare 都救不了）。
        # 修法：紧跟路径 token 之后的孤立 `/` **并回前一个 token**（它是目录后缀，不是独立写目标）。
        # 注意：不能简单丢弃——丢弃会把「假拦」变成「漏检」（cp src "$VAR"/ 将完全免检）。
        if tok == "/" and out:
            out[-1] = out[-1] + "/"
            continue
        if tok.startswith(("/", "~", "./", "../")):
            out.append(tok)
    return out


def _final_operand_if_path(seg: str) -> str:
    """取片段中**最后一个空白分隔 token**，仅当它「像路径」时返回。

    2026-10-12 修（cp 只读源被误判为写入目标）：cp/install/sed 的写入目标固定在**最后一个
    操作数**；原实现用 _last_path_token（扫全片段取最后一个像路径的 token），当目标位**不是
    路径**时（典型：未消解变量 `"$UNDEF"`）会向前回退，把**只读源**当写入目标 ⇒ 误拦正常命令。
    最小复现：`cp -n /etc/hostname "$UNDEF"` → 旧版写入目标 ['/etc/hostname']（源！）。
    """
    s = seg.strip()
    if not s:
        return ""
    tok = s.split()[-1].replace("'", "").replace('"', "")
    if tok.startswith(("/", "~", "./", "../")):
        return tok
    return ""


def _last_path_token(seg: str) -> str:
    """取命令片段中最后一个「像路径」的 token（供 rm/mv/cp/sed -i 使用）。"""
    toks = _all_path_tokens(seg)
    return toks[-1] if toks else ""

