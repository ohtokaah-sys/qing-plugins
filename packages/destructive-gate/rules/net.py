"""SSH/网络外联判据与豁免（自 __init__.py 无损搬移，符号清单 8 个）。"""
"""
destructive-gate v3 — 破坏性操作门禁 + 技术强制层（root 域配置 + fail-secure + 随机码 override）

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
from .shell.tokens import _shlex_tokens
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
from ..shell.tokens import _shlex_tokens
from .patterns import (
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
from .patterns import (
    NET_ALLOW_HOSTS,
    _NET_CMDS,
    _NET_OPTS_WITH_VALUE,
    _NET_REMOTE_EXEC_CMDS,
    _NET_WRAPPERS,
    _host_of,
)

def _net_positionals(seg: list, start: int, cmd: str = "") -> list:
    """取段内的**位置参数**（选项与其值都剔掉）。

    2026-10-27：旧实现只做 `not a.startswith("-")`，于是 `ssh -i ~/.ssh/id_rsa_nb host`
    把 **key 路径当成主机名**、`ssh -F ~/.ssh/config nb` 把 **config 路径当成主机名**
    ⇒ 两条合法命令都被「远程目标不在允许清单」拦掉（真函数夹具实测）。
    这里按 _NET_OPTS_WITH_VALUE 跳过「选项 + 它的值」；`-oKey=value`、`-p2222` 这类
    自带值的形态本来就以 '-' 开头，直接跳过；`--` 之后全部是位置参数。
    """
    out, k = [], start
    # 2026-10-31 修（存量审查）：rsync 的 `-P` 是**无值**标志（= --partial --progress），
    # 当成「选项+值」会把后面的源路径吞掉 ⇒ 远端目标漏判。
    # 取「剥掉包装器后的第一条命令」，而不是全段扫 _NET_CMDS —— 否则 `echo scp`、`--rsh=/usr/bin/ssh`
    # 这类参数里的同名 token 会被误认成命令（2026-10-31 新审查）。
    # 2026-11-01 修（独立审查 D-1）：调用方已经知道命令名，直接用；
    # 原来的 `for t in seg[start:]` 取到的是第一个**操作数**，永远不会等于 "rsync"，
    # 于是下面的 -P 特判恒为真 ⇒ `rsync -a -P host:/src dst` 的远端被整串吞掉（漏判）。
    _cmd = cmd
    for t in ([] if cmd else seg[start:]):
        b = t.rsplit("/", 1)[-1]
        if b.startswith("-") or b in _NET_WRAPPERS or b in ("", "-"):
            continue
        _cmd = b
        break
    while k < len(seg):
        t = seg[k]
        if t == "--":
            out.extend(seg[k + 1:])
            break
        if t.startswith("-"):
            if t in _NET_OPTS_WITH_VALUE and not (_cmd == "rsync" and t == "-P") and k + 1 < len(seg):
                k += 2                       # 选项 + 值
                continue
            k += 1
            continue
        if "=" not in t:                      # `Foo=bar` 形态是选项值（如 ProxyCommand=…）
            out.append(t)
        k += 1
    return out


def _net_jump_hosts(seg: list) -> list:
    """取 ssh/sftp 段里的跳板机主机（`-J a@h1,h2` 与 `-o ProxyJump=a@h`）。"""
    out = []
    for k, t in enumerate(seg):
        val = _jump_value(seg, k, t)
        if val:
            out.extend(_host_of(p) for p in val.split(",") if p.strip())
    return out


def _jump_value(seg: list, k: int, t: str):
    """单个 token 携带的跳板机值（没有则 None）。分支顺序即语义。"""
    if t == "-J" and k + 1 < len(seg):
        return seg[k + 1]
    if t.startswith("-J") and len(t) > 2:
        # 2026-10-31 修（存量审查）：`-Jevil.example.com` 连写形式原来不识别 ⇒ 外联跳板可绕过。
        return t[2:]
    if t.startswith("-o") and "ProxyJump" in t:
        if "=" in t:
            return t.split("=", 1)[1]
        if k + 1 < len(seg) and "=" in seg[k + 1]:
            return seg[k + 1].split("=", 1)[1]
        return None
    if t == "-o" and k + 1 < len(seg) and seg[k + 1].startswith("ProxyJump="):
        return seg[k + 1].split("=", 1)[1]
    return None


def _net_hosts(text: str) -> list:
    """返回命令里**解析到的全部**远程目标主机（空列表 = 没有外联或解析不到）。

    2026-10-21 重写，修三个实测/审查确认的 fail-open：
      ① 注释行或命令包装器把 ssh 挤出段首 ⇒ 旧逻辑判「本地命令」直接放行
         （实测：`# @checkpoint: x` + 下一行 `ssh 外部主机` 能穿过门禁，
           而 checkpoints 规范恰恰强制写这行注释）
      ② 只分析**第一条** NET 命令 ⇒ `ssh 白名单; ssh 外部` 里第二条不被检查
      ③ scp/rsync/sftp 只看最后一个参数 ⇒ 远端作为源时被误判
    注释用 shlex 的 comments=True 处理（`#` 到行尾丢弃，与 shell 语义一致）。
    包装器的参数（如 `timeout 60` 里的 60）通过「段首是包装器就往后找 NET 命令」跳过。
    """
    try:
        _lines = text.splitlines() or [text]
    except AttributeError:
        _lines = [str(text)]

    all_hosts = []
    # 2026-10-21（实测第二次踩坑）：**必须逐行**解析。
    #   若整体 shlex.split，换行会被当成普通空格 ⇒ `ls -la\nssh 外部` 变成
    #   「一条以 ls 开头的命令」，ssh 永远不在段首 ⇒ 整条被判本地命令放行。
    #   实测复现：`# c\nls -la\nssh example.com` 能穿过门禁。
    for _line in _lines:
        toks = _shlex_tokens(_line)
        if not toks:
            continue
        for seg in _net_segments(toks):
            all_hosts.extend(h for h in _net_segment_hosts(seg) if h)
    return all_hosts



def _net_segments(toks: list) -> list:
    """把一行的 token 按 shell 控制符切成「段」（一条段 ≈ 一条简单命令）。"""

    segs, cur = [], []
    for t in toks:
        if t and set(t) <= set(";&|()"):     # ';' '&&' '||' '|' '(' ')' 各种组合
            if cur:
                segs.append(cur)
                cur = []
        else:
            cur.append(t)
    if cur:
        segs.append(cur)
    return segs


def _net_segment_hosts(seg: list) -> list:
    """单段 → 该段解析到的远程目标主机（空列表 = 本段不涉及外联）。"""

    # 2026-11-01 修（独立审查 D-2）：`LC_ALL=C ssh evil` / `A=1 ssh evil`
    # 段首是赋值而不是命令，原逻辑直接 continue ⇒ 整段 NET 判据被豁免。
    while seg and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", seg[0]):
        seg = seg[1:]
    if not seg:
        return []
    head = os.path.basename(seg[0])
    if head in _NET_WRAPPERS:
        j = next((k for k, t in enumerate(seg) if os.path.basename(t) in _NET_CMDS), None)
        if j is None:
            return []
        i = j
    elif head in ("bash", "sh", "zsh", "dash", "ksh"):
        # 2026-11-01 修（独立审查 D-2）：`bash -c 'ssh evil'` 原来既不认命令位、
        # 也只扫描脚本**文件**路径，内联串里的外联目标完全看不见。递归求值。
        # 2026-11-12（D6）：原实现 `seg.index("-c")` 只取**第一个** `-c`，且不认
        # `-lc/-ec/-xc` 这类选项簇 ⇒ 多重内联 / 组合短选项的内联串整串漏判（实测 hosts=[]）。
        # 现在扫全部 `-c` 形态（短选项簇末位是 c，或 `--command`），逐个递归求值。
        return _net_inline_hosts(seg)

    elif head in _NET_CMDS:
        i = 0
    else:
        return []                    # 段首不是远程命令 → 本段不涉及外联
    cmd = os.path.basename(seg[i])
    args = _net_positionals(seg, i + 1, cmd)
    if cmd in ("ssh", "sftp", "rsh", "mosh"):
        return _net_ssh_hosts(seg, cmd, args)
    # scp/rsync：远端既可能在源也可能在目标，带 '@' 或 ':' 的都是候选
    return [_host_of(a) for a in args if ("@" in a or ":" in a)]


def _net_inline_hosts(seg: list) -> list:
    """bash -c / -lc / --command 的内联串（可能多条）→ 逐个递归求值取主机。"""
    all_hosts = []
    for _k2, _t2 in enumerate(seg[1:], start=1):
        if _t2 == "--command" or (len(_t2) > 1 and _t2.startswith("-")
                                  and not _t2.startswith("--") and _t2.endswith("c")):
            if _k2 + 1 < len(seg):
                all_hosts.extend(_net_hosts(seg[_k2 + 1]))
    return all_hosts


def _net_ssh_hosts(seg: list, cmd: str, args: list) -> list:
    """ssh/sftp/rsh/mosh 段 → 落点主机 + 跳板 + ProxyCommand + 远端命令串里的目标。"""

    # 2026-10-27：sftp 的主机既不带 '@' 也不带 ':'（`sftp evil.example.com`），
    # 旧判据只认含 @/: 的 token ⇒ 整条被当成本地命令放行（实测 fail-open）。
    hosts = [_host_of(args[0])] if args else []
    # 2026-10-27 补：跳板机（-J a@host / -o ProxyJump=a@host）同样是外联目标。
    # 旧逻辑把 -J 的值当「选项值」跳过 ⇒ `ssh -J root@evil nb` 只看落点 nb，
    # 实际先连了 evil。这里把跳板也纳入清单比对（逗号分隔的多跳逐个取主机）。
    hosts.extend(_net_jump_hosts(seg))
    # 2026-11-01 修（独立审查 DG-I2）：`ssh -o ProxyCommand='nc evil 22' nb`
    # 只解析出落点 nb（白名单）⇒ 整体豁免，实际先连了 evil。补 ProxyCommand 解析。
    hosts.extend(_net_proxy_hosts(seg))
    # 2026-11-12（D2）：ssh/rsh 的**其余位置参数是远端要执行的命令**，其中可能
    # 再套一层 NET 命令：`ssh <生产主机> scp evil.example.com:/x /local` ⇒ 旧实现只看
    # 落点 <生产主机>（白名单）⇒ 整条豁免，实际先在 <生产主机> 上执行了 scp 到外网。
    # 这里对远端命令串递归求值，把嵌套的 NET 目标一并纳入清单比对。
    # 2026-11-12（D2 补）取 seg 里**落点主机之后**的原始切片，不能拿
    # `args[1:]`：ssh 的 `-c`（cipher spec）在 _NET_OPTS_WITH_VALUE 里会被当
    # 选项值吐掉 ⇒ `ssh h bash -c 'ssh evil id'` 的远端命令整段消失（实测 hosts=[]）。
    if cmd in _NET_REMOTE_EXEC_CMDS and args:
        _hi = next((_k for _k, _t in enumerate(seg) if _t == args[0]), None)
        _rest = seg[_hi + 1:] if _hi is not None else args[1:]
        if _rest:
            # 重拼必须保留引号（shlex.quote）：`bash -c 'ssh evil id'` 里的内联串
            # 是一个 token，裸 join 后被重新切词成 4 段 ⇒ bash 分支拿到 "ssh"
            # 一个词就算完，外联目标整段丢失（夹具实测）。
            hosts.extend(_net_hosts(" ".join(shlex.quote(_t) for _t in _rest)))
    return hosts



_PROXY_CMD_NAMES = frozenset({
    "nc", "ncat", "netcat", "socat", "connect", "connect-proxy", "corkscrew",
    "ssh", "telnet", "openssl", "exec", "none", "proxycommand", "proxyjump",
})
_PROXY_NON_HOST_SUFFIX = (".py", ".sh", ".exe", ".conf", ".pem", ".crt", ".key",
                          ".cfg", ".json", ".yaml", ".yml")


def _net_proxy_hosts(seg) -> list:
    """`-o ProxyCommand=…` / `-o ProxyJump=…` 里出现的主机（含 nc/socat 形态）。

    2026-11-01 修：seg 是**已切词**的列表，`ProxyCommand='nc evil.example.com 22'`
    会变成三个 token（`ProxyCommand='nc` / `evil.example.com` / `22'`），
    所以必须把「等号 token」和后续 token 拼回去，不能只看单个 token。

    2026-11-12（t_7a2279ef / D3 + D5）：
      · D5：删掉后半段「先拼回引号再 finditer」。前半段的门一关就整段结束，开了就已经
        return ⇒ 后半段**跑得到、产不出**（探针实测：finditer 调 3 次、命中 0 次；
        原 `:366` 那句 `replace(" ", " ")` 空操作也在死码里）。判据只准写在唯一可达的分支上，
        否则「修在死码上」= 假修复。
      · D3：「像主机名」不再要求含 `.` —— `nc evilhost 22` 这种无点裸主机同样要抓。
        新判据 = 非选项（不以 - 开头）、非纯数字、非 ssh 占位符（%h/%p/%r/%n）、
        非路径（含 / 或 ~）、非代理命令名、非配置/脚本扩展名。
    """
    if not any(("ProxyCommand" in t or "ProxyJump" in t) for t in seg):
        return []
    out = []
    for tok in seg:
        for part in _proxy_parts(tok):
            h = _proxy_host_of(part)
            if h:
                out.append(h)
    return list(dict.fromkeys(h for h in out if h))


def _proxy_parts(tok: str) -> list:
    """把一个 token 拆成候选片段：去引号 → 取等号右边 → 按空格/逗号切。"""
    tok = tok.strip("'\"")
    # `ProxyCommand=nc evil.example.com 22` 是一个 token：取等号右边再按空格/逗号拆
    if "=" in tok:
        tok = tok.split("=", 1)[1]
    return re.split(r"[\s,]+", tok)


def _proxy_host_of(part: str):
    """候选片段 → 主机名；不是主机名则 None（判据见 _net_proxy_hosts 文档 D3）。"""
    p = part.strip("'\"")
    if not p or p.startswith("-"):
        return None
    if p.startswith("%") or any(x in p for x in ("%h", "%p", "%r", "%n")):
        return None
    if p.isdigit() or "/" in p or "~" in p:
        return None
    low = p.lower()
    if low in _PROXY_CMD_NAMES or low.endswith(_PROXY_NON_HOST_SUFFIX):
        return None
    return _host_of(p)


def _net_offenders(text: str) -> list:
    """不在允许清单里的远程目标主机（空 = 无违规）。"""
    return [h for h in _net_hosts(text) if h not in NET_ALLOW_HOSTS]


def _net_exempt(text: str) -> bool:
    """NET 规则豁免：无远程命令、或**所有解析到的主机**都在允许清单。

    2026-11-01 修（独立审查 D-2）：原实现 `return not _net_offenders(text)` 把
    「求值器没解析出问题」当成「没有外联」，于是解析盲区（赋值前缀、bash -c、-P 吞参数）
    被放大成全局豁免。现在要求**正向证据**：解析到过主机且全部在白名单才豁免；
    出现 NET 命令字样却一个主机都解析不出来 ⇒ 不豁免（交回原正则判定）。
    """
    hosts = _net_hosts(text)
    if hosts:
        return all(h in NET_ALLOW_HOSTS for h in hosts)
    # 2026-11-12（D14）：mosh/rsh 与 ssh 同族，出现即要求正向证据（解析不到主机 ⇒ 不豁免）。
    if re.search(r"\b(ssh|scp|sftp|rsync|mosh|rsh)\b", text or ""):
        return False
    return True

