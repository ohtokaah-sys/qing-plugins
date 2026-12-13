import re
import os
"""命令行分词原语（自 __init__.py 无损搬移）。"""
import shlex

import logging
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
def _shlex_tokens(line: str) -> list:
    """按 shell 语义切 token。

    2026-10-21：不能用 shlex.split —— 它**不会**把 `; & | (` 切成独立 token，
    `true; ssh x` 会变成 ['true;', 'ssh', 'x'] ⇒ 段切不开，ssh 又被当成本地命令。
    这里用 shlex.shlex(punctuation_chars=...) 让操作符单独成 token；
    引号内的内容（如 grep 'a|b'）不会被误切；`#` 到行尾丢弃。
    """
    try:
        lx = shlex.shlex(line, posix=True, punctuation_chars=";&|()")
        lx.whitespace_split = True
        lx.commenters = "#"
        return list(lx)
    except (ValueError, TypeError):
        return line.split()

def _strip_shell_tail(raw: str) -> str:
    """剥掉捕获组带进来的尾部 shell 语法（`;` / `&&` / `||` / `|` / `&`），引号内的不动。

    由来（2026-11-23 t_c9e9f463）：RM-001 的捕获组是 `(\\S+)`，而 `;` 是非空白字符 ⇒
    `rm -rf /path/t; echo rc=$?` 被整条当成路径 `/path/t;`，`os.path.exists` 必然 false，
    门禁报「跨盘副本无法判定」把一条正常命令拦死（实测原文见卡）。
    做法：从第一个「引号外」的分隔符处截断（shell 本身也在此处分词），再剥掉成对包裹引号；
    引号内出现的分隔符（`"/a;b"`）属字面量路径，一律保留。
    """
    s = (raw or '').strip()
    if not s:
        return s
    quote = ''
    cut = len(s)
    i = 0
    while i < len(s):
        ch = s[i]
        if quote:
            if ch == '\\' and quote == '"':
                i += 2
                continue
            if ch == quote:
                quote = ''
        elif ch in ('"', "'"):
            quote = ch
        elif ch in _SHELL_TAIL_SEP_CHARS:
            cut = i
            break
        i += 1
    s = s[:cut].strip()
    if len(s) >= 2 and s[0] in ('"', "'") and s[-1] == s[0]:
        s = s[1:-1]
    return s.strip()


def _strip_comment_lines(text: str) -> str:
    """扫描写入目标前剔掉「整行注释」（2026-09-13 修：注释里的词被误判成写命令）。

    起因：`_WRITE_LASTARG_RE` 会在整段 command 文本里命中注释里的 `rm/mv/cp/install/sed` + 路径——
    BATCH-002 强制要求的 `# @checkpoint:` 注释里写一句「install 覆盖 <某目录>/」，就被判成
    「install 写该目录」，FILE-004 假拦一次（2026-09-13 部署 s2d v7 实测复现；最小复现：注释写
    `install <某个存在的目录>/`、正文只 `echo ok`）。

    安全性：只剔「行首（允许前导空白）为 `#`」的行——sh 与 python 里这类行**都不执行**，
    不可能藏真实写操作；行尾注释（`cmd # …`）与注释行之后的正文照旧扫描（保守，宁可多拦）。
    """
    return "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))


def _strip_doc_mentions(text: str) -> str:
    """GW-002 补扫前剔掉「文档里引用命令」的写法（2026-11-18 修，卡 t_0108d665）。

    实测起因：11-18 00:02:28 / 00:03:45 两条 GW-002「脚本正文」记录，来自
    `python3 .../move_blocks.py`、`move_blocks_v2.py` —— 两个脚本只搬 markdown 文档块，
    正文里唯一的 flag 字样是一段**文档字符串**：
        **症状**：`touch ~/.hermes/state/restart-flag` 后日志刷 `PRECHECK FAILED…`
    命令没碰 flag、脚本也没写 flag，台账却记成「重启 hermes 网关」；巡检按 desc 累计到
    7 天 6 次触发 🚨，而那一夜（11-17 22:29 → 11-18 00:03）实际重启只有 1 次（22:41）。

    剔除两类**不可能执行**的写法：
      ① Python 三引号块（`\"\"\"` / `'''`）—— 文档字符串与多行字符串，解释器不执行；
      ② 反引号包裹且含 restart-flag 的行内片段 —— markdown 引用命令的惯用写法。
    与 `_strip_comment_lines` 同口径：只剔不执行的东西，行内真实代码照旧扫描。

    安全性（假阴性有界）：真写入必须落在三引号之外，且不能靠反引号藏
    （shell 里反引号是命令替换，用命令替换拼出 flag 路径的刻意混淆本就不在
    静态扫描的担保范围内——与 `2>/dev/null` 抑制写信号的取舍同类）。
    仍会误报的形态（已知、不在本次修法范围）：沙箱夹具脚本里对**测试路径**的真写入
    （如 `touch $SANDBOX/.hermes/state/restart-flag`）、带 DRY 开关但静态含 touch 的链路脚本
    —— 静态扫描无法判定运行期条件，宁可留噪声不放开。
    """
    out = _DOC_TRIPLE_RE.sub("\n", text)
    return _DOC_TICK_FLAG_RE.sub("", out)


def _strip_heredoc_bodies(text: str) -> str:
    """剥掉 heredoc 正文（`<<'EOF'` … `EOF`）：正文里的 atrm 是数据，不是动作。"""
    out, end = [], None
    for line in text.split("\n"):
        if end is not None:
            if line.strip() == end:
                end = None
            continue
        m = re.search(r"<<-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?", line)
        if m:
            end = m.group(1)
        out.append(line)
    return "\n".join(out)


def _atrm_job_ids(text: str) -> list:
    """抽取**处于命令位**的 atrm / `at -r|-d` 的 job id（不匹配散文、注释、管道参数）。"""
    ids = []
    for seg in re.split(r"[\n;&|]+", text):
        s = seg.strip()
        if not s:
            continue
        s = re.sub(r"^(?:sudo|command|nohup|env)\s+", "", s)
        s = re.sub(r"^(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)+", "", s)
        m = _ATRM_SEG_RE.match(s)
        if m:
            ids.extend(m.group(2).split())
            continue
        m = _AT_R_SEG_RE.match(s)
        if m:
            ids.extend(m.group(1).split())
    return ids


def _shell_tokens(seg: str) -> list[str]:
    try:
        return shlex.split(seg, posix=True)
    except ValueError:          # 引号不闭合等 → 退回按空白切，宁粗不漏
        return seg.split()


def _strip_sudo_like(seg: str) -> str:
    """剥掉 sudo/command/nohup/time 及其选项（**逐工具**区分带值/无值选项）。

    2026-11-11 修（审查 4f3fd3da）：旧正则 `(?:\\s+-\\S+(?:\\s+\\S+)?)?` 把 `sudo -n rm`
    里的 `rm` 当成 `-n` 的**选项值**吞掉 ⇒ 归一化成 `-rf /dir`，`_dirwide_targets` 的
    `toks[0]=='rm'` 与 `_MV_RM_CMD_RE` 双双不命中 ⇒ 活备份被删也不拦（fail-open）。
    2026-11-12 修（t_5df6a083）：合并表 → 逐工具表；长选项 `--x V` / `--x=V` 都认。
    """
    m = re.match(r"^(sudo|command|nohup|time)\b", seg)
    if not m:
        return seg
    value_opts = _WRAPPER_VALUE_OPTS.get(m.group(1), frozenset())
    rest = seg[m.end():]
    while True:
        mm = re.match(r"^\s+(--)(?=\s|$)", rest)
        if mm:                       # `--` 之后一律是命令，停止剥选项
            rest = rest[mm.end():]
            break
        # 一次匹配长/短选项：`--user` / `--user=root` / `-u` / `-uroot` / `-nE`
        mm = re.match(r"^\s+(--[A-Za-z0-9][\w-]*(?:=\S+)?|-[^\s]+)(?=\s|$)", rest)
        if not mm:
            break
        token = mm.group(1)
        rest = rest[mm.end():]
        opt = token.split("=", 1)[0]
        if "=" not in token and opt in value_opts:
            vm = re.match(r"^\s+(\S+)", rest)     # 带值选项：连它的参数一起剥
            if vm:
                # 防御（2026-11-12，t_5df6a083）：表里写错一个选项（例如把 sudo 的遗留
                #   `-h host` 当成带值），就会把**命令名**当选项值吞掉 —— `sudo -h rm -rf
                #   /dir` 归一化成 `/dir`，之后连形态判据也抽不到东西（fail-open）。
                #   值 token 若像命令名/路径，就不当值剥（宁可把选项留成多余 token，
                #   让下面的「无法解析命令前缀」兜底按最坏解释拦）。
                nxt = vm.group(1)
                nh = nxt.rsplit("/", 1)[-1]
                if not (nh in _KNOWN_CMD_HEADS or _looks_like_path(nxt)):
                    rest = rest[vm.end():]
    return rest.lstrip()


def _strip_prefix(seg: str) -> str:
    """循环剥掉 wrapper 与绝对命令路径：sudo -u u / env K=V / busybox / /usr/bin/。"""
    while True:
        new = _strip_sudo_like(seg)
        # env / busybox 是常见包装器：env rsync --delete / busybox rm -rf。
        # 不剥掉会让后续 rsync/rm 判据完全失效（2026-11-02 安全修复）。
        # 2026-11-06 修（审查 73417fa0）：`env -u VAR rm -rf` / `env --unset VAR …` 这类
        # 「选项带独立参数」的形态原先只剥掉 `-u`，把 `VAR` 留成 argv[0] ⇒ 后续 rm/rsync
        # 判据整段失效（fail-open）。带参选项必须连参数一起剥，且排在通用 `-x` 之前。
        new = re.sub(
            r"^env(?:\s+(?:-[uC]\s+\S+|--unset(?:=|\s+)\S+|--chdir(?:=|\s+)\S+"
            r"|-{1,2}\S+|[A-Za-z_][A-Za-z0-9_]*=\S+|--))*\s+",
            "", new, count=1)
        new = re.sub(r"^busybox\s+", "", new, count=1)
        new = re.sub(r"^(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)+", "", new, count=1)
        new = re.sub(r"^/\S*/", "", new, count=1)
        if new == seg:
            return seg
        seg = new


def _rm_recursive(toks: list[str]) -> bool:
    """rm 的任一选项簇含 r/R，或出现 --recursive（不再只看第一个选项）。"""
    for t in toks[1:]:
        if t == "--":
            break
        if t == "--recursive":
            return True
        if re.fullmatch(r"-[A-Za-z]*[rR][A-Za-z]*", t):
            return True
    return False


def _resolve_target(t: str, cwd: Optional[str]) -> tuple[str, Optional[str], bool]:
    """→ (原样, 解析后的绝对路径 or None, 是否「不可解析⇒必须拦」)。"""
    p = os.path.expanduser(t)
    if _UNRESOLVABLE_RE.search(t):
        return t, None, True                 # $VAR / $(...) / 反引号 ⇒ fail-closed
    if os.path.isabs(p):
        return t, os.path.realpath(p), False
    if t in (".", ".."):
        if cwd:
            return t, os.path.realpath(os.path.join(cwd, t)), False
        return t, None, True                 # 拿不到 cwd ⇒ fail-closed（裁决①）
    return t, None, False                    # 普通相对路径：沿用「目录名对齐」


def _looks_like_path(tok: str) -> bool:
    t = tok.strip("'\"")
    return ("/" in t) or t.startswith("~") or t in (".", "..")


def _unparsed_delete_prefix_segments(text: str) -> list[str]:
    """剥完前缀仍解析不出命令名、但形似「递归删除 + 路径」的段（最坏解释的兜底）。

    返回**原始段文本**（未剥前缀前），供拦截文案附上「原始命令」。
    只做静态形态判断，不解析变量；命中与否都不改 `_dirwide_targets` 的既有判据。
    """
    out: list[str] = []
    for raw in _SEG_SPLIT_RE.split(text):
        seg_raw = raw.strip()
        if not seg_raw:
            continue
        if _unparsed_seg_hit(seg_raw):
            out.append(seg_raw)
    return out


def _unparsed_seg_hit(seg_raw: str) -> bool:
    """单个**原始段**是否命中「解析不出命令名 + 递归删除 + 路径」形态（最坏解释兜底）。"""

    # 先看**原始**段首 token：`/opt/x/bin/tool -R /p`、`./deploy.sh -r /p` 的命令路径会被
    #   `_strip_prefix` 剥成 `tool /deploy.sh`，之后就没法区分「原本就是路径」和
    #   「路径被吞剩的残渣」——所以这条判据必须拿原始 token 说话。
    raw_toks = _shell_tokens(_REDIR_RE.sub(" ", seg_raw))
    # 引号不闭合时 _shell_tokens 退回 split()，token 会带残引号（`'./x.sh`）——
    #   判路径前先剥引号，否则「含 / 」误判成命令路径从而漏拦（2026-11-12 双模型自审 hn_ds 指出）。
    _raw_head = raw_toks[0].strip("'\"") if raw_toks else ""
    # 引号不闭合 = 这一段本来就没解析准 ⇒ 不享受「命令路径」豁免，一律进最坏解释
    #   （`'./deploy.sh -r /backup` 这种残段曾因剥引号后含 `/` 被跳过；2026-11-12 终版自审 hn_ds）。
    _balanced = (seg_raw.count("'") % 2 == 0) and (seg_raw.count('"') % 2 == 0)
    if _balanced and _raw_head and "/" in _raw_head and not _raw_head.startswith("-"):
        return False            # 明确的命令路径 —— 不是被 wrapper 吞掉的前缀
    seg = _strip_prefix(seg_raw)
    if not seg or _CD_SEG_RE.match(seg):
        return False
    seg_noredir = _REDIR_RE.sub(" ", seg)
    toks = _shell_tokens(seg_noredir)
    if not toks:
        return False
    head = toks[0].rsplit("/", 1)[-1]
    if head in _KNOWN_CMD_HEADS:
        return False
    if _RSYNC_DELETE_SEG_RE.match(seg_noredir):
        return False
    return _unparsed_write_shape(toks)


def _unparsed_write_shape(toks: list) -> bool:
    """有递归删除选项 + 至少一个像路径的操作数（`--` 之后不算操作数）。"""

    flags, operands = [], []
    for t in toks[1:]:
        if t == "--":
            break
        (flags if t.startswith("-") else operands).append(t)
    if not any(_RECURSIVE_FLAG_RE.match(t) for t in flags):
        return False
    if not any(_looks_like_path(t) for t in operands):
        return False
    return True


_SHELL_TAIL_SEP_CHARS = ';&|'

_DOC_TRIPLE_RE = re.compile(r'"""[\s\S]*?"""|\'\'\'[\s\S]*?\'\'\'')

_DOC_TICK_FLAG_RE = re.compile(r"`[^`\n]*restart-flag[^`\n]*`")

_ATRM_SEG_RE = re.compile(r"atrm\s+((?:-[A-Za-z]+\s+)*)([0-9]+(?:\s+[0-9]+)*)")

_AT_R_SEG_RE = re.compile(r"at\s+(?:-r|-d)\s+([0-9]+(?:\s+[0-9]+)*)")

_RSYNC_DELETE_SEG_RE = re.compile(r"rsync\b[^\n;&|]*(?:\s--del\b|\s--delete(?:-[a-z]+)?\b)")

_SEG_SPLIT_RE = re.compile(r"[\n;&|]+")

_REDIR_RE = re.compile(r"\d?>>?\s*[^\s;&|]+|\d?<\s*[^\s;&|]+")   # 重定向及其目标

_UNRESOLVABLE_RE = re.compile(r"[$`]")                                # 变量 / 命令替换

_CD_SEG_RE = re.compile(r"^cd\s+(.+)$")                              # cd 段 ⇒ 后续段的 cwd

_WRAPPER_VALUE_OPTS = {
    "sudo": frozenset({
        # 短 `-h` 自 sudo 1.8 起是 --help（**无值**），带值的只有长选项 `--host`
        #   （旧版 `-h host` 形态已废弃；万一出现，靠下面的「值 token 像命令就不剥」+
        #   「无法解析前缀」兜底拦，方向是拦不是放）——2026-11-12 双模型自审（hn_ds）指出。
        "-u", "--user", "-g", "--group", "-p", "--prompt", "-C", "--close-from",
        "--host", "-T", "--command-timeout", "-U", "--other-user",
        "-r", "--role", "-t", "--type", "-D", "--chdir", "-R", "--chroot",
    }),
    # GNU time：-f/--format 与 -o/--output 带值；-p（POSIX 格式）/-a/-q/-v 是无值开关。
    "time": frozenset({"-f", "--format", "-o", "--output"}),
    # nohup / command 没有带值选项（command -v/-V/-p 全是开关）。
    "nohup": frozenset(),
    "command": frozenset(),
}

_KNOWN_CMD_HEADS = frozenset({
    "rm", "mv", "rsync", "find", "shred", "truncate", "dd", "cp", "install", "ln",
    "mkdir", "rmdir", "touch", "chmod", "chown", "chgrp", "tar", "gzip", "gunzip",
    "zstd", "xz", "unzip", "zip", "split", "tee", "sed", "awk", "perl", "python",
    "python3", "sh", "bash", "zsh", "dash", "env", "busybox", "nice", "ionice",
    "stdbuf", "timeout", "setsid", "watch", "xargs", "exec", "git", "docker",
    "podman", "systemctl", "crontab", "at", "atrm", "sqlite3", "mysql", "psql",
    "grep", "rg", "ag", "ls", "cat", "echo", "printf", "head", "tail", "wc", "sort",
    "uniq", "stat", "du", "df", "chattr", "lsattr", "findmnt", "mount", "umount",
    "curl", "wget", "ssh", "scp", "sftp", "pip", "pip3", "uv", "node", "npm", "pnpm",
    "make", "cmake", "gcc", "go", "cargo", "java", "openssl", "sha256sum", "md5sum",
    "flock", "nohup", "sudo", "command", "time", "true", "false", "sleep", "kill",
    "pkill", "pgrep", "ps", "top", "free", "date", "envsubst", "tac",
})

_RECURSIVE_FLAG_RE = re.compile(r"^(?:-[A-Za-z]*[rR][A-Za-z]*|--recursive)$")


