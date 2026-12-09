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

logger = logging.getLogger(__name__)

# ── root 域配置（AI 不可写，root:root 0444 + chattr +i）──
ROOT_DIR = Path("/etc/hermes/destructive-gate")
ROOT_PATTERNS = ROOT_DIR / "patterns.yaml"
ROOT_FLAG = ROOT_DIR / "risk_enabled.flag"
LOCAL_PATTERNS = Path(__file__).parent / "patterns.yaml"
def _hermes_root() -> str:
    """Hermes 根目录（2026-10-10 审查 bef4c5b3 修）。

    HERMES_HOME 优先（gateway 启动时设置，承载 profile），否则 ~/.hermes。
    原代码把状态/配置路径硬编码成 ~/.hermes ⇒ 非 default profile 下读写的是**另一个** profile 的
    目录：pending 读空 ⇒ 该拦的放行（fail-open），audit 台账也记到别处。
    """
    return os.environ.get("HERMES_HOME") or os.path.expanduser("~/.hermes")


OVERRIDE_LOG = Path(os.environ.get("HERMES_RISK_OVERRIDE_LOG") or os.path.join(_hermes_root(), "state", "risk_overrides.log"))
_FS_CHECK_OFF = os.environ.get("DESTRUCTIVE_GATE_FS_CHECK_OFF", "").lower() in ("1", "true", "yes")

# 随机码配置
OVERRIDE_CODE_LEN = 6
OVERRIDE_TTL_SECONDS = 600  # 10 分钟（用户指定；2026-10-10 中性化，不再写具体人名）
OVERRIDE_MAX_ATTEMPTS = 5
# 当前待确认的 override 请求（进程内状态）
_pending_override: dict[str, dict] = {}  # code -> {cmd_hash, expires_at, attempts, cmd_preview}


def _load_patterns() -> list[dict[str, Any]]:
    """优先读 root 域 patterns.yaml，缺失 fallback 本地（fail-safe，不 fail-closed）。"""
    source = ROOT_PATTERNS if ROOT_PATTERNS.exists() else LOCAL_PATTERNS
    if not source.exists():
        logger.warning("destructive-gate: no patterns file found (root=%s local=%s), gate disabled",
                       ROOT_PATTERNS, LOCAL_PATTERNS)
        return []
    try:
        with open(source, encoding='utf-8') as f:
            data = yaml.safe_load(f)
        raw = data.get('patterns', [])
        patterns = []
        for p in raw:
            patterns.append({
                'id': p['id'],
                'desc': p['desc'],
                'tools': p['tools'],
                'regex': p['regex'],
                'extract_path': p.get('extract_path'),
                'block': p.get('block', True),
                'guide': p.get('guide', '联系用户确认操作后再执行。'),
                'compiled': re.compile(p['regex'], re.IGNORECASE | re.DOTALL),
            })
        logger.info("destructive-gate v3: loaded %d patterns from %s (FS check %s)",
                    len(patterns), source, "OFF" if _FS_CHECK_OFF else "ON")
        return patterns
    except Exception as e:
        logger.error("destructive-gate: failed to load patterns from %s: %s", source, e)
        # fallback 到另一个源
        alt = LOCAL_PATTERNS if source == ROOT_PATTERNS else ROOT_PATTERNS
        if alt.exists() and alt != source:
            try:
                with open(alt, encoding='utf-8') as f:
                    data = yaml.safe_load(f)
                patterns = []
                for p in data.get('patterns', []):
                    patterns.append({
                        'id': p['id'], 'desc': p['desc'], 'tools': p['tools'],
                        'regex': p['regex'], 'extract_path': p.get('extract_path'),
                        'block': p.get('block', True), 'guide': p.get('guide', ''),
                        'compiled': re.compile(p['regex'], re.IGNORECASE | re.DOTALL),
                    })
                logger.warning("destructive-gate: fallback to %s (%d patterns)", alt, len(patterns))
                return patterns
            except Exception as e2:
                logger.error("destructive-gate: fallback also failed: %s", e2)
        return []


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
        val = None
        if t == "-J" and k + 1 < len(seg):
            val = seg[k + 1]
        elif t.startswith("-J") and len(t) > 2:
            # 2026-10-31 修（存量审查）：`-Jevil.example.com` 连写形式原来不识别 ⇒ 外联跳板可绕过。
            val = t[2:]
        elif t.startswith("-o") and "ProxyJump" in t:
            if "=" in t:
                val = t.split("=", 1)[1]
            elif k + 1 < len(seg) and "=" in seg[k + 1]:
                val = seg[k + 1].split("=", 1)[1]
        elif t == "-o" and k + 1 < len(seg) and seg[k + 1].startswith("ProxyJump="):
            val = seg[k + 1].split("=", 1)[1]
        if val:
            out.extend(_host_of(p) for p in val.split(",") if p.strip())
    return out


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

    seps = {"&&", "||", ";", "|", "&", "(", ")"}
    all_hosts = []
    # 2026-10-21（实测第二次踩坑）：**必须逐行**解析。
    #   若整体 shlex.split，换行会被当成普通空格 ⇒ `ls -la\nssh 外部` 变成
    #   「一条以 ls 开头的命令」，ssh 永远不在段首 ⇒ 整条被判本地命令放行。
    #   实测复现：`# c\nls -la\nssh example.com` 能穿过门禁。
    for _line in _lines:
        toks = _shlex_tokens(_line)
        if not toks:
            continue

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

        for seg in segs:
            # 2026-11-01 修（独立审查 D-2）：`LC_ALL=C ssh evil` / `A=1 ssh evil`
            # 段首是赋值而不是命令，原逻辑直接 continue ⇒ 整段 NET 判据被豁免。
            while seg and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", seg[0]):
                seg = seg[1:]
            if not seg:
                continue
            head = os.path.basename(seg[0])
            if head in _NET_WRAPPERS:
                j = next((k for k, t in enumerate(seg) if os.path.basename(t) in _NET_CMDS), None)
                if j is None:
                    continue
                i = j
            elif head in ("bash", "sh", "zsh", "dash", "ksh"):
                # 2026-11-01 修（独立审查 D-2）：`bash -c 'ssh evil'` 原来既不认命令位、
                # 也只扫描脚本**文件**路径，内联串里的外联目标完全看不见。递归求值。
                # 2026-11-12（D6）：原实现 `seg.index("-c")` 只取**第一个** `-c`，且不认
                # `-lc/-ec/-xc` 这类选项簇 ⇒ 多重内联 / 组合短选项的内联串整串漏判（实测 hosts=[]）。
                # 现在扫全部 `-c` 形态（短选项簇末位是 c，或 `--command`），逐个递归求值。
                for _k2, _t2 in enumerate(seg[1:], start=1):
                    if _t2 == "--command" or (len(_t2) > 1 and _t2.startswith("-")
                                               and not _t2.startswith("--") and _t2.endswith("c")):
                        if _k2 + 1 < len(seg):
                            all_hosts.extend(_net_hosts(seg[_k2 + 1]))
                continue
            elif head in _NET_CMDS:
                i = 0
            else:
                continue                    # 段首不是远程命令 → 本段不涉及外联
            cmd = os.path.basename(seg[i])
            args = _net_positionals(seg, i + 1, cmd)
            if cmd in ("ssh", "sftp", "rsh", "mosh"):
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
                # 再套一层 NET 命令：`ssh host-a scp evil.example.com:/x /local` ⇒ 旧实现只看
                # 落点 host-a（白名单）⇒ 整条豁免，实际先在 host-a 上执行了 scp 到外网。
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
            else:
                # scp/rsync：远端既可能在源也可能在目标，带 '@' 或 ':' 的都是候选
                hosts = [_host_of(a) for a in args if ("@" in a or ":" in a)]
            all_hosts.extend(h for h in hosts if h)
    return all_hosts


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
        tok = tok.strip("'\"")
        # `ProxyCommand=nc evil.example.com 22` 是一个 token：取等号右边再按空格/逗号拆
        if "=" in tok:
            tok = tok.split("=", 1)[1]
        for part in re.split(r"[\s,]+", tok):
            p = part.strip("'\"")
            if not p or p.startswith("-"):
                continue
            if p.startswith("%") or any(x in p for x in ("%h", "%p", "%r", "%n")):
                continue
            if p.isdigit() or "/" in p or "~" in p:
                continue
            low = p.lower()
            if low in _PROXY_CMD_NAMES or low.endswith(_PROXY_NON_HOST_SUFFIX):
                continue
            h = _host_of(p)
            if h:
                out.append(h)
    return list(dict.fromkeys(h for h in out if h))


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


_SHELL_TAIL_SEP_CHARS = ';&|'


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


def _extract_target_path(pattern: dict, match: re.Match, args: Any) -> Optional[str]:
    """从 regex 捕获组或 args 提取操作目标路径。返回 None = 无法提取。"""
    spec = pattern.get('extract_path')
    if spec is None:
        return None

    raw: Optional[str] = None
    if isinstance(spec, int):
        try:
            raw = match.group(spec)
        except (IndexError, AttributeError):
            logger.warning("destructive-gate: capture group %d not found in pattern %s", spec, pattern['id'])
            return None
    elif spec == 'args.path':
        if isinstance(args, dict):
            raw = args.get('path', '')
        else:
            return None

    if not raw or not isinstance(raw, str):
        return None

    cleaned = _strip_shell_tail(raw)
    if not cleaned:
        return None
    return str(Path(cleaned).expanduser().resolve())


# 备份产物名判据（配合 _is_backup_artifact，2026-09-17）
_BACKUP_TARGET_RE = re.compile(
    r"(?:\.bak(?:[.\-_]|$)|[.\-_]bak(?:[.\-_]|$)|\.old(?:\.|$)|\.orig$|\.prev$|~$)",
    re.I,
)


def _is_backup_artifact(path: str) -> bool:
    """目标本身是否已是一份「备份产物」（2026-09-17 新增）。

    动机：对**删备份**再要求「备份的备份」是自相矛盾的——既违背删除意图，又要再占一份等量空间。
    实测案例：清理 3 棵旧源码树（11.4G），门禁却要求先 `cp -a` 一份同尺寸副本。

    边界（刻意收窄，避免变成放水口）：
      · 只认名字里带 `.bak` / `-bak` / `.old` / `.orig` / 结尾 `~` 这类**备份语义**的 token；
      · **不**匹配裸 `backup`/`backups` 目录名——那是真实备份根，仍然受保护；
      · 普通数据/源码路径完全不受影响（判据不命中 → 回落到原有 _has_recent_backup 逻辑）。
    """
    name = os.path.basename(path.rstrip("/")) or path
    return bool(_BACKUP_TARGET_RE.search(name))


_BACKUP_JUDGE_TIMEOUT = 20


def _backup_attributable(target: str, bak: Path) -> bool:
    """这份备份能否**归因**到目标当前内容（2026-11-12 / t_7a2279ef D4）。

    病灶：`_has_recent_backup` 原来只判「有文件 + 非空 + 时间戳新鲜」⇒ 同目录放一个
    7 字节垃圾 `<目标>.bak.<当前秒>` 就能拿到「先备份再删」的通行证（探针实测 True）。
    判据不在这里另写一份：直接问 §2D 的执法者 `s2d_gate.py is-valid-backup`
    （内部 `_content_same`，与 verify/cancel/verify-all 同口径）。两份各写一份必然漂移。
    取不到判据（脚本缺失/超时/异常）⇒ 按无效处理并出声（fail-closed）。
    """
    try:
        r = subprocess.run([sys.executable, _S2D_GATE_SCRIPT, "is-valid-backup",
                            str(target), str(bak)],
                           capture_output=True, text=True, timeout=_BACKUP_JUDGE_TIMEOUT)
    except (OSError, subprocess.SubprocessError) as e:
        logger.warning("destructive-gate: 备份归因判据取不到（%s: %s）⇒ 视为无效备份 · fail-closed",
                       type(e).__name__, e)
        return False
    out = (r.stdout or "").strip()
    if r.returncode == 0:
        logger.info("destructive-gate: backup %s 通过归因判据（%s）", bak.name, out[:60])
        return True
    logger.warning("destructive-gate: backup %s 未通过归因判据（%s）⇒ 不算有效备份",
                   bak.name, (out or (r.stderr or "").strip())[:120] or f"rc={r.returncode}")
    return False


def _has_recent_backup(path: str, max_age_minutes: int = 10) -> bool:
    """检查目标路径是否有**可归因**的最近 .bak 备份。"""
    p = Path(path)
    stem = p.name
    if not stem:
        return False

    now = time.time()
    cutoff = now - max_age_minutes * 60

    # 2026-11-15（DB-2057）：§2D prepare 的备份落点已搬到 `<STATE_DIR>/s2d_bak/<目标绝对路径镜像>`
    #   （lib/s2d_backup_locate.py）。本函数只 glob 目标旁边 ⇒ 迁移后「按门禁指引先 prepare 再删」
    #   一律看不到备份（RM 类规则不走 _s2d_ok，走的就是这里）⇒ 变成无差别拦截。
    #   两处都扫，判据（时间戳/非空/内容可归因）一个字没改。
    _mdir = Path(_hermes_root(), "state", "s2d_bak", str(p.parent).lstrip(os.sep))
    _dirs = [p.parent] + ([_mdir] if _mdir != p.parent else [])

    for pat in (f"{stem}.bak", f"{stem}.bak.*"):
        _hits = [q for _d in _dirs for q in _d.glob(pat)]
        for bak in _hits:
            try:
                if bak.stat().st_size == 0:
                    continue
            except OSError:
                continue

            # 2026-09-11: 格式无关解析——兼容 4 位分钟级（历史）与 6 位秒级（s2d_gate 现用），
            # 并容忍同秒撞车自增后缀（.bak.<ts>_N）。原正则硬锚 \d{8}_\d{4}$ + %H%M，
            # 秒级名字匹配不上 → 只能退回 mtime 兜底（碰巧能用，非设计路径）。
            # 2026-11-15（DB-137 / 卡 t_6252116d）：**还要认 §2D 自己的命名 `.bak.s2d-<ts>`**。
            #   s2d_gate 自 2026-10-15 起给时间戳加 `s2d-` 前缀（避开上游 config_backups 的
            #   `config.yaml.bak.[0-9]*` glob，见 s2d_gate._unique_backup_path）⇒ 本正则
            #   要求 `.bak.` 后直接是数字，名字分支永不命中；而 copy2/copytree 保留源 mtime，
            #   mtime 分支同时失配 ⇒ 两条路一起死：按门禁指引「先 prepare 再删」仍被拦，
            #   只能再 cp -a 一份等量副本（实测 360M+77M）。同一处顺带堵一个洞：
            #   mtime 分支不看名字里的未来时间戳，`.bak.s2d-29991231_2359` 曾拿到永不过期通行证。
            ts_match = re.search(r'\.(?:s2d-)?(\d{8}_\d{4}(?:\d{2})?)(?:_\d+)?$', bak.name)
            if ts_match:
                raw_ts = ts_match.group(1)
                fmt = '%Y%m%d_%H%M%S' if len(raw_ts) == 15 else '%Y%m%d_%H%M'
                try:
                    bak_time = datetime.strptime(raw_ts, fmt).timestamp()
                    # 2026-11-01 修（独立审查 D-3）：原来只有下界，写一个未来时间戳
                    # （29991231_2359）就能拿到永不过期的通行证。加上界。
                    if bak_time > time.time() + 60:
                        logger.warning("destructive-gate: backup %s 时间戳在未来，视为伪造，忽略", bak.name)
                        continue
                    try:
                        _size_ok = bak.stat().st_size > 0
                    except OSError:            # 2026-11-01 补审：文件刚被删/无权限不能把异常抛穿
                        _size_ok = False
                    if bak_time > cutoff and _size_ok:
                        # 2026-11-12（D4）：时间戳/非空只是「像备份」，还要内容可归因才算数。
                        if not _backup_attributable(path, bak):
                            continue
                        logger.info("destructive-gate: backup %s (timestamp=%s) accepted",
                                    bak.name, raw_ts)
                        return True
                except (ValueError, OSError):
                    pass
            else:
                try:
                    if bak.stat().st_mtime > time.time() + 60:
                        logger.warning("destructive-gate: backup %s mtime 在未来，视为伪造，忽略", bak.name)
                        continue
                    if bak.stat().st_mtime > cutoff and bak.stat().st_size > 0:
                        if not _backup_attributable(path, bak):
                            continue
                        logger.info("destructive-gate: backup %s (mtime, no timestamp) accepted", bak.name)
                        return True
                except OSError:
                    pass

    return False


def _cmd_hash(command: str) -> str:
    """命令指纹（归一化空白后哈希）。

    2026-09-15 实测：确认码若写在命令的【中间】（例如贴在原有注释行末尾），剥离该码后
    残留的一个空格会让同一条命令被判成"绑定的是另一条命令"。空白差异不是语义差异 ——
    归一化后再哈希，确认码写在哪一行就不再有区别（末尾/中间/注释内皆可）。

    2026-10-09 补修（**本函数的承诺曾被调用方破坏**）：两个调用点原先传的是
    `scan_text[:200]` —— **先截断 200 字符、再进本函数归一化**。于是确认码只要落在前
    200 字符内，剥码残留的那个空格就会让 200 字符窗口右移 1 字符、尾部 token 被切在
    不同位置 ⇒ 哈希改变 ⇒ 恒报「绑定的是另一条命令」，人怎么贴码都过不去（实测复现）。
    而提示语当时写着「位置不影响校验」，与行为矛盾。
    修法：调用点改为传**完整** `scan_text`（不再截断）⇒ 归一化覆盖全串，位置真正无关。
    ⚠️ 新增调用方时**不要**对入参做截断。
    """
    # 2026-09-16 修自锁：门禁要求「把 @confirm:XXXXXX 写进命令文本本身再重发」，
    #   但本函数原先只归一空白、**不剥离该标记** ⇒ 带码重发时指纹必然改变 ⇒ 校验恒失败，
    #   任何人都过不去（实测三次，均报「绑定的是另一条命令」）。修：先剥离标记再归一空白哈希。
    stripped = re.sub(r"@confirm:[0-9A-Fa-f]{6}\b", "", command)
    # 2026-10-09 补：码若是「另起一个注释」贴在末尾（`… 2>&1  # @confirm:XXXXXX`），
    #   剥码后会残留一个孤立的 `#`，与「只加码、不动命令」的直觉不符 ⇒ 去掉**结尾**的
    #   分隔残留（空白 / # / ;）。只作用于结尾，命令本体一字不改，绑定强度不变。
    stripped = re.sub(r"[\s#;]+$", "", stripped)
    normalized = ' '.join(stripped.split())
    return hashlib.sha256(normalized.encode('utf-8')).hexdigest()[:16]


# ── v3 §2D 门禁（2026-08-11）：修改既有文件须经 s2d prepare ──
# 2026-10-10 审查 bef4c5b3 修：状态路径原硬编码 ~/.hermes ⇒ 非 default profile（HERMES_HOME 指向
#   profiles/<name>）下会读**另一个** pending 文件 ⇒ 读空 ⇒ 该拦的放行（fail-open，与 v12/v13 修的静默失效同族）。
#   统一走 _hermes_root()（定义见文件上方 OVERRIDE_LOG 处）：HERMES_HOME 优先，否则 ~/.hermes。
_S2D_PENDING = os.path.join(_hermes_root(), "state", "s2d_pending.json")
_S2D_EMERGENCY = os.path.join(_hermes_root(), "state", "s2d_emergency.flag")
_S2D_FILE_RULES = ('FILE-001', 'FILE-002', 'FILE-003', 'FILE-004')
# ── v3.1 豁免目录（2026-08-12）：自动流程（cron/agent）产出目录——生成物回退无意义且 at 回退有害（清空刚写内容）
#    豁免路径 = 纯生成物（cron 输出/kaah 产出/tmp），非生产配置。生产文件（scripts/plugins/config/state 等）不豁免。
# 2026-10-10 审查 bef4c5b3 修：前两条同样走 _hermes_root()——否则非 default profile 下，
#   本 profile 的 cron 产出/缓存**不在**豁免面内 ⇒ 正常作业被误拦（方向相反、同一根因）。
_S2D_EXEMPT_PREFIXES = (
    os.path.join(_hermes_root(), "cron", "output") + os.sep,
    os.path.join(_hermes_root(), "cache") + os.sep,
    "/tmp/",
    os.path.expanduser("~/kaah/_hermes_产出/"),
    os.path.expanduser("~/hermes-local/产出区/"),  # v5: 产出隔离区（门禁重定向目标，防循环）
)


_S2D_GATE_SCRIPT = os.path.join(_hermes_root(), "scripts", "s2d_gate.py")

# ── E21（2026-11-14 t_025c1a51）：批量豁免判定的缓存与边界 ────────────────────
# 事故链：一次 terminal 调用 → `_extract_write_targets` 拆出 22 个候选路径 → 逐路径起
#   `s2d_gate.py is-ephemeral`（每次 0.56–0.90s，最坏卡 5s）→ 单次 hook 12.65s、最坏
#   110s ≫ 框架 30s 上限 → 回调被放弃 → fail-closed 抑制窗 → 所有工具被瞬时拒绝。
# 修法：一次工具调用 = 一次批量判据（`is-ephemeral-many`）+ 结果短缓存；
#   批量失败 ⇒ 未命中路径「不豁免且不补跑」，把 hook 耗时钉在上界内（fail-closed 不放松）。
_S2D_EPH_CACHE_TTL = 60.0        # 缓存有效期（秒）：一次性目录归属不会秒级变化
_S2D_EPH_BATCH_MAX = 400         # 单次批量最多判几个路径（argv/耗时双保险）
_S2D_EPH_BATCH_TIMEOUT = 20      # 批量判据总预算（正常 ≈1.3s；超了就不再逐个补跑）
_EPH_STATE: 'dict[str, Any]' = {"cache": {}, "batch_failed": False}


def _s2d_ephemeral_check(path: str) -> 'tuple[bool, str]':
    """问 gate「这个路径是否一次性/生成物/prune 自管目录」⇒ (是否豁免, 可审计说明)。

    v15（2026-11-12 t_6652dc1d）：判据**单一来源**。三档判据（静态根表 /
    `_prune_owned_dirs()` 机械识别 / `.s2d-ephemeral` 标记）与 v17 的否决层全在
    `scripts/s2d_gate.py::_ephemeral_verdict`，这里只消费 `is-ephemeral` 的退出码，
    **绝不另抄一份目录名单**——抄一份就必然与 prepare 侧漂移（本卡修的正是这个缺陷）。

    fail-closed：路径不存在/不可执行/超时/异常/输出不认识 ⇒ **(False, 失败说明)**，
    保持「宁可拦」方向，并且**必须出声**（logger.warning + stderr 一行
    `S2D-EXEMPT-CHECK-FAILED …`）。静默降级成放行是绝对不允许的。
    """
    try:
        proc = subprocess.run(
            [sys.executable, _S2D_GATE_SCRIPT, "is-ephemeral", path],
            capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError) as exc:
        msg = (f"S2D-EXEMPT-CHECK-FAILED {path} —— 子命令调用失败（{type(exc).__name__}: {exc}），"
               "本次不豁免（fail-closed，仍要求 §2D）")
        logger.warning("%s", msg)
        print(msg, file=sys.stderr)
        return False, msg
    lines = [ln.strip() for ln in (proc.stdout or "").splitlines() if ln.strip()]
    head = lines[0] if lines else ""
    if proc.returncode == 0 and head.startswith("S2D-EPHEMERAL "):
        owner = next((ln[len("S2D-EPHEMERAL-OWNER "):].strip() for ln in lines[1:]
                      if ln.startswith("S2D-EPHEMERAL-OWNER ")), "")
        # gate 的行格式 = `S2D-EPHEMERAL <path> 判定依据：<reason>`：只取 reason 段，
        #   否则审计行里路径会重复出现两次（`判定依据：<path> 判定依据：…`）。
        _rest = head[len("S2D-EPHEMERAL "):].strip()
        _sep = "判定依据："
        why = _rest.split(_sep, 1)[1].strip() if _sep in _rest else _rest
        if owner:
            detail = f"该目录由 {owner} 自管清理（判定依据：{why}），删除不需要 §2D 备份"
        else:
            detail = f"一次性/生成物目录（判定依据：{why}），删除不需要 §2D 备份"
        return True, detail
    if proc.returncode == 1 and head.startswith("S2D-NOT-EPHEMERAL "):
        # 2026-11-12（t_d4b9ed53）：**「不放行」必须分得清是哪一种**。gate 现在会给两种
        #   「不放行」各起一行出声：否决层拒绝（备份面/Rule 13）与自动档未登记。
        #   原先这里一律静默 return —— 日志里「备份轮转区未被豁免」与「这根本不是一次性目录」
        #   长得一模一样，等于把一次安全决策藏起来了。这里只转述，不改判据（判据仍在 gate）。
        _extra = [ln for ln in lines[1:]] + [ln.strip() for ln in (proc.stderr or "").splitlines()]
        for ln in _extra:
            if "S2D-PRUNE-EXEMPT-REFUSED" in ln or "S2D-PRUNE-EXEMPT-UNREGISTERED" in ln:
                _msg = ln.split("🟡", 1)[1].strip() if "🟡" in ln else ln
                logger.warning("destructive-gate 不豁免：%s", _msg)
                print(_msg, file=sys.stderr)
                break
        return False, ""
    msg = (f"S2D-EXEMPT-CHECK-FAILED {path} —— 子命令异常退出 rc={proc.returncode} "
           f"out={head[:120]!r} err={(proc.stderr or '').strip()[:160]!r}，"
           "本次不豁免（fail-closed，仍要求 §2D）")
    logger.warning("%s", msg)
    print(msg, file=sys.stderr)
    return False, msg


def _s2d_prefetch_exempt(paths: 'list[str]') -> None:
    """把**一次**工具调用拆出的全部候选路径，用**一次**子进程批量判定（E21，t_025c1a51）。

    事故：`_s2d_exempt` 原先逐路径起 `s2d_gate.py is-ephemeral`。一次 terminal 调用拆出 22
    个候选路径 ⇒ 22 次解释器启动（每次 0.56–0.90s，最坏卡到 5s 上限），单次 hook 实测
    12.65s、最坏 110s ≫ 框架 hook 上限 30s ⇒ 回调被放弃 → fail-closed 抑制窗 → read_file /
    todo_list / execute_code / kanban_heartbeat 全被瞬时拒绝。判据一行不改（仍是 gate 的
    `_ephemeral_verdict`），只把 N 次进程启动换成 1 次（实测 22 条 ≈1.3s）。

    有界性（这条比省时间更重要）：本函数是唯一允许起批量进程的地方，超时 20s；
    **失败即置 batch_failed**，之后本线程未命中的路径一律「不豁免、也不再逐个补跑」
    （fail-closed + 有界），避免退回 N×5s 把框架上限再烧穿一次。
    """
    uniq = list(dict.fromkeys(p for p in (paths or []) if p))
    _EPH_STATE["batch_failed"] = False
    if len(uniq) <= 1:
        return  # 单/零路径：走原来的单次判定，省一层协议
    cache = _EPH_STATE["cache"]
    now = time.monotonic()
    todo = [p for p in uniq[:_S2D_EPH_BATCH_MAX]
            if not _eph_cache_fresh(cache.get(p), now)]
    if not todo:
        return
    if len(uniq) > _S2D_EPH_BATCH_MAX:
        logger.warning("S2D-EXEMPT-BATCH-TRUNCATED 候选路径 %d 个 > 上限 %d，超出部分按"
                       "「不豁免且不补跑」处理（fail-closed）", len(uniq), _S2D_EPH_BATCH_MAX)
        _EPH_STATE["batch_failed"] = True
    # 预算必须**跟着框架上限走**：固定 20s 在 cap=30s 下安全，但 cap 被调小时立刻变自杀式配置。
    #   取 min(20, 0.6*cap)，留 40% 余量给同一次 hook 里的其它检查（patch 解析/atq/git 等）。
    budget = _s2d_batch_budget()
    try:
        proc = subprocess.run(
            [sys.executable, _S2D_GATE_SCRIPT, "is-ephemeral-many", *todo],
            capture_output=True, text=True, timeout=budget)
    except (OSError, subprocess.SubprocessError) as exc:
        _EPH_STATE["batch_failed"] = True
        msg = (f"S2D-EXEMPT-BATCH-FAILED {len(todo)} 个候选路径 —— 批量判据不可用"
               f"（{type(exc).__name__}: {exc}）；本次不豁免、也不再逐个补跑"
               "（fail-closed + 有界耗时）")
        logger.warning("%s", msg)
        print(msg, file=sys.stderr)
        return
    if proc.returncode != 0:
        _EPH_STATE["batch_failed"] = True
        msg = (f"S2D-EXEMPT-BATCH-FAILED 批量判据异常退出 rc={proc.returncode} "
               f"err={(proc.stderr or '').strip()[:160]!r}；本次不豁免、也不再逐个补跑")
        logger.warning("%s", msg)
        print(msg, file=sys.stderr)
        return
    # 契约：结果行与入参**同序**（见 scripts/s2d_gate.py::cmd_is_ephemeral_many）。
    rows = [ln.split("\t") for ln in (proc.stdout or "").splitlines()
            if ln[:1] in ("0", "1") and "\t" in ln]
    for path, parts in zip(todo, rows):
        eph = parts[0] == "0"
        why = parts[2] if len(parts) > 2 else ""
        owner = parts[3] if len(parts) > 3 else ""
        if eph:
            detail = (f"该目录由 {owner} 自管清理（判定依据：{why}），删除不需要 §2D 备份"
                      if owner else f"一次性/生成物目录（判定依据：{why}），删除不需要 §2D 备份")
        else:
            detail = ""
        cache[path] = (now, eph, detail)
    if len(rows) < len(todo):
        _EPH_STATE["batch_failed"] = True
        logger.warning("S2D-EXEMPT-BATCH-PARTIAL 期望 %d 条结果、拿到 %d 条 —— 缺失项按"
                       "「不豁免且不补跑」处理（fail-closed）", len(todo), len(rows))


def _eph_cache_fresh(entry: Any, now: float) -> bool:
    """缓存条目是否仍在 TTL 内（一次性目录的归属不会在秒级变化，60s 足够挡住重复调用）。"""
    return bool(entry) and isinstance(entry, tuple) and len(entry) == 3 and \
        (now - float(entry[0])) <= _S2D_EPH_CACHE_TTL


def _s2d_batch_budget() -> float:
    """批量判据的墙钟预算 = min(默认 20s, 0.6 × 框架 hook 上限)，下限 5s。

    事故的本质是「hook 内部耗时不受上限约束」：门禁把框架 30s 的上限当成了不存在，
    于是自己先被 kill、再触发抑制窗。预算跟着上限走，才是把约束接上。
    """
    budget = float(_S2D_EPH_BATCH_TIMEOUT)
    try:
        from hermes_cli.plugins import _resolve_hook_callback_timeout as _cap
        cap = float(_cap())
        if cap > 0:
            budget = min(budget, 0.6 * cap)
    except Exception as exc:  # noqa: BLE001 —— 读不到上限就退回默认值（不静默：见下）
        logger.debug("destructive-gate: 读框架 hook 上限失败（%s），批量预算用默认 %.0fs",
                     type(exc).__name__, budget)
    return max(5.0, budget)


def _s2d_exempt(path: str) -> bool:
    """v3.1: 路径命中豁免前缀 → 自动流程产出，跳过 §2D（免 prepare）

    2026-09-17 追加：目标本身就是「备份产物」时同样豁免。§2D 的正路是为目标做一份备份
    （目录走 shutil.copytree），而**对一份备份再备份一次**属自相矛盾——既违背删除意图，
    又要再占一份等量空间（实测：3 棵旧源码树 11.4G，门禁要求先 copytree 5.1G 副本）。
    判据见 _is_backup_artifact()（只认 .bak/-bak/.old/.orig/~ 这类备份语义 token）。

    2026-11-12（t_6652dc1d）追加第三档：**一次性/生成物/prune 自管目录**走
    `s2d_gate.py is-ephemeral`（与 prepare 侧同一份判据）。起因：prepare 侧已拒收 prune
    目录（t_6e77d769），删除侧只认上面这张前缀表 ⇒ `governance/guard_failures/` 里的留证
    **两头堵**：`rm` 被拦（未走 §2D）、`prepare` 被 S2D-REJECT-EPHEMERAL 拒；worker 撞上
    只会去摸紧急 flag、绕门禁、或把文件挪进 /tmp 再删（**丢证据**）。
    口径：本档豁免只改「要不要 §2D 备份」，不改「能不能删」——这些目录的文件由清理器自管
    （见 gate 的 `_prune_owned_dirs()` provenance），回退备份本就无意义且会被清理成死账。

    2026-11-12（用户裁定）——**放行面收窄**：gate 侧第三档现在只对
    「人工登记进 `_EPHEMERAL_ROOTS`」的目录返回 exit 0。自动识别出来的目录（机械判据 /
    `.s2d-ephemeral` 标记）默认**不免**，并出声 `S2D-PRUNE-EXEMPT-UNREGISTERED`；
    命中否决层（NAS 面 / restic 仓库 / 备份语义段 / `~/kaah`、`~/.hermes/memories`、
    `~/.hermes/state`）则出声 `S2D-PRUNE-EXEMPT-REFUSED`。理由：prune 修好之后，
    NAS 月度备份轮转区被机械档认成「自动清理目录 ⇒ 免 §2D」，Rule 13「备份只写不删」
    在备份根上失去了 §2D 拦截。误豁免看不见（备份没了），机械档瞎掉看得见（红警/死锁）。
    这里**不另抄任何名单**，仍然只消费 gate 的退出码 + 转述 gate 的出声行。
    """
    if _is_backup_artifact(path):
        return True
    if any(path.startswith(prefix) for prefix in _S2D_EXEMPT_PREFIXES):
        return True
    # E21：先看本次调用批量预取的结果；批量判据失败时**不补跑**（有界 + fail-closed）。
    _hit = _EPH_STATE["cache"].get(path)
    if _eph_cache_fresh(_hit, time.monotonic()) and _hit is not None:
        _eph_c, _detail_c = bool(_hit[1]), str(_hit[2])
        if _eph_c:
            logger.warning("S2D-EXEMPT-EPHEMERAL %s —— %s", path, _detail_c)
        return _eph_c
    if _EPH_STATE.get("batch_failed"):
        logger.warning("S2D-EXEMPT-SKIPPED %s —— 批量判据本轮已失败，未命中项按不豁免处理"
                       "（fail-closed，且不逐个补跑以免烧穿 hook 上限）", path)
        return False
    _eph, _detail = _s2d_ephemeral_check(path)
    if _eph:
        logger.warning("S2D-EXEMPT-EPHEMERAL %s —— %s", path, _detail)
    return _eph


def _s2d_emergency_active() -> bool:
    """紧急解锁 flag 存在 → 全部 FILE 规则放行（显式人工通道，L3 盯防）"""
    return os.path.exists(_S2D_EMERGENCY)


def _at_job_alive(at_id) -> bool:
    """at 任务存活检查——精确匹配 job id（awk $1 + grep -x 语义）"""
    if not at_id:
        return False
    try:
        proc = subprocess.run(["atq"], capture_output=True, text=True, timeout=10)
        for line in proc.stdout.splitlines():
            parts = line.split()
            if parts and parts[0] == str(at_id):
                return True
        return False
    except Exception:
        return False


def _get_pending(path: str) -> dict:
    """读 s2d_pending.json 中该路径记录。

    2026-10-10 审查 7b0dbccc #7/#8 修正：
      · 原 docstring 写「损坏 → 保守放行」，但返回 {} 后 _s2d_ok 判 False ⇒ 实际是**保守拦下**；
        注释与实现相反（D0.1），现按实现写清口径。
      · 原只捕获 FileNotFoundError / JSONDecodeError ⇒ PermissionError、IsADirectoryError
        等 OSError 会向上抛，可能让 pre_tool_call 钩子异常失败（门禁整个失效）。现统一兜住。
    """
    try:
        with open(_S2D_PENDING, encoding="utf-8") as f:
            data = json.load(f)
        return data.get(path, {}) if isinstance(data, dict) else {}
    except (OSError, ValueError):
        # 读不到/坏文件 ⇒ 返回空记录 ⇒ 调用方 _s2d_ok 判 False ⇒ **保守拦下**（不是放行）
        return {}


def _ledger_closed(rec: dict) -> bool:
    """§2D 台账「已结案」判据 —— 与 scripts/s2d_gate.py::_closed 同口径（v14 2026-11-12）。

    三种终端态：verified（验过）/ cancelled（人弃用）/ unrecoverable（目标+备份双缺失、
    at 已触发、无同族后继 ⇒ 证据灭失，由 reconcile 收口）。
    ⚠️ 漏第三个 ⇒ 已收口的死账会被当成「有效 prepare 依据」自动放行对该路径的写入，
       或让 autoverify 去 verify 一条已经没有备份的记录（都是静默错判）。
    """
    return bool(rec.get("verified") or rec.get("cancelled") or rec.get("unrecoverable"))


def _s2d_ok(path: str) -> bool:
    """v3: L1 唯一放行判据——pending 未结案 + at 存活 + 备份文件存在。

    v13（2026-10-10）：结案判据含 `cancelled`——cancel 过的记录不再算「有有效 prepare」
    （否则一个已弃用的记录会被当成放行依据）。
    """
    if _s2d_exempt(path):
        return True  # v3.1: 豁免目录（自动流程产出）直接放行
    if _s2d_emergency_active():
        return True  # 紧急解锁
    rec = _get_pending(path)
    if not rec or _ledger_closed(rec):
        return False
    # 2026-11-11 修（审查 b8815bba）：`rec.get("backup", "")` 在键存在但值为 null 时
    #   返回 None ⇒ os.path.exists(None) 抛 TypeError ⇒ 钩子异常（框架侧无论 fail-open
    #   还是 fail-closed 都是错的行为）。同族写法见 _dirwide_s2d_block/_relocate_s2d_block。
    if not os.path.exists(rec.get("backup") or ""):
        return False  # 备份缺失（对称残留洞修复）
    if not _at_job_alive(rec.get("at_id")):
        return False  # at 已死
    return True


# ── v14 减法①（2026-11-10 owner 批准）：同会话重复修改 → 自动补票 ──
# 背景：s2d-autoverify 每次写入成功后即自动结案（实测 prepare 后 37 秒），
#   于是同一会话里第二次改同一文件必然被拦，人被迫反复手跑 prepare
#   （30 天实测 102 次 §2D 拦截，占全部工具报错的 21%）。
# 口径：仅当该路径在窗口内**有过 prepare 记录**才自动补票——没准备过的新目标仍走拦截，
#   保持「第一次必须由人决定」；自动补票后仍走 _s2d_ok 复核（备份存在 + at 存活），
#   不满足照样拦。大文件不自动（避免复制 GB 级文件）。
# 逃生阀：DESTRUCTIVE_GATE_AUTO_REPREPARE=0。
# v14.2（2026-11-10 用户裁定）：取消 1800s 时间窗，改为
#   **同会话 + 同文件 + mtime 未变** 三条同时成立才自动补票、无时间上限。
#   同会话 = 该路径的 prepare 事件发生在当前 gateway 进程生命周期内；
#   mtime 未变 = 文件当前 mtime ≤ 该事件 ts（prepare 之后没再被改过）。
#   ⇒ 文件没动过，隔多久都免票；文件动过就必须重新准备。
_AUTO_REPREPARE_MAX_BYTES = 5 * 1024 * 1024
_AUTO_REPREPARE_ENABLED = os.environ.get(
    "DESTRUCTIVE_GATE_AUTO_REPREPARE", "1").lower() not in ("0", "false", "no")
_S2D_HISTORY = os.path.join(_hermes_root(), "state", "s2d_history.jsonl")
_HISTORY_SCAN_BYTES = 4 * 1024 * 1024


def _proc_start_ts() -> float:
    """当前进程（gateway）启动的 epoch 秒；读不到返回 0.0（一律不算同会话，保守）。"""
    try:
        btime = None
        with open("/proc/stat", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("btime "):
                    btime = float(line.split()[1])
                    break
        if btime is None:
            return 0.0
        with open("/proc/self/stat", encoding="utf-8") as fh:
            rest = fh.read().rsplit(") ", 1)[1].split()
        return btime + float(rest[19]) / os.sysconf("SC_CLK_TCK")
    except (OSError, ValueError, IndexError):
        return 0.0


def _recently_prepared(path: str) -> bool:
    """同会话 + 同文件 + mtime 未变 → True（v14.2，无时间上限）。

    ⚠️ 已知边界（2026-11-11 审查补注）：历史文件只回看尾部 `_HISTORY_SCAN_BYTES`(4MB)。
      同一 gateway 会话内事件量超过 4MB 后，早先的 prepare 事件会被挤出扫描窗口 ⇒ 本函数
      返回 False ⇒ **失去自动补票**（方向是 fail-closed：要求重新 prepare，不会误放行）。

    三条缺一不可：
      · 同会话：该路径最近一次 prepare 事件 ts ≥ 当前 gateway 启动时间
      · 同文件：realpath 全等**且 dev/inode 全等**（2026-11-11 修，审查 d41619a0：
      原先只比 abspath ⇒ prepare 后把路径换成另一个 mtime 更旧的文件、
      或把 symlink 重定向到旧文件，仍被当成「同一个文件」自动补票 ⇒ 可能对
      非 prepare 文件执行破坏操作）
      · mtime 未变：文件当前 mtime ≤ 该事件 ts（prepare 之后没再被改过）。2026-11-11 修
      （审查 61d6bbda）：原为 `<= ts + 1.0`，那 1 秒容差留了「prepare 后 1 秒内改文件」
      的窗口；现要求严格 ≤ ts。
    """
    target = os.path.realpath(os.path.abspath(os.path.expanduser(path)))
    boot = _proc_start_ts()
    if boot <= 0:
        return False
    try:
        st = os.stat(target)
    except OSError:
        return False
    cur_mtime = st.st_mtime
    cur_sig = (st.st_dev, st.st_ino)
    try:
        with open(_S2D_HISTORY, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - _HISTORY_SCAN_BYTES))
            tail = f.read().decode("utf-8", "replace")
    except OSError:
        return False
    for line in reversed(tail.splitlines()):
        if '"prepare"' not in line:
            continue
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if ev.get("event") != "prepare":
            continue
        try:
            ev_path = os.path.realpath(os.path.abspath(ev.get("target", "")))
        except (OSError, ValueError):
            continue
        if ev_path != target:
            continue
        # 同一 realpath 但 dev/inode 变了 ⇒ 期间被换成另一个文件，不算「同一个文件」
        ev_sig = (ev.get("dev"), ev.get("ino"))
        if None not in ev_sig and tuple(ev_sig) != cur_sig:
            continue
        try:
            ts = datetime.fromisoformat(ev.get("ts", "")).timestamp()
        except (ValueError, TypeError):
            continue
        if ts < boot:
            return False          # 本会话没准备过 → 不免票
        return cur_mtime <= ts   # prepare 之后文件没动过才免票（严格比较，无 1 秒容差）
    return False


def _can_auto_reprepare(path: str) -> bool:
    """无副作用的资格判定（v14.1，审查 e0850de6 修复）。

    把「能不能补票」和「补票动作」拆开：调用方必须**先对所有目标判定完，再统一补票**。
    否则会出现「A 补票已落地、B 判定失败 ⇒ 整体 block」——A 的 prepare 记录已经写进
    history，于是「注定失败的多目标提交」也能刷新 A 的 30 分钟窗口（可绕开授权窗口）。
    """
    try:
        if os.path.getsize(path) > _AUTO_REPREPARE_MAX_BYTES:
            return False
    except OSError:
        return False
    if not _recently_prepared(path):
        return False
    script = os.path.join(_hermes_root(), "scripts", "s2d_gate.py")
    return os.path.exists(script)


def _auto_reprepare(path: str) -> bool:
    """同会话重复修改时自动跑一次 prepare（保留回退点，不拦人）。"""
    if not _can_auto_reprepare(path):
        return False
    script = os.path.join(_hermes_root(), "scripts", "s2d_gate.py")
    try:
        proc = subprocess.run(
            [sys.executable, script, "prepare", path,
             "--reason", "auto-reprepare: 同会话重复修改自动补票"],
            capture_output=True, text=True, timeout=45)
    except (OSError, subprocess.SubprocessError):
        return False
    if proc.returncode != 0:
        logger.warning("destructive-gate AUTO-REPREPARE failed: path=%s rc=%s %s",
                       path, proc.returncode, (proc.stderr or "")[:200])
        return False
    return True


def _load_output_extensions() -> set[str]:
    """v5: 读产出扩展名配置（单一来源，门禁+哨兵共用）"""
    try:
        # 2026-10-10 审查 7b0dbccc #1/#6：原硬编码 ~/.hermes ⇒ 非 default profile 下读到
        # 错误/不存在的配置，静默回落默认扩展名集合 ⇒ 产出区重定向对该 profile 失效。
        conf = os.path.join(_hermes_root(), "scripts", "output_extensions.conf")
        with open(conf, encoding="utf-8") as f:
            return {ln.strip().lower().lstrip(".") for ln in f if ln.strip() and not ln.startswith("#")}
    except OSError:
        return {"md", "json", "txt", "csv", "xlsx", "pdf", "docx", "pptx"}  # 缺配置 → 默认清单


# 2026-09-28 修（用户批准）：`~/.hermes/daily/` 已从本表**移除**。
#   背景：daily/ 是 prep 管道的**规范产出目录**（verify_prep_output.sh / ingest_daily.py /
#   日备份 / prep_scan.py 全部按这个路径读），却同时被列作"临时目录" ⇒ write_file/patch
#   打向它会被产出区重定向拦掉，导致对**已存在日期的任何重跑/补跑**都要绕道
#   （2026-09-28 实证：Flash 复测时重建 9-27 prep 踩到，靠"写 staging → cp → §2D"绕过）。
#   移除后 daily/ 的写入回归 §2D 管辖 —— 对既有文件而言是**更严**的一档，不是弱化。
#   保留 `/tmp/` 与 `cache/`：它们确实是可丢弃的中转区。
# 2026-10-10 审查 7b0dbccc #6：原硬编码 ~/.hermes ⇒ 非 default profile 下临时区判定用的是
# 另一个 profile 的目录（该拦的形态可能被当临时区放行）。统一走 _hermes_root()。
_TMP_PREFIXES = ("/tmp/", os.path.join(_hermes_root(), "cache") + os.sep)


def _output_slug() -> str:
    """产出区 profile 子目录名（配置外移；代码里不含 profile 人名字面量）。

    解析顺序（2026-10-10 立，配合 ~/.hermes/config/output_redirect.yaml）：
      ① `HERMES_OUTPUT_SLUG` 环境变量（临时覆盖 / 测试）
      ② 配置文件 `slugs:` 映射（本机配置，非发布面）
      ③ 由 `HERMES_HOME` 推导：`<...>/profiles/<name>` ⇒ `<name>`
    都拿不到 ⇒ 回落 `main` **并出声告警**（不静默写到错目录）。
    """
    env = os.environ.get("HERMES_OUTPUT_SLUG")
    if env:
        return env
    slugs = {}
    # 2026-11-12（t_7a2279ef / D12）：原来硬编码 ~/.hermes/config ⇒ HERMES_HOME 指向
    # 品牌 profile（…/profiles/<x>）时读的是**默认 profile** 的配置（探针实测串味：改自己
    # 那份 config 不生效、改默认那份反倒生效）。profile 目录名优先的口径不变，只是根目录
    # 改由 _hermes_root() 求。
    cfg = os.path.join(_hermes_root(), "config", "output_redirect.yaml")
    try:
        import yaml
        with open(cfg, encoding="utf-8") as fh:
            slugs = (yaml.safe_load(fh) or {}).get("slugs") or {}
    except Exception:
        slugs = {}
    hh = os.environ.get("HERMES_HOME", "").rstrip("/")
    base = os.path.basename(hh) if hh else ""
    if base and base not in (".hermes", "profiles"):
        return base
    slug = slugs.get("main") or slugs.get("default")
    if slug:
        return slug
    print("⚠️ _output_slug: 无法确定产出区子目录（HERMES_OUTPUT_SLUG / output_redirect.yaml / "
          "HERMES_HOME 均未给出），回落 main", file=sys.stderr)
    return "main"


# ── D11（2026-11-12 / t_7a2279ef）：私有标识外移 ──
# 病灶：执法者本体写死了品牌仓名与账号（触发判据 `if "…" not in t` + 提示文案里的
# `repos/<owner>/<repo>`、未渲染的模板占位符）⇒ ① 换机器/换品牌时门禁行为随代码变，
# 而「配在哪」代码里查不到；② 开源/交付要改整个文件；③ 模板串泄露内部渲染形态。
# 现在：受保护仓清单落 `protected_repos.txt`（一行一个 `owner/repo` 或裸仓名，# 注释），
# 提示文案走通用模板。清单为空 ⇒ 守卫不触发（行为由配置决定，而非代码字面量）；
# 清单读不出 ⇒ 出声（不静默关掉执法）。
PROTECTED_REPOS_FILE = os.path.join(_hermes_root(), "protected_repos.txt")


def _protected_repos() -> list[str]:
    """读受保护仓清单（`owner/repo` 或裸仓名；# 注释、空行忽略）。

    2026-11-12（D11）：清单不在代码里。文件不存在 ⇒ 记 info（本机没配受保护仓，可能有意
    也可能是配置漂了）；读失败 ⇒ **warning 出声**（静默当作没配置等于悄悄关掉执法）。
    """
    lines: list[str] = []
    try:
        with open(PROTECTED_REPOS_FILE, encoding="utf-8") as fh:
            lines = fh.readlines()
    except FileNotFoundError:
        logger.info("destructive-gate: 未配置 %s ⇒ 受保护仓推送守卫不触发", PROTECTED_REPOS_FILE)
    except OSError as e:
        logger.warning("destructive-gate: 受保护仓清单读不出（%s: %s）⇒ 守卫不触发，请检查 %s",
                       type(e).__name__, e, PROTECTED_REPOS_FILE)
    items = [ln.split("#", 1)[0].strip() for ln in lines]
    return [x for x in items if x]


def _protected_repo_hit(text: str) -> str:
    """文本命中的受保护仓条目（空=没命中），不区分大小写。

    `owner/repo` 条目两种形态都要认：① 全串（`…/repos/owner/repo/contents`、`owner/repo` 字面量）；
    ② 只认 repo 段（`/tmp/…/repo`、`cd repo && git push`）——本地路径里没有 owner，
    只比全串等于对路径形态完全不设防（2026-11-12 夹具实测：workdir 形态整条漏判）。
    """
    low = (text or "").lower()
    for entry in _protected_repos():
        e = entry.strip().lower()
        if not e:
            continue
        if e in low:
            return entry.strip()
        tail = e.rsplit("/", 1)[-1]
        if "/" in e and tail and tail in low:
            return entry.strip()
    return ""


def _protected_master_msg(repo: str) -> str:
    """受保护仓 master 直推提示文案（D11：通用模板，不内嵌品牌仓名/账号/模板占位符）。"""
    return (
        f"🚫 {repo} 的 master 只由工程师合并（MEMORY 2026-10-30 铁律）。\n\n"
        "本机只开基于最新 master 的干净 PR（POST /api/v1/repos/<owner>/<repo>/pulls）。\n"
        "不要直推 master，也不要用 contents API 写 master。\n"
        "确需直推：由工程师操作（或由用户在外部 shell 显式执行）。"
    )


def _push_targets_master(text: str, cwd: Optional[str] = None) -> bool:
    r"""git push 的 refspec 是否指向 master（2026-11-01 修，独立审查 D-4）。

    原判据 `(?<![\w/-])master(?![\w/-])` 因为 lookbehind 排除 `/`，
    导致 `refs/heads/master`、`HEAD:master`... 前者被漏放行；同时 `feature/master`
    这类分支名反而不该拦。这里按 refspec 逐个判断：
      master / +master / HEAD:master / :master / refs/heads/master / *:refs/heads/master

    2026-11-01 二次修（DG-I2，历史审计发现）：
      原实现正则写的是 `\bgit\b[^;\n]*\bpush\b(.*)$` —— `[^;\n]` 不允许跨 `;`，
      于是 `git push origin feat ; git push origin master` 里第二个 push 匹配不上，
      `tail` 只拿到第一段的 refspec ⇒ **链式命令里的 master 推送被漏判放行**。
      同一根因还带出一个反向误判：`echo 'git push origin master'` 引号里的字符串被当真命令。
      现在改为：按 shell 分隔符切段 → 每段先抹掉引号内容再确认「这段是不是 push」，
      refspec 仍从原段解析（保留引号，后面 strip 处理）。
    """
    for seg in re.split(r"&&|\|\||[;&|\n]", text or ""):
        if not seg.strip():
            continue
        # 抹掉引号内容，仅用于判断「这段里是否真有 git push 指令」
        probe = re.sub(r"'[^']*'|\"[^\"]*\"", "''", seg)
        if not re.search(r"\bgit\b[^\n]*\bpush\b", probe):
            continue
        m = re.search(r"\bgit\b[^\n]*?\bpush\b(.*)$", seg)
        if not m:
            continue
        tail = m.group(1)
        for tok in tail.split():
            tok = tok.lstrip("+").strip("'\"")
            if not tok or tok.startswith("-"):
                continue
            dst = tok.split(":", 1)[1] if ":" in tok else tok
            dst = dst.strip()
            # 2026-11-01 修（补审）：startswith 会把 `refs/heads/master-backup` 误判成推 master
            if dst in ("master", "refs/heads/master"):
                return True
        # 2026-11-01 修（独立审查 DG-I1）：`git push origin`、`git push -f origin HEAD`
        # 不带 refspec ⇒ 推的就是当前分支，原来直接 return False 放行。
        # 静态无从得知当前分支 ⇒ 只在这两种形态下现场问一次 git（2s 超时，失败即按不安全处理）。
        _pos = [t.lstrip("+").strip("'\"") for t in tail.split()
                if t and not t.startswith("-")]
        if len(_pos) <= 1 or _pos[1] in ("HEAD", "@", "HEAD:HEAD"):
            _branch = _current_branch(text, cwd)
            # 2026-11-02 修（存量审查）：问不到分支（空串：非 git / 超时 / 权限）
            # 时不能当作「不是 master」放行——本 guard 只在受保护仓触发，
            # fail-closed 才是注释承诺的「失败即按不安全处理」。
            if _branch == "master" or not _branch:
                return True
    return False


def _current_branch(text: str, cwd: Optional[str] = None) -> str:
    """取 git 当前分支；问不到返回空串（调用方自行决定宽松/严格）。

    2026-11-02 修：支持 `git -C <repo> push` 与调用方传入的 workdir，
    否则 `git -C .../<受保护仓> push origin master` 会问到错误仓库。
    """
    if not cwd:
        # 2026-11-07 修（用户批准，审查 9e575d5c/47ea5824）：
        #   ① 旧实现取**第一条** `git -C`；`cd A && git -C B push` 实际说的是 B ⇒ 取最后一条。
        #   ② 旧正则 `([^\s;&|]+)` 遇到带空格的引号路径（`git -C "/tmp/a b"`）只截到前一段 ⇒ 问错仓库。
        _GIT_C = r"\bgit\s+-C\s+(?:\"([^\"]+)\"|'([^']+)'|([^\s;&|]+))"
        _hits = re.findall(_GIT_C, text or "")
        if _hits:
            cwd = os.path.expanduser(next(x for x in _hits[-1] if x))
    if not cwd:
        _CD = r"\bcd\s+(?:\"([^\"]+)\"|'([^']+)'|([^\s;&|]+))"
        _hits = re.findall(_CD, text or "")
        if _hits:
            cwd = os.path.expanduser(next(x for x in _hits[-1] if x))
        else:
            cwd = os.getcwd()
    try:
        out = subprocess.run(["git", "-C", cwd, "rev-parse", "--abbrev-ref", "HEAD"],
                             capture_output=True, text=True, timeout=2)
        return out.stdout.strip() if out.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def _protected_repo_push_guard(args: Any) -> str:
    """拦截本机向**受保护仓**（`protected_repos.txt`）的 **master** 写入，返回提示文案（空=放行）。

    背景（2026-10-31 实测）：本机用 contents API 向受保护仓 master 直推过 commit，
    违反 MEMORY「master 只由工程师合并，本机只开 PR」。此前只有软规则、没有执法者 ——
    属于纸老虎，本规则补上执法。

    放行：开 PR（/pulls）、只读请求（GET）、写非 master 分支。
    2026-11-12（t_7a2279ef / D11）：触发判据与文案里的私有标识外移到清单/通用模板；
    清单为空 ⇒ 本 guard 不做任何拦截（无受保护仓 = 无规则可执），但清单**读失败**会 warning。
    """
    if not isinstance(args, dict):
        return ""
    texts = []
    for key in ("command", "code", "content", "new_string", "workdir"):
        val = args.get(key, "")
        if isinstance(val, str) and val:
            texts.append((key, val))
    workdir = args.get("workdir", "")
    repo_hint = workdir if isinstance(workdir, str) else ""
    _hint_repo = _protected_repo_hit(repo_hint)
    for _key, t in texts:
        _repo = _protected_repo_hit(t) or _hint_repo
        if not _repo:
            continue
        cwd_hint = None if re.search(r"\bgit\s+-C\b", t) else (repo_hint or None)
        # A) Gitea contents API 写入；branch 缺省 = 默认分支（master）
        # 2026-11-12（D11）：原来正则里写死仓名；仓名命中的判定已上移到 _protected_repo_hit
        if re.search(r"/repos/[^\s\"']+/contents", t, re.I):
            if re.search(r"/pulls\b", t, re.I):
                continue
            # 2026-10-31 修（存量审查）：原来只认 PUT/POST/-d —— `-XDELETE` 删 master 文件不拦。
            is_write = bool(re.search(r"(-X|--request)\s*['\"]?(PUT|POST|DELETE|PATCH)|(-d\s|--data)", t, re.I))
            if not is_write:
                continue
            m = re.search(r"[\"']branch[\"']\s*:\s*[\"']([^\"']+)[\"']", t)
            if (m is None) or (m.group(1).strip().lower() == "master"):
                return _protected_master_msg(_repo)
        if _key in ("content", "new_string"):
            continue          # 文件正文不判 push：写脚本 ≠ 执行脚本，避免误伤正常文档
        # B) git push 到 master（同一段命令里既有 push 又有 master）
        # 2026-10-31 修（存量审查）：`\bmaster\b` 会把 `feature/master`、`master-backup` 也算进来
        #   ⇒ 误拦正常推送。改成「分支名整体等于 master」：前边界不能是 / 或 - 之类的名字字符。
        if re.search(r"\bgit\b[^;\n]*\bpush\b", t) and _push_targets_master(t, cwd=cwd_hint):
            return _protected_master_msg(_repo)
    return ""


def _output_redirect(tool_name: str, args: Any) -> tuple[Optional[str], Optional[str]]:
    """v5: 产出区重定向检测——write_file/patch 目标在临时目录+产出扩展名 → (目标产出区路径, 提示)

    返回 (redirect_path, message)；不命中 → (None, None)。
    投递方式（2026-09-12 修）：框架只认 block/approve，没有 warn 通道 → 以 block 送达提示，
    Agent 见到提示后改道重发。原「只提示不阻断」在框架层不可实现（warn 被静默吞掉）。
    """
    # 2026-11-11 修（审查 e041c19e）：原先只认 write_file/patch ⇒ MCP 写通道
    #   （mcp__*__write_file / __edit_file …）把 .md/.json 产出写到 /tmp 或 cache 时
    #   既不重定向也不提示，产出被清理而丢失。改用 _is_write_tool 的同一判据。
    # 2026-11-12 修（registry_guard 实测回归，夹具 daily-dir-not-tmp-prefix T3/T4 转红）：
    #   上一句「改用 _is_write_tool」是个**语义误接**——`_is_write_tool` 是 §2D 侧的口径
    #   （_S2D_WRITE_TOOLS = execute_code/terminal + mcp__*__write_file），**不含 write_file/patch
    #   本身**。直接套用 ⇒ 覆盖面从「write_file/patch + MCP」缩到「execute_code/terminal + MCP」：
    #   新增了 MCP 通道，却把**主通道**（write_file/patch）整类丢了 ⇒ 写 /tmp 或 cache 的
    #   .md/.json 产出不再重定向也不再提示（正是本函数要防的丢失）。修法：显式并集，
    #   主通道 + §2D 口径 + MCP 归一，三者取并。
    if not (tool_name in ("write_file", "patch") or _is_write_tool(tool_name)):
        return None, None
    if not isinstance(args, dict):
        return None, None
    # 只取「产出目标」键：move_file 的 source 是**源**，写它会把搬走误判成产出。
    path = ""
    for _k in ("path", "file_path", "destination", "dest", "target"):
        _v = args.get(_k)
        if isinstance(_v, str) and _v:
            path = _v
            break
    if not path:
        return None, None
    resolved = os.path.abspath(os.path.expanduser(path))
    if not any(resolved.startswith(p) for p in _TMP_PREFIXES):
        return None, None
    ext = os.path.splitext(resolved)[1].lstrip(".").lower()
    if ext not in _load_output_extensions():
        return None, None

    # 产出区 profile 子目录名：2026-10-10 重构（原实现把 profile 人名字面量硬编码在判断里，
    # 命中 D1 隐私规则）——改为配置外移，代码零人名字面量，见 _output_slug()。
    profile = _output_slug()

    target = os.path.expanduser(f"~/hermes-local/产出区/{profile}/")
    filename = os.path.basename(resolved)
    redirect = os.path.join(target, filename)
    msg = (
        f"💡 v5 产出区重定向：{path} 是临时目录（产出不可丢弃）。\n"
        f"请写入产出区：{redirect}\n"
        f"（临时目录仅中转；产出区已被备份覆盖）"
    )
    return redirect, msg


# ── v6 §2D 覆盖缺口修复（S09-7 修法·阶段 1，2026-09-11）──
# 背景：FILE-004 的 tools 名单只有 write_file/patch/MCP 写工具，不含 execute_code / terminal，
#      导致 Python open(...,'w')、shell 重定向、sed -i、tee 等写入绕过 §2D。
# 设计：按「写操作特征」提取字面量目标路径（只认写、不认读），只读命令不受影响；
#      规则落在本文件=代码层执法（root 域 YAML 不可变时的可用路径）；
#      DESTRUCTIVE_GATE_S2D_WRITE=0 可临时降级（与既有 _FS_CHECK_OFF 同族逃生阀）。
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
_SCRIPT_CALL_RE = re.compile(
    r"(?:^|[\s;|&(])(?:bash|sh|zsh|dash|python3?(?:\.\d+)?|source)\s+"
    r"([\"']?)([^\s'\"|;&()<>]+\.[A-Za-z0-9]+)\1"
)
_SCRIPT_BODY_EXTS = (".sh", ".bash", ".py", ".zsh")
_SCRIPT_BODY_MAX_BYTES = 262144
_SCRIPT_BODY_MAX_FILES = 5

# 2026-10-21：脚本体「命令模式」扫描的规则白名单。
# 缺口（审查发现 key=6534a0b4d50c870d / 1a0d0ba2cf217fb9）：
#   门禁只对**命令文本**跑 patterns ⇒ `bash saved.sh` 里写 mkfs.ext4 /dev/sda 完全不匹配，
#   等于给不可逆操作留了一扇「存盘再执行」的侧门。
# 现有 `_script_body_write_targets` 只提取**写目标**，不匹配命令模式，所以堵不住这一类。
# 范围刻意收窄到「设备级不可逆 + 外联」：DEV-001/002/003 + ENC-001 + NET-001/002/005。
#   2026-11-07 加 NET（用户批准，审查 ffa08744）：`bash script.sh` 里藏 `ssh evil` 时，
#   命令文本本身没有外联目标 ⇒ 旧白名单不扫正文，NET 判据整段失效。
#   加 NET 不会误伤合法运维：NET 规则本身按 net_allow_hosts.txt 白名单放行。
#   仍不扩大到 RM-001/MV-001：日常运维脚本正文里本来就有 rm -r / mv，全量扫会变成噪音源。
_BODY_SCAN_RULE_IDS = frozenset({"DEV-001", "DEV-002", "DEV-003", "ENC-001",
                                 "NET-001", "NET-002", "NET-005"})

_WRITE_SKIP_PREFIXES = ("/dev/", "/proc/", "/sys/")
_WRITE_SKIP_EXACT = {"-", "&1", "&2"}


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


_DOC_TRIPLE_RE = re.compile(r'"""[\s\S]*?"""|\'\'\'[\s\S]*?\'\'\'')
_DOC_TICK_FLAG_RE = re.compile(r"`[^`\n]*restart-flag[^`\n]*`")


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


# v7（2026-10-08）：治 s2d-execute-code-indirect-write —— 变量间接写目标原先提取不到。
# 只做**单层、字面量**赋值消解（`NAME = "/abs/path"`），不做数据流分析：
# 假阴性有界（多层赋值/拼接/环境变量仍抓不到），假阳性由「消解后再走原有写操作判定」限住
# —— 变量被用于**读取**时不会命中写形态（「读生产路径 + 写 /tmp」的形态不会误判）。
_ASSIGN_LITERAL_PATH = re.compile(
    r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:"
    r"(['\"])((?:/|~/|\./|\.\./)[^'\"\n]*)\2"       # 形态①：带引号的字面量
    r"|((?:/|~/|\./|\.\./)[^\s'\"\n;|&()<>]*)"      # 形态②：裸路径（到空白/元字符为止）
    r")",
    re.MULTILINE,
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
_ATRM_SEG_RE = re.compile(r"atrm\s+((?:-[A-Za-z]+\s+)*)([0-9]+(?:\s+[0-9]+)*)")
_AT_R_SEG_RE = re.compile(r"at\s+(?:-r|-d)\s+([0-9]+(?:\s+[0-9]+)*)")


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


def _atrm_s2d_block(scan_text: str) -> Optional[str]:
    """atrm 打向未结案 §2D 回退任务 → 返回 block 文案；否则 None。

    内部异常一律返回 None（**放行**）：本规则是纪律提示类，不值得为它冒「钩子抛异常
    ⇒ 所有工具调用失败」的风险。§2D 主体门禁（FILE-001..004 / v6 写目标）不受影响。
    """
    try:
        if "atrm" not in scan_text and not re.search(r"\bat\s+-[rd]\b", scan_text):
            return None
        ids = _atrm_job_ids(_strip_heredoc_bodies(_strip_comment_lines(scan_text)))
        if not ids:
            return None
        try:
            with open(_S2D_PENDING, encoding="utf-8") as f:
                pending = json.load(f)
        except FileNotFoundError:
            return None
        except (OSError, ValueError) as _exc:
            # DB-2209（2026-11-28）：台账损坏 ⇒ fail-closed（atrm 可能撤掉未结案的回退任务）
            return (f"🚫 破坏性操作门禁 · §2D 台账不可读\n\n"
                    f"规则号：atrm 回退任务保护（fail-closed）\n"
                    f"台账解析失败：{type(_exc).__name__}: {_exc}\n"
                    "处置：先修台账，再 atrm。")
        if not isinstance(pending, dict):
            return "🚫 破坏性操作门禁 · §2D 台账结构异常 —— 拒绝 atrm，先修台账。"
        idset = set(ids)
        for target, rec in pending.items():
            if not isinstance(rec, dict):
                continue
            if _ledger_closed(rec):      # v14：三终端态同口径（见 _ledger_closed 文档）
                continue
            if str(rec.get("at_id", "")) in idset:
                return (
                    "🚫 破坏性操作门禁 · atrm 打向 §2D 未结案回退任务\n\n"
                    f"at job {rec.get('at_id')} 属于未结案的 §2D pending 记录：\n  {target}\n\n"
                    "atrm 只撤 at、**不结案 pending**——会留下悬空记录（s2d_audit 每 30 分钟报警，\n"
                    "reconcile 判 🔴 DANGER）。改用（撤 at + 结案，一步到位）：\n"
                    f"  python3 ~/.hermes/scripts/s2d_gate.py cancel {target}\n"
                )
        return None
    except Exception:  # noqa: BLE001 —— 见 docstring：本规则内部异常 → 放行
        logger.warning("destructive-gate: atrm-s2d guard internal error, fail-open", exc_info=True)
        return None


# ── v9 §2D 活备份被搬走/删除（2026-10-20）──
# 背景（实测事故 2026-10-20 11:37）：交付包整理时为了让 bundle 干净，
#   `mv bundle/*.bak.s2d-* <包根>/_backup/` 把 §2D 刚建好的**活回退点**一起搬走。
#   后果链：verify 判「备份缺失」拒结案 → s2d-autoverify SKIP → reconcile 判
#   🔴 S2D-RECONCILE-DANGER（s2d-audit 每 30 分钟推微信）→ at 到点 `cp -a` 变空操作
#   ⇒ **回退网静默消失**，且目标内容早已改完（真要回退时无料可退）。
#   事后检测已有（audit/reconcile/autoverify）；本条按「事前阻断 > 事后检测」补在最前。
# 口径（窄）：只拦「mv/rm 的操作对象**恰好是尚未结案**记录里的那个 backup 文件」。
#   · 已结案（verified/cancelled）的备份 → 放行：清理是正常收尾
#   · 其它 `.bak.s2d-*`（旧回退点/隔离区搬运）→ 放行
#   · 交付打包用 `tar --exclude='*.bak.*'`，不需要移动文件
_BAK_S2D_TOKEN_RE = re.compile(
    r"[^\s'\"`;|&()<>]+\.bak\.s2d-[0-9]{8}_[0-9]{6}[^\s'\"`;|&()<>]*")
# 2026-11-11 修（审查 4f3fd3da）：原为 `(?:sudo\s+)?(?:mv|rm)`，`sudo -n rm`（选项夹在
#   sudo 与 rm 中间）不命中 ⇒ v9 点名级判据整段失效。改为允许 wrapper 后跟
#   任意个参数 token（含带值选项的参数与 env 赋值）；多匹配不放宽安全——后续仍需
#   命中 `_BAK_S2D_TOKEN_RE` 的备份名才会拦。
_MV_RM_CMD_RE = re.compile(
    r"(?:^|[\n;&|])\s*(?:(?:sudo|command|nohup|time)\b(?:\s+[-\w.@=/:]+)*?\s+)?(?:mv|rm)\b")


# ── v9b 目录级替换/删除连带销毁活备份（2026-10-24）──
# 实测事故（同日 10:32）：先 prepare <build>/enterprise-im-access/SKILL.md，同一条命令里再
#   `rsync -a --delete --exclude='instances.md' SRC/enterprise-im-access/ enterprise-im-access/`
#   整体替换**备份所在的目录** ⇒ .bak 当场被删。12 分钟后 at 到点 cp 空转（只写
#   state/s2d_rollback_skip.log），reconcile 判「备份或目标文件缺失」⇒ 一条永不结案的 🔴。
# v9 抓不住它有两个原因：① 命令动词只认 mv|rm，rsync 不匹配 ⇒ 顶部 early return；
#   ② 要求命令文本里点名 .bak 文件名（_BAK_S2D_TOKEN_RE 非空），而 --delete 从不点名。
#   `rm -r <含活备份的目录>` 是同一漏洞的另一形态（动词命中但名字集为空 ⇒ 也 early return）。
# 判据：只看**目录级**删除/替换动词（rsync --delete*、rm -r/--recursive），且活备份确实落在该目录下：
#   · 绝对路径 → 前缀包含（备份在目录内）
#   · 相对路径 → 目录名 == 备份所在目录名（拿不到命令行的 cwd，用名字对齐；宁可多拦不肯漏）
# 不触发：rsync 不带 --delete（最常见写法）、备份已不存在、记录已结案。
_RSYNC_DELETE_SEG_RE = re.compile(r"rsync\b[^\n;&|]*(?:\s--del\b|\s--delete(?:-[a-z]+)?\b)")
_SEG_SPLIT_RE = re.compile(r"[\n;&|]+")
# 2026-10-25（用户裁决 / DRG 14 条）：以下四类此前全漏。
_REDIR_RE = re.compile(r"\d?>>?\s*[^\s;&|]+|\d?<\s*[^\s;&|]+")   # 重定向及其目标
# 2026-11-19（t_4ce230f8 C2 复盘）：_SEG_SPLIT_RE 在 `&` 处切段，`2>&1` 只剩 `2>` 挂在段尾，
#   而它不匹配 _REDIR_RE（段内已无目标）⇒ 作为「操作数」混进解析。rsync 的 dst 取
#   operands[-1]，于是 dst 变成 `2>`：非绝对路径、解析不出 ⇒ C2 候选被 x[1] 过滤掉 ⇒
#   静默放行。实测 `rsync -a --delete SRC/ ~/.hermes/hermes-agent/ 2>&1 | tail -3`
#   打向 80 个活回退点不拦（用户 19:54 重启后探针即此形态）。
_ORPHAN_REDIR_RE = re.compile(r"(?:^|\s)\d*(?:>>?|<<?)&?\d*(?=\s|$)")  # 段尾残留的重定向碎片
_REDIR_TOK_RE = re.compile(r"^\d*(?:>>?|<<?)\S*$")                     # 纯重定向 token（兜底过滤）
_UNRESOLVABLE_RE = re.compile(r"[$`]")                                # 变量 / 命令替换
_CD_SEG_RE = re.compile(r"^cd\s+(.+)$")                              # cd 段 ⇒ 后续段的 cwd


def _shell_tokens(seg: str) -> list[str]:
    try:
        return shlex.split(seg, posix=True)
    except ValueError:          # 引号不闭合等 → 退回按空白切，宁粗不漏
        return seg.split()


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


# ── 「无法解析命令前缀」兜底（2026-11-12，t_5df6a083）──
# 背景：`_strip_prefix` 只剥**已知** wrapper（sudo/command/nohup/time/env/busybox/绝对路径/
#   K=V）。任何它没预料到的前缀（`sudo --user root` 的遗留 `root`、写错的选项表、
#   罕见的包装器）都会让 `toks[0]` 变成非命令名 ⇒ `_dirwide_targets` 静默返回空
#   ⇒ 删整棵 §2D 活备份目录不拦（fail-open，且不发声）。
# 口径（用户裁决：宁可误拦，不放过）：剥完前缀后 argv[0] **不是**已知命令名，但整段里
#   同时出现递归删除开关（-r/-R/-rf/-fr/--recursive）与路径 token ⇒ 按最坏解释视为
#   「疑似目录级删除」，拦并附原始命令。**只在台账里确有未结案活备份时才拦**——与
#   `_dirwide_s2d_block` 同作用域（本条保护的是活回退点，不是新造一条通用禁用规则）。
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
            continue            # 明确的命令路径 —— 不是被 wrapper 吞掉的前缀
        seg = _strip_prefix(seg_raw)
        if not seg or _CD_SEG_RE.match(seg):
            continue
        seg_noredir = _REDIR_RE.sub(" ", seg)
        toks = _shell_tokens(seg_noredir)
        if not toks:
            continue
        head = toks[0].rsplit("/", 1)[-1]
        if head in _KNOWN_CMD_HEADS:
            continue
        if _RSYNC_DELETE_SEG_RE.match(seg_noredir):
            continue
        flags, operands = [], []
        for t in toks[1:]:
            if t == "--":
                break
            (flags if t.startswith("-") else operands).append(t)
        if not any(_RECURSIVE_FLAG_RE.match(t) for t in flags):
            continue
        if not any(_looks_like_path(t) for t in operands):
            continue
        out.append(seg_raw)
    return out


def _has_live_s2d_backup() -> bool:
    """台账里是否还有「未结案 + 备份文件仍存在」的记录。"""
    try:
        with open(_S2D_PENDING, encoding="utf-8") as f:
            pending = json.load(f)
    except FileNotFoundError:
        return False        # 根本没有台账 ⇒ 没有活备份要护，放行不是 fail-open
    except (OSError, ValueError):
        # 台账存在但读不了/半截写坏 ⇒ 按最坏解释：可能有活备份 ⇒ 让兜底照拦
        #   （2026-11-12 终版双模型自审 hn_ds：静默 False 会让兜底整体失效）
        logger.warning("destructive-gate: s2d ledger unreadable (%s), unparsed-prefix guard fails closed",
                       _S2D_PENDING)
        return True
    if not isinstance(pending, dict):
        logger.warning("destructive-gate: s2d ledger malformed, unparsed-prefix guard fails closed")
        return True
    for rec in pending.values():
        if not isinstance(rec, dict) or _ledger_closed(rec):
            continue
        bak = rec.get("backup") or ""
        if bak and os.path.exists(bak):
            return True
    return False


def _dirwide_targets(text: str) -> list[tuple[str, Optional[str], bool]]:
    """抽取「将被整体删除/替换」的目录候选，并尽量解析成绝对路径。"""
    out: list[tuple[str, Optional[str], bool]] = []
    cwd: Optional[str] = None
    for raw in _SEG_SPLIT_RE.split(text):
        seg = raw.strip()
        if not seg:
            continue
        seg = _strip_prefix(seg)
        m = _CD_SEG_RE.match(seg)
        if m:                                # cd 只更新 cwd，本身不是删除动作
            p = os.path.expanduser(m.group(1).strip().strip("'\""))
            if os.path.isabs(p) and os.path.isdir(p):
                cwd = os.path.realpath(p)
            continue
        seg_noredir = _ORPHAN_REDIR_RE.sub(" ", _REDIR_RE.sub(" ", seg))
        toks = _shell_tokens(seg_noredir)
        if not toks:
            continue
        if _RSYNC_DELETE_SEG_RE.match(seg_noredir):
            operands = [t for t in toks[1:] if not t.startswith("-") and not _REDIR_TOK_RE.match(t)]
            if not operands:
                continue
            dst = operands[-1]           # rsync 语法固定：… SRC… DST
            if ":" in dst and not dst.startswith("/"):
                continue                 # host:path 远端目的，不涉及本地备份
            out.append(_resolve_target(dst, cwd))
        elif toks[0].rsplit("/", 1)[-1] == "rm" and _rm_recursive(toks):
            # 2026-10-31 修（存量审查）：原来对**任何**含 -r/-R 的段都调 _rm_recursive，
            # `grep -r foo ~/backup` 也被当成 rm -r ⇒ 目录级删除判据误命中（误拦）。
            out.extend(_resolve_target(t, cwd) for t in toks[1:]
                       if not t.startswith("-") and not _REDIR_TOK_RE.match(t))
    return out



# ══ C2（2026-11-19 t_4ce230f8）目录级闸门保护面扩容 ══════════════════════════════
# 核心事实（worker 本轮实测）：台账 s2d_pending.json 是滚动台账，任一时刻 0–1 条未结案；
#   磁盘上「target 还在」的活回退点 1,776 个（口径 = s2d_backup_inventory.py G5.orphan_kept）
#   ⇒ 目录级闸门的保护面 ≈ 0.06%。实测 `rm -rf ~/.hermes/scripts`（该目录 196 个活回退点）
#   「目录级判据」直接放行 —— 台账覆盖不到的回退点，删目录时会被一起销毁。
#
# 判据：删除目标是**目录**时，扫该目录树下**物理存在**的 `*.bak.s2d-<ts>`；
#   只要其中有 target 仍存在（= 回退点还是活的），就视为「整目录删掉会丢回退能力」⇒ 拦。
# 刻意收窄（防误伤，逐条有理由）：
#   ① 只吃**可执行文本**（command / code 字段，先剥 heredoc 正文、注释、文档串）——
#      写文档 / patch 正文里出现 `rm -rf …` 不因此变红。这是本轮最关键的边界：
#      实测今天被「rm 递归删除」规则误拦 3 次，根因就是分不清正文与命令。
#   ② 目标本身是一次性/临时目录（`_s2d_exempt` → s2d_gate.py is-ephemeral，
#      /tmp、~/.hermes/cache、登记进 _EPHEMERAL_ROOTS 的 prune 目录）⇒ 整条不扫：那里
#      的回退点按设计可弃，清 /tmp、清 cache 必须仍放行。
#   ③ 单个文件删除（非目录级）完全不进本判据 —— 仍走原来的 v9 点名级逻辑。
#   ④ 内部异常 fail-open，与本办法其它分支同口径（纪律提示类规则不冒钩子抛异常的风险）。
#
# 存量口径（与 s2d_backup_inventory.py 对齐）：这些回退点之所以台账里查不到，是因为
#   台账是滚动台账（结案即移出）；它们不是「不存在的账」，是 **target 还在的孤儿备份**
#   （G5 的 orphan_kept）。处置不是删，是移到隔离区（只移不删，Rule 13）。
_S2D_BAK_TS_RE = re.compile(r"\.bak\.s2d-\d{8}_\d{6}$")
_S2D_STORE_ROOT = os.path.join(os.path.expanduser("~"), ".hermes", "state", "s2d_bak")


def _is_live_s2d_bak(full: str) -> 'bool':
    """`full` 本身是一份 `*.bak.s2d-<ts>` 且其 target 仍存在 ⇒ True（= 活回退点）。"""
    fn = os.path.basename(full)
    m = _S2D_BAK_TS_RE.search(fn)
    if not m:
        return False
    suflen = len(m.group(0))
    if full.startswith(_S2D_STORE_ROOT + os.sep):
        tgt = "/" + full[len(_S2D_STORE_ROOT) + 1:][:-suflen]
    else:
        tgt = full[:-suflen]
    try:
        return os.path.lexists(tgt)
    except OSError:
        return False


def _live_s2d_backs_under(root: str, budget_sec: float = 8.0, limit: int = 4000) -> 'tuple[int, list[str]]':
    """root（目录或单个文件）下「会被这条命令一起销毁」的活回退点数量 + 样例。

    · root 是目录 ⇒ 走 os.walk(followlinks=False)，逐层找 `*.bak.s2d-<ts>`；
    · root 是文件 ⇒ 只判它自己是不是活回退点（`rm -rf dir/*` 展开后逐个子项的情形）；
    · 中央库 `state/s2d_bak/<绝对路径>.bak.s2d-<ts>` ⇒ target = 去掉库前缀与后缀的真路径
      （删中央库本身时，这些备份的真实 target 仍在，同样属于「删了就丢回退能力」）。
    · 有界：8 秒预算 / 4,000 命中上限（钩子整体上限 30s，见 _s2d_prefetch_exempt 的事故记录）。
      预算耗尽时返回已找到的部分——找到过就拦，一个没找到就放行（fail-open，已在报告里披露）。
    """
    n, samples = 0, []
    if not root:
        return 0, samples
    if os.path.isfile(root):
        if _is_live_s2d_bak(root):
            return 1, [root]
        return 0, samples
    if not os.path.isdir(root):
        return 0, samples
    deadline = time.monotonic() + budget_sec
    seen = 0
    for dirpath, _dirnames, filenames in os.walk(root, followlinks=False):
        for fn in filenames:
            seen += 1
            if seen % 2000 == 0 and time.monotonic() > deadline:
                return n, samples
            if ".bak.s2d-" not in fn:
                continue
            full = os.path.join(dirpath, fn)
            if not _is_live_s2d_bak(full):
                continue
            n += 1
            if len(samples) < 3:
                samples.append(full)
            if n >= limit:
                return n, samples
    return n, samples


def _glob_children(pat: str) -> 'list[str]':
    """展开 `<dir>/<leafpattern>`（`rm -rf dir/*` 形态）：只展一层，scandir+fnmatch，不漏不截断。

    父级本身还带通配（`~/hermes-local/s2d_guard_*/x`）时退回 glob 展开（父级匹配数小，可接受）。
    """
    import fnmatch
    import glob as _glob
    parent, leaf = os.path.split(pat.rstrip(os.sep))
    if any(ch in parent for ch in "*?["):
        try:
            return sorted(_glob.glob(pat))
        except (OSError, re.error):
            return []
    try:
        names = [e.path for e in os.scandir(parent or ".")]
    except OSError:
        return []
    return sorted(p for p in names if fnmatch.fnmatchcase(os.path.basename(p), leaf))


def _exec_only_text(text: str) -> str:
    """从命令文本里剥掉「不是命令」的部分：heredoc 正文 / 整行注释 / 文档串。

    目的：写文档（heredoc 落盘、注释里举例）提到 `rm -rf <目录>` 不该触发目录级判据。
    只用于 C2 的磁盘扫描分支；台账分支（v9b 老逻辑）保持原样，不在本卡里改口径。
    """
    out = text
    for fn in (_strip_heredoc_bodies, _strip_comment_lines, _strip_doc_mentions):
        try:
            out = fn(out) or ""
        except Exception:  # noqa: BLE001 —— 剥离失败就用上一版文本，宁可多扫不可漏扫
            continue
    return out




# ── C2-B2（2026-11-19 用户裁决）：A7/A11 是「真会被人清理的正常运维面」──────────────
#   ⇒ 不给永久豁免（不许环境变量开关），只给一次性确认码；码走 _soft_confirm_gate，
#     与 GW-002 同一条通道 ⇒ 放行必留痕（OVERRIDE_LOG + logger.warning）。
#   口径：只有这两个根（含其子目录）走确认码；其余 9 条目录维持硬拦。
_C2_CONFIRM_PATHS = tuple(
    os.path.realpath(os.path.expanduser(p))
    for p in ("~/.hermes/kanban/workspaces", "~/.hermes/scripts/fixtures")
)


def _is_s2d_store_related(scope: str) -> bool:
    """scope 是中央备份库本身 / 其子目录 / 它的祖先 ⇒ 一次性区豁免**不适用**。

    为什么（2026-11-19 本卡自查，探针 R3 拍到）：`_s2d_exempt()` 会靠**目录名**判「备份产物」，
    而中央库根名恰好是 `s2d_bak` ⇒ 命中 `_is_backup_artifact` ⇒ `rm -rf ~/.hermes/state/s2d_bak`
    在 C2 里被当成一次性区 `continue` 掉。旧版只是「台账里恰好有一条未结案记录」才拦住，
    台账一空就放行（实测 dirwide=pass）。删库 = 一次性销毁 621 份活回退点，必须硬拦。
    """
    try:
        real = os.path.realpath(scope)
        store = os.path.realpath(_S2D_STORE_ROOT)
    except OSError:
        return False
    if real == store or real.startswith(store + os.sep):
        return True
    return store.startswith(real.rstrip(os.sep) + os.sep)


def _c2_confirm_scope(scope: str) -> str:
    """scope 落在 A7/A11 运维面（含子目录）⇒ 返回命中的根，否则空串。"""
    try:
        real = os.path.realpath(scope)
    except OSError:
        real = scope
    for _p in _C2_CONFIRM_PATHS:
        if real == _p or real.startswith(_p + os.sep):
            return _p
    return ""


_C2_COMMENT_RE = re.compile(r"(?:^|(?<=\s))#[^\n]*")


def _c2_detect_text(raw: str) -> str:
    """C2 检测文本：先摘确认码 + 行内注释，再剥 heredoc 正文/文档串。

    为什么必须先摘注释（实测 2026-11-19，本卡自查发现）：`_dirwide_targets` 是**按位置**
    取目标的解析器——rsync 取「最后一个非 - 开头的 operand」当 DST。用户在命令尾加
    `# @confirm:XXXXXX` ⇒ 最后一个词变成 `@confirm:XXXXXX` ⇒ 目标解析不到 ⇒ C2 判据**静默失效**，
    假码也照样放行（探针 C3/C7 拍到）。摘掉注释后解析器看到的就是真正的命令。
    """
    t = re.sub(r"@confirm:[0-9A-Fa-f]{4,16}\b", "", raw or "")
    t = _C2_COMMENT_RE.sub("", t)
    return _exec_only_text(t)


def _c2_confirm_gate(desc: str, cmd_text: str, confirm_match: Optional[re.Match]) -> tuple[str, str]:
    """C2 专用确认码通道：**不认全权令牌**（用户 2026-11-19：运维面只给确认码，不开永久豁免）。

    与 `_soft_confirm_gate` 的唯一差别：armed 令牌在这里不放行。实测依据（2026-11-19）：
    令牌自 2026-11-14 开令、关令 None，若走软通道则 A7/A11 等于永久免码 —— 与裁决不符。
    其余同一套码语义：绑定命令哈希 / 10 分钟 / 一次性消费 / 5 次错作废 / 留痕写不进不放行。
    """
    if confirm_match:
        ok, msg = _verify_override(confirm_match.group(1), cmd_text)
        if not ok:
            return 'block', "🚫 " + desc + chr(10) + chr(10) + msg
        if not _log_override(confirm_match.group(1), cmd_text):
            return 'block', ("🚨 override 留痕写入失败 ⇒ 按未授权处理（fail-closed）。"
                             "修好 state 目录权限/空间后重试。")
        logger.info("destructive-gate: C2 override OK (%s)", desc)
        return 'pass', ''
    _existing = None
    for _c, _e in _pending_override.items():
        if _e['cmd_hash'] == _cmd_hash(cmd_text) and time.time() < _e['expires_at']:
            _existing = _c
            break
    _code = _existing or _gen_override_code(cmd_text)
    return 'block', (
        "⏸ 破坏性操作待确认 · " + desc + chr(10) + chr(10)
        + "已生成确认码：**" + _code + "**（10 分钟一次性）" + chr(10) + chr(10)
        + "怎么用：把 `@confirm:" + _code + "` 写进【命令文本本身】，再原样重发这条命令。" + chr(10)
        + "  · 不要单独发聊天消息 —— 门禁只扫工具参数。" + chr(10)
        + "  · 全权令牌在这里不适用（运维面只认这个码；防「长期未关的令牌=永久豁免」）。" + chr(10) + chr(10)
        + "命令预览：" + cmd_text[:80])


def _dirwide_s2d_block(scan_text: str, exec_text: str = "", _info: Optional[dict] = None) -> Optional[str]:
    """目录级删除/替换会连带销毁未结案 §2D 活备份 → 返回 block 文案；否则 None。

    内部异常一律返回 None（放行）：与 v9 同口径，纪律提示类规则不冒「钩子抛异常
    ⇒ 所有工具调用失败」的风险。
    """
    try:
        cands = _dirwide_targets(scan_text)
        if not cands:
            return None
        try:
            with open(_S2D_PENDING, encoding="utf-8") as f:
                pending = json.load(f)
        except FileNotFoundError:
            return None          # 没有台账 = 没有未结案回退点
        except (OSError, ValueError) as _exc:
            # DB-2209（2026-11-28）：台账损坏 ⇒ fail-closed（原 return None 静默放行，
            # 目录级删除会连带销毁已记不起来的活备份）
            return (f"🚫 破坏性操作门禁 · §2D 台账不可读\n\n"
                    f"规则号：目录级删除保护（fail-closed）\n"
                    f"台账 {_S2D_PENDING} 解析失败：{type(_exc).__name__}: {_exc}\n"
                    "处置：先修台账（或确认无未结案回退点后重建），再执行目录级删除。")
        if not isinstance(pending, dict):
            return ("🚫 破坏性操作门禁 · §2D 台账结构异常（应为 dict）—— 拒绝目录级删除，先修台账。")
        for target, rec in pending.items():
            if not isinstance(rec, dict):
                continue
            if _ledger_closed(rec):      # v14：三终端态同口径（见 _ledger_closed 文档）
                continue
            bak = rec.get("backup") or ""
            if not bak or not os.path.exists(bak):
                continue          # 备份已不在 = 这条记录已无可销毁的回退点
            bparent = os.path.basename(os.path.dirname(bak))
            for c, resolved, strict in cands:
                if resolved:
                    cc = resolved
                    hit = (cc == "/") or bak == cc or bak.startswith(cc.rstrip("/") + "/")
                elif strict:
                    # 2026-10-25 用户裁决①：目标含变量/命令替换，或 `.`/`..` 但拿不到 cwd
                    #   ⇒ 无法证明安全 ⇒ fail-closed 拦（宁可误拦，不放过）。
                    hit = True
                else:
                    cc = c.rstrip("/") or "/"
                    if os.path.isabs(cc):
                        hit = bak == cc or bak.startswith(cc + "/")
                    else:
                        hit = os.path.basename(cc) == bparent
                if not hit:
                    continue
                return (
                    "🚫 破坏性操作门禁 · 目录级替换/删除会连带销毁 §2D 活回退点\n\n"
                    f"命令要整体删除/替换：{c}\n"
                    f"而目录里躺着未结案的活备份：\n  {bak}\n"
                    f"（属于目标 {target}，at job {rec.get('at_id')}）\n\n"
                    "备份被删 ⇒ at 回退变空操作、verify 判「备份缺失」拒结案、\n"
                    "s2d-audit 会一直报 🔴（台账卡着一条永不结案的记录）。\n"
                    "先结案，再执行原命令（分成两条命令）：\n"
                    f"  python3 ~/.hermes/scripts/s2d_gate.py verify {target}\n"
                    f"  python3 ~/.hermes/scripts/s2d_gate.py cancel {target}\n"
                    "⚠️ 不要用 --exclude 当放行条件（`--exclude '*'` 等于通用旁路）：\n"
                    "  正确做法是**先把活备份移出被同步的树**（s2d 的 relocate 流程就是干这个的），\n"
                    "  再执行原命令。\n"
                    "⚠️ 先 prepare 父目录**不能**顶替：那份备份是在改动之后拍的，回不到改动前。\n"
                )
        # ── C2（t_4ce230f8）：台账之外的活回退点 ──────────────────────────────
        # 台账是滚动台账（0–1 条），磁盘上还有 1,776 个 target 还在的孤儿回退点（G5）。
        # 只扫「可执行文本」里出现的目录（见 _exec_only_text 的理由）。
        if exec_text:
            # ── S8（2026-11-19 用户裁决 A）：删除类动作 + 目标含未展开变量 ⇒ fail-closed ──
            #   为什么：`rm -rf $FOO/x` 里 $FOO 若展开成空串，作用域退化成 `/` 或家目录。
            #   边界（裁决原文，别扩大）：① 只认**删除类动作** —— `_dirwide_targets` 只解析
            #   「rm 递归」「rsync --delete」两类段 ⇒ 非删除命令天然不受影响；
            #   ② 只认 `$`/反引号（_UNRESOLVABLE_RE），`.`/`..` 拿不到 cwd 的老口径不并入本档；
            #   ③ 目标前缀落在一次性区（/tmp、~/.hermes/cache*）⇒ 不新增拦截（C 组豁免不动）。
            #   放行通道：一次性确认码（_c2_confirm_gate），不封死。
            #   ⚠️ `find … -delete` 的目录面不在本档（存量 S6，已登记，不在本卡扩面）。
            _s8_text = _c2_detect_text(exec_text)
            for _c8, _r8, _st8 in _dirwide_targets(_s8_text):
                if not _st8:
                    continue
                _m8 = _UNRESOLVABLE_RE.search(_c8)
                if not _m8:
                    continue
                _head8 = _c8[:_m8.start()]
                if _head8 and not _head8.endswith("/"):
                    _head8 = (_head8.rsplit("/", 1)[0] + "/") if "/" in _head8 else ""
                _pre8 = ""
                if _head8:
                    try:
                        _pre8 = os.path.realpath(os.path.expanduser(_head8.rstrip("/")))
                    except OSError:
                        _pre8 = ""
                if _pre8 and _s2d_exempt(_pre8):
                    continue          # 一次性区（/tmp、cache*）不新增拦截
                if _info is not None:
                    _info["c2_confirmable"] = True
                    _info["c2_scope"] = _c8
                    _info["desc"] = "删除目标含未展开变量（%s）" % _c8
                return (
                    "🚫 破坏性操作门禁 · 删除目标含未展开变量（S8，fail-closed）\n\n"
                    f"这条命令要删除/替换的目标是：{_c8}\n"
                    "里面有 `$` 或反引号（变量 / 命令替换）：执行时它可能展开成空串，\n"
                    "作用域就退化成 `/` 或家目录 —— 一次删除掀掉整块，事后无法复盘。\n\n"
                    "放行办法（任选）：\n"
                    "  1) 把变量展开成**绝对路径**后重试（首选，不用走流程）；\n"
                    "  2) 确知安全 ⇒ 贴一次性确认码重发（码见下，一次性、10 分钟有效）。\n\n"
                    "⚠️ 只有「删除类动作（rm -r / rsync --delete）」的目标受这条约束；\n"
                    "   普通命令里出现 $VAR 不受影响。\n"
                )
            _seen = set()
            _c2_cands = [x for x in _dirwide_targets(_s8_text) if x[1] and not x[2]]
            # 一次性判定一次子进程批量做完（逐项起进程会撞 30s 钩子上限 —— 见 _s2d_prefetch_exempt 事故记录）
            _s2d_prefetch_exempt([
                (os.path.split(r.rstrip(os.sep))[0] or ".") if any(ch in r for ch in "*?[") else r
                for (_c, r, _s) in _c2_cands
            ])
            for c, resolved, strict in _c2_cands:
                # `rm -rf dir/*` 这类通配形态：`_resolve_target` 保留字面 `*`，直接 isdir 会漏，
                #   而它同样把这一层的 `*.bak.s2d-*` 一起掀掉 ⇒ 展开后逐个判。
                _isglob = any(ch in resolved for ch in "*?[")
                _scope = (os.path.split(resolved.rstrip(os.sep))[0] or ".") if _isglob else resolved
                if _scope in _seen:
                    continue
                _seen.add(_scope)
                if _s2d_exempt(_scope) and not _is_s2d_store_related(_scope):
                    continue              # 一次性/临时目录：回退点按设计可弃
                #   中央库（state/s2d_bak）名字里带 bak，会被 _is_backup_artifact 误当
                #   「备份产物」⇒ 上面这行必须加 _is_s2d_store_related 守卫（S8 同批修，探针 R3）
                #   2026-11-22：此处原有一条缩进多 4 格的重复 continue（不可达死代码），
                #   三次审查均报「孤立 continue ⇒ 无条件跳过」，删掉消除误判面，行为不变。
                _matches = _glob_children(resolved) if _isglob else [resolved]
                for _m in _matches:
                    if not (os.path.isdir(_m) or os.path.isfile(_m)):
                        continue
                    _n, _samples = _live_s2d_backs_under(_m)
                    if not _n:
                        continue
                    _c2root = _c2_confirm_scope(_m)
                    if _info is not None:
                        _info["c2_confirmable"] = bool(_c2root)
                        _info["c2_scope"] = _m
                        _info["desc"] = "目录级删除会销毁 %d 个活回退点（%s）" % (_n, _c2root or _m)
                    _shown = "\n".join("  " + s for s in _samples)
                    _head = (
                        "🚫 破坏性操作门禁 · 目录级删除会连带销毁活回退点（台账之外）\n\n"
                        f"命令要整体删除/替换：{c}\n"
                        f"该目标下会被一起销毁的活回退点（`*.bak.s2d-<ts>` 且 target 仍存在）："
                        f"{_n} 个，例如：\n{_shown}\n\n"
                        "台账（s2d_pending.json）是**滚动台账**，结案即移出，所以这些回退点在台账里\n"
                        "查不到；但它们在磁盘上、仍然可回退。\n"
                        "整目录删掉 ⇒ 这些回退点一起没了，改动前的那一版再也拿不回来。\n\n"
                    )
                    if _c2root:
                        _tail = (
                            f"这个目录属于**会被人清理的正常运维面**（{_c2root}），所以不封死：\n"
                            "确认要整删 ⇒ 贴一次性确认码重发（码见下，一次性、10 分钟有效）。\n\n"
                            "放行办法：\n"
                            "  1) 收窄命令：只删具体文件/子目录（首选）；\n"
                            "  2) 确需整删 ⇒ 把确认码写进命令文本本身，原样重发。\n\n"
                        )
                    else:
                        _tail = (
                            "放行办法：\n"
                            "  1) 收窄命令：只删该删的具体文件/子目录，别整目录删（首选，不用走流程）；\n"
                            "  2) 确需整删 ⇒ 报给用户：改判据 / 把目标登记进一次性区，都要他点头。\n\n"
                        )
                    return (
                        _head + _tail
                        + "⛔ 不要用「把回退点 mv 走 / 删掉」来绕过：备份只写不删不改（Rule 13），\n"
                        "   移走回退点 = 用一次违规换一次放行；`lib/s2d_bak_archive.py sweep` 也不行\n"
                        "   （它按设计给每个目标在旁保留最新一份，扫完树里仍有活回退点，仍会拦）。\n"
                        "⚠️ 单个文件的 rm/mv 不受这条约束（只在目录级删除/替换时生效）。\n"
                    )
        return None
    except Exception:  # noqa: BLE001 —— 见 docstring：内部异常 → 放行
        logger.warning("destructive-gate: dirwide-s2d guard internal error, fail-open", exc_info=True)
        return None


def _relocate_s2d_block(scan_text: str, exec_text: str = "", _info: Optional[dict] = None) -> Optional[str]:
    """mv/rm/rsync --delete 打向未结案的 §2D 活备份 → 返回 block 文案；否则 None。

    v9b（2026-10-24）起分两级：
      ① 目录级（不点名备份）：rsync --delete / rm -r 掀掉备份所在目录 → _dirwide_s2d_block；
      ② 点名级（v9 原逻辑）：mv/rm 直接打向 .bak.s2d-* 文件本身。
    内部异常一律返回 None（放行）：纪律提示类规则，不值得为它冒「钩子抛异常
    ⇒ 所有工具调用失败」的风险。
    """
    _dirwide = _dirwide_s2d_block(scan_text, exec_text, _info)
    if _dirwide:
        return _dirwide
    # 兜底（2026-11-12，t_5df6a083）：剥前缀后仍解析不出命令名、但形似「递归删除 + 路径」
    #   ⇒ 按最坏解释拦（口径见 _unparsed_delete_prefix_segments）。内部异常仍 fail-open，
    #   与本办法其它分支同口径（纪律提示类规则不冒「钩子抛异常 ⇒ 全工具失败」的险）。
    try:
        _unparsed = _unparsed_delete_prefix_segments(scan_text)
        if _unparsed and _has_live_s2d_backup():
            _shown = _unparsed[0]
            if len(_shown) > 300:
                _shown = _shown[:300] + "…"
            return (
                "🚫 破坏性操作门禁 · 疑似目录级删除（无法解析命令前缀）\n\n"
                f"解析不出命令名，但命令里同时出现递归删除选项与路径：\n  {_shown}\n\n"
                "按最坏解释处理（可能是 `rm -r` / `rsync --delete` 被包装器选项遮住），\n"
                "而台账里还有未结案的 §2D 活回退点 —— 删掉所在的树会让 at 回退变空操作。\n\n"
                "改法（任选）：\n"
                "  · 去掉包装器，写成直白形式：`rm -rf <目标>`（门禁会正常解析并判定）；\n"
                "  · 若目标确无活备份，先 `python3 ~/.hermes/scripts/s2d_gate.py status` 核对，\n"
                "    再按上一条重写命令。\n\n"
                f"原始命令（截断 300 字）：\n{scan_text[:300]}"
            )
    except Exception:  # noqa: BLE001 —— 见上方注释：内部异常 → 放行
        logger.warning("destructive-gate: unparsed-prefix guard internal error, fail-open", exc_info=True)
    try:
        if not _MV_RM_CMD_RE.search(scan_text):
            return None
        names = {os.path.basename(t) for t in _BAK_S2D_TOKEN_RE.findall(scan_text)}
        if not names:
            return None
        try:
            with open(_S2D_PENDING, encoding="utf-8") as f:
                pending = json.load(f)
        except (OSError, ValueError):
            return None
        if not isinstance(pending, dict):
            return None
        for target, rec in pending.items():
            if not isinstance(rec, dict):
                continue
            if _ledger_closed(rec):      # v14：三终端态同口径（见 _ledger_closed 文档）
                continue
            bak = rec.get("backup") or ""
            if not bak or os.path.basename(bak) not in names:
                continue
            return (
                "🚫 破坏性操作门禁 · 移走/删除 §2D 活回退点\n\n"
                f"备份 {bak}\n属于未结案记录（目标 {target}，at job {rec.get('at_id')}）。\n\n"
                "搬走或删除它 ⇒ at 回退变空操作、verify 判「备份缺失」拒结案、\n"
                "s2d-audit 每 30 分钟报 🔴。正确做法（按目的选一条）：\n"
                "  · 只是要交付目录干净 → 打包/校验时排除，别动文件：\n"
                "      tar --exclude='*.bak.*' ...   /   find ... ! -name '*.bak.*'\n"
                "  · 改动已验证完 → python3 ~/.hermes/scripts/s2d_gate.py verify <目标>\n"
                "  · 结案后要清理 → python3 ~/.hermes/scripts/lib/s2d_bak_archive.py sweep <目录>\n"
                "      （只移不删，隔离区带账本可复核）\n"
            )
        return None
    except Exception:  # noqa: BLE001 —— 见 docstring：内部异常 → 放行
        logger.warning("destructive-gate: relocate-s2d guard internal error, fail-open", exc_info=True)
        return None


def _scan_write_targets(text: str) -> list[str]:
    """对**已含字面量**的文本跑写目标提取（原匹配逻辑，未做后缀过滤）。"""
    found: list[str] = []
    for rx in _WRITE_TARGET_RES:
        for m in rx.finditer(text):
            tok = (m.group(2) or "").strip()
            if tok:
                found.append(tok)
    for m in _WRITE_LASTARG_RE.finditer(text):
        head = m.group(1)
        if re.match(r"\s*sed\b", m.group(0)) and not re.search(r"(?:^|\s)-i", head):
            continue  # sed 无 -i = 只读，不视为写入
        # 2026-10-10 审查 bef4c5b3 修：rm/mv 的**全部**操作数都要校验——原只取最后一个 ⇒
        #   `rm /a /b` 只查 /b、/a 可绕过 §2D（fail-open）。cp/install 的首个操作数是**只读源**、
        #   sed 的前段是**脚本**，把它们当写入目标会误拦正常作业 ⇒ 这两类维持「只取最后一个」。
        cmdm = re.match(r"\s*(\w+)", m.group(0))
        cmd = cmdm.group(1) if cmdm else ""
        toks = _all_path_tokens(head) if cmd in ("rm", "mv") else []
        if not toks:
            tk = _final_operand_if_path(head)
            toks = [tk] if tk else []
        for tok in toks:
            if tok:
                found.append(tok)
    return found


def _indirect_write_targets(text: str) -> list[str]:
    """单层「变量 ← 字面量路径」消解后再扫描，补回原先漏掉的写目标。"""
    subs: dict[str, str] = {}
    for m in _ASSIGN_LITERAL_PATH.finditer(text):
        # 2026-10-12 修：正则新增「裸路径赋值」形态 ⇒ 带引号取 group(3)，裸路径取 group(4)。
        # 起因：裸赋值 `P=/x` 不消解 ⇒ `cp src "$P"/` 整个**免检**（漏报，fail-open）。
        subs.setdefault(m.group(1), m.group(3) or m.group(4))
    if not subs:
        return []
    resolved = text
    for name, path in subs.items():
        # ① 先消解「被引号包裹的变量引用」——**连同引号一起**替换（`$` 可有可无，
        #    脚本里 `"$VAR"` 与 `"VAR"` 两种写法都存在）。
        #    2026-10-12 修（s2d-tail-slash-root 假拦）：原先只把内层 `$VAR` 替换成 `"/abs/path"`，
        #    外层引号仍在 ⇒ `"$VAR"/`（cp 到目录的最常见写法）变成 `""/abs/path""/`。
        #    最小复现：`P="/x"; cp -n src "$P"/` → 旧版写入目标 `/`（根目录，永久硬拦）。
        resolved = re.sub(
            r'(["\'])\$?' + re.escape(name) + r'\1',
            lambda m, _p=path: m.group(1) + _p + m.group(1),
            resolved,
        )
        # ② 再消解裸引用：原判据的写形态都要求**带引号的字面量**
        #（open('p','w') / shutil.copy2(x,'dst')），裸路径替换会匹配不上。
        resolved = re.sub(r"\b" + re.escape(name) + r"\b", '"' + path + '"', resolved)
    return _scan_write_targets(resolved)


def _script_body_write_targets(text: str) -> list[str]:
    """扫描命令中**被调用的本地脚本正文**里的写目标（2026-10-12 修 fail-open）。

    缺口：门禁原先只扫「命令文本」，`bash fix.sh` 里的写操作完全不可见 ⇒
    任何写入都能靠「把命令塞进脚本再调用」绕过 §2D（实测：本轮修复过程正是如此搬运了文件）。
    修法：认出 `bash|sh|zsh|dash|python3|source + 脚本路径` 的形态，读取脚本体
    （深度 1、最多 5 个、各 ≤256KiB）再跑一次**纯字面量**扫描。
    边界（有意为之，宁可漏扫也不猜）：只认绝对/`~`/`./` 路径；超限或读不到 → 跳过、不阻断。
    """
    out: list[str] = []
    seen: set[str] = set()
    for m in _SCRIPT_CALL_RE.finditer(text):
        tok = m.group(2)
        if not tok.endswith(_SCRIPT_BODY_EXTS):
            continue
        if not (tok.startswith("/") or tok.startswith("~")
                or tok.startswith("./") or tok.startswith("../")):
            continue
        try:
            p = os.path.abspath(os.path.expanduser(tok))
        except (OSError, ValueError):
            continue
        if p in seen:
            continue
        seen.add(p)
        if len(seen) > _SCRIPT_BODY_MAX_FILES:
            break
        try:
            if not os.path.isfile(p) or os.path.getsize(p) > _SCRIPT_BODY_MAX_BYTES:
                continue
            with open(p, "r", encoding="utf-8", errors="replace") as fh:
                body = fh.read()
        except OSError:
            continue
        out.extend(_scan_write_targets(body))
    return out


def _script_body_text(text: str) -> str:
    """2026-10-21：读「被调用脚本的正文」，供**命令模式**二次匹配。

    补的缺口（审查 key=6534a0b4d50c870d / 1a0d0ba2cf217fb9）：
      门禁对命令文本跑 patterns，但 `bash saved.sh` 里写 `mkfs.ext4 /dev/sda1` 时，
      命令文本只有一句 bash ⇒ 既不命中 DEV-001，又因为不是「写目标」被
      `_script_body_write_targets` 忽略 ⇒ 不可逆操作可经「存盘再执行」绕过。
    边界与 `_script_body_write_targets` 完全一致（深度 1 / ≤5 个 / ≤256KiB /
    只认绝对或 ~ ./ ../ 路径），差别只是返回正文而不是写目标。
    先剥整行注释：脚本里 `# mkfs.ext4 /dev/sda` 这种说明不该触发门禁。
    """
    chunks: list[str] = []
    seen: set[str] = set()
    for m in _SCRIPT_CALL_RE.finditer(text):
        tok = m.group(2)
        if not tok.endswith(_SCRIPT_BODY_EXTS):
            continue
        if not (tok.startswith("/") or tok.startswith("~")
                or tok.startswith("./") or tok.startswith("../")):
            continue
        try:
            p = os.path.abspath(os.path.expanduser(tok))
        except (OSError, ValueError):
            continue
        if p in seen:
            continue
        seen.add(p)
        if len(seen) > _SCRIPT_BODY_MAX_FILES:
            break
        try:
            if not os.path.isfile(p) or os.path.getsize(p) > _SCRIPT_BODY_MAX_BYTES:
                continue
            with open(p, "r", encoding="utf-8", errors="replace") as fh:
                body = fh.read()
        except OSError:
            continue
        chunks.append(_strip_comment_lines(body))
    return "\n".join(chunks)


def _script_body_sources(text: str) -> list:
    """2026-10-22：返回 [(脚本绝对路径, 去注释后的正文)]。

    与 _script_body_text / _script_body_write_targets 同一套边界（深度 1 / ≤5 个 /
    ≤256KiB / 只认绝对或 ~ ./ ../ 路径），只是额外把**来源路径**带出来 ——
    拦截文案要说清「命中的是哪个脚本的第几行」，否则用户无法判断是自己写错了，
    还是夹具/测试里的字面量被静态扫描命中（2026-10-22 整夜误拦就是这么来的）。
    """
    out = []
    seen: set = set()
    for m in _SCRIPT_CALL_RE.finditer(text):
        tok = m.group(2)
        if not tok.endswith(_SCRIPT_BODY_EXTS):
            continue
        if not (tok.startswith("/") or tok.startswith("~")
                or tok.startswith("./") or tok.startswith("../")):
            continue
        try:
            p = os.path.abspath(os.path.expanduser(tok))
        except (OSError, ValueError):
            continue
        if p in seen:
            continue
        seen.add(p)
        if len(seen) > _SCRIPT_BODY_MAX_FILES:
            break
        try:
            if not os.path.isfile(p) or os.path.getsize(p) > _SCRIPT_BODY_MAX_BYTES:
                continue
            with open(p, "r", encoding="utf-8", errors="replace") as fh:
                body = fh.read()
        except OSError:
            continue
        out.append((p, _strip_comment_lines(body)))
    return out


def _locate_in_script_bodies(text: str, needle: str):
    """在「被调用脚本正文」里找 needle，返回 (脚本路径, 行号) 或 None。

    用于把「命令行里没有、但脚本正文里有」这类命中说清楚（区分真实写入与静态扫描命中）。
    needle 一般传目标路径或它的 basename：脚本里常写 `~/...` 而非展开后的绝对路径。
    """
    if not needle:
        return None
    for path, body in _script_body_sources(text):
        for i, line in enumerate(body.splitlines(), 1):
            if needle not in line:
                continue
            # DB-2247（2026-11-28）：只有该行**确实是写操作**（重定向/cp/mv/tee/sed -i/open(w) 等）
            # 才算命中；只读命令或夹具里的路径字面量不再被当成写目标。
            try:
                _tg = _scan_write_targets(line)
            except Exception as e:
                # 2026-11-28 审查（tri10）：原为静默 [] —— 提取失败等于「这行没有写目标」，
                # 会让带写操作的脚本行漏拦且无日志。保持语义不变，但必须出声（另案 ALT-20261128-08 再判是否改 fail-closed）。
                # 注意：不打印 line 内容本身（那是被审脚本正文，进日志等于外泄 + 可被换行注入），只记长度与位置。
                logger.warning("_locate_in_script_bodies: 写目标提取失败，按无写目标处理 src=%s line_no=%d len=%d: %s: %s",
                               path, i, len(line), type(e).__name__, e)
                _tg = []
            if any(os.path.basename(x).strip('"\'') == needle or x.endswith(needle) for x in _tg):
                return path, i
    return None


def _extract_write_targets(args: Any) -> list[str]:
    """v6: 从 execute_code(code) / terminal(command) 中提取「写入目标」绝对路径。

    只提取写操作（open w/a/x、write_text、shutil 目标、重定向、sed -i、tee、truncate、dd、rm/mv/cp 尾参）。
    相对路径跳过（歧义大）；/dev、/proc、/sys 跳过。
    """
    if not isinstance(args, dict):
        return []
    chunks = []
    for key in ("code", "command"):
        val = args.get(key)
        if isinstance(val, str) and val:
            chunks.append(val)
    # 2026-11-01 修（B1）：文件类工具不走 code/command，路径直接在 args 键里
    # （mcp__*__move_file 用 source/destination，write_file/adapter 用 path/file_path/target），
    # 原来这些 args 一个写目标都提取不到 ⇒ §2D 对 MCP 写通道完全失效。
    explicit = []
    for key in ("path", "file_path", "target", "source", "destination", "dest"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            explicit.append(os.path.abspath(os.path.expanduser(val.strip())))
    text = _strip_comment_lines("\n".join(chunks))
    if not text:
        return [p for p in explicit if os.path.exists(p)]

    # v7：字面量扫描 + 变量消解（判据集中在一处，避免两处实现漂移）
    # 2026-11-11 修（审查 2f21f709）：explicit 原先只在 `if not text:` 分支返回，
    #   args 同时含 code/command 与显式路径时，显式路径**不参与** §2D 检查（fail-open）。
    #   并入 found 统一过滤（explicit 已是 abspath，绝对路径断言可直接通过）。
    found: list[str] = (explicit
                        + _scan_write_targets(text)
                        + _indirect_write_targets(text)
                        + _script_body_write_targets(text))

    out: list[str] = []
    for tok in found:
        tok = tok.strip("'\"")
        if not tok or tok in _WRITE_SKIP_EXACT or tok.startswith("-"):
            continue
        if not (tok.startswith("/") or tok.startswith("~") or tok.startswith("./") or tok.startswith("../")):
            continue  # 相对路径：歧义太大，不判（文档已声明局限）
        try:
            p = os.path.abspath(os.path.expanduser(tok))
        except (OSError, ValueError):
            continue
        if p == "/":
            # 2026-10-12 修（与 _indirect_write_targets 同族）：**文件系统根**不可能是合法写目标，
            # 出现即为分词/消解噪声（典型：`"$VAR"/` 被拆出孤立 `/`）。若不剔除，该命令会被要求
            # 给 `/` 做 §2D 准备——而根目录永远不可能有台账记录 ⇒ 命令被**永久硬拦**（实测复现）。
            # 安全性：本函数仅喂 §2D 校验；`rm -rf /` 等不可逆操作由 patterns 硬拦截独立把关，
            # 不依赖此处，故剔除 `/` 不放宽危险操作。
            continue
        if p.startswith(_WRITE_SKIP_PREFIXES):
            continue
        if p not in out:
            out.append(p)
    return out


def _extract_v4a_files(args: Any) -> list:
    """V4A patch 模式：提取全部 '*** Update File: <path>' 行

    2026-10-10 审查 bef4c5b3 修：原用 `\\S+` ⇒ **含空格的路径**只取到第一段（提取不全 ⇒ 该文件的
    §2D 校验被绕过，fail-open）。改为「冒号后整行」再 strip 空白与成对引号；去重保序。
    """
    if not (isinstance(args, dict) and args.get('mode') == 'patch'):
        return []
    patch_text = args.get('patch', '')
    out = []
    for raw in re.findall(r'^[ \t]*\*\*\*[ \t]+Update File:[ \t]*([^\n\r]+)', patch_text, re.MULTILINE):
        p = raw.strip().strip('"').strip("'").strip()
        if p and p not in out:
            out.append(p)
    return out


# ── D7（2026-11-12 / t_7a2279ef）：确认码**落盘** + 一次性消费 ──
# 病灶：pending 只存在进程内字典 `_pending_override` ⇒ ① gateway 发码、CLI 消费（或反过来）
#       永远「无效随机码」；② 网关重启后手头没用的码全废；③「一次性」只有内存旁证，
#       跨进程/跨重启后同一码可反复用（探针实测：重启后旧码仍有效，且能用第二次）。
# 现在盘是唯一真相：state/override_pending.json（600，键 = sha256(pepper|code)，**不存明文码**；
# pepper 单独存 state/override_pepper 600）＋ flock 互斥；内存字典退化为镜像。
# 为什么 pepper 而不是裸 sha256(code)：6 位 16 进制只有 16.7M 空间，裸哈希拿到文件即可穷举。
OVERRIDE_STORE = Path(_hermes_root()) / 'state' / 'override_pending.json'
OVERRIDE_PEPPER = Path(_hermes_root()) / 'state' / 'override_pepper'
_EPHEMERAL_PEPPER = secrets.token_hex(32).encode()
_OVERRIDE_LOCK_TIMEOUT = 5.0


def _override_pepper() -> bytes:
    """读（或首次生成）本机 pepper。取不到只能降级用进程内一次性 pepper（旧码失效，出声）。"""
    try:
        raw = OVERRIDE_PEPPER.read_text(encoding='utf-8').strip()
        if len(raw) >= 32:
            return raw.encode()
    except FileNotFoundError:
        pass
    except OSError as e:
        logger.warning("destructive-gate: pepper 读失败（%s）⇒ 用进程内临时 pepper", e)
        return _EPHEMERAL_PEPPER
    pepper = secrets.token_hex(32)
    try:
        OVERRIDE_PEPPER.parent.mkdir(parents=True, exist_ok=True)
        tmp = f"{OVERRIDE_PEPPER}.tmp.{os.getpid()}.{secrets.token_hex(4)}"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as fh:
            fh.write(pepper)
        os.replace(tmp, OVERRIDE_PEPPER)
    except OSError as e:
        logger.warning("destructive-gate: pepper 写失败（%s）⇒ 用进程内临时 pepper", e)
        return _EPHEMERAL_PEPPER
    return pepper.encode()


def _code_key(code: str) -> str:
    return hashlib.sha256(_override_pepper() + b'|' + code.encode()).hexdigest()


@contextlib.contextmanager
def _override_store_lock():
    """gateway 与 CLI 是两个进程 ⇒ 读改写必须文件锁，否则并发时丢码/写坏库。

    MEMORY 零散陷阱：并发写共享状态要用 flock，靠临时文件名不解决问题。
    锁拿不到（>5s）不静默也不阻断：记 warning 后无锁继续——失败方向是「码无效」，
    fail-closed 不会放行任何危险操作。
    """
    lock_path = f"{OVERRIDE_STORE}.lock"
    try:
        OVERRIDE_STORE.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    except OSError as e:
        logger.warning("destructive-gate: 确认码库锁打不开（%s）⇒ 无锁继续", e)
        yield
        return
    deadline = time.time() + _OVERRIDE_LOCK_TIMEOUT
    got = False
    try:
        while time.time() < deadline:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                got = True
                break
            except OSError:
                time.sleep(0.05)
        if not got:
            logger.warning("destructive-gate: 确认码库锁 %.0fs 未取到 ⇒ 无锁继续",
                           _OVERRIDE_LOCK_TIMEOUT)
        yield
    finally:
        if got:
            with contextlib.suppress(OSError):
                fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def _override_read() -> dict:
    """读库 ⇒ {'version':2,'codes':{key:entry}}。读不出/结构坏 ⇒ 空库（旧码全失效，fail-closed）。"""
    try:
        with open(OVERRIDE_STORE, encoding='utf-8') as fh:
            data = json.load(fh)
    except FileNotFoundError:
        return {'version': 2, 'codes': {}}
    except (OSError, ValueError) as e:
        logger.warning("destructive-gate: 确认码库读不出（%s: %s）⇒ 按空库处理",
                       type(e).__name__, e)
        return {'version': 2, 'codes': {}}
    if not isinstance(data, dict) or not isinstance(data.get('codes'), dict):
        logger.warning("destructive-gate: 确认码库结构异常 ⇒ 按空库处理")
        return {'version': 2, 'codes': {}}
    return data


def _override_write(data: dict) -> bool:
    """原子写（唯一临时名 + os.replace）+ 600。失败出声返回 False，调用方不得假装已落盘。"""
    try:
        OVERRIDE_STORE.parent.mkdir(parents=True, exist_ok=True)
        tmp = f"{OVERRIDE_STORE}.tmp.{os.getpid()}.{secrets.token_hex(4)}"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as fh:
            json.dump(data, fh, ensure_ascii=False)
        os.replace(tmp, OVERRIDE_STORE)
        return True
    except OSError as e:
        logger.error("destructive-gate: 确认码库写失败（%s）⇒ 本次码只在内存有效", e)
        return False


def _gen_override_code(command: str) -> str:
    """生成 6 位随机码，绑定命令哈希，**落盘**记录待确认状态（D7）。"""
    code = ''.join(secrets.choice('0123456789ABCDEF') for _ in range(OVERRIDE_CODE_LEN))
    entry = {
        'cmd_hash': _cmd_hash(command),
        'expires_at': time.time() + OVERRIDE_TTL_SECONDS,
        'attempts': 0,
        'cmd_preview': command[:80],
        'created_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
    }
    _pending_override[code] = entry        # 内存镜像；盘是真相
    with _override_store_lock():
        data = _override_read()
        for k in list(data['codes']):
            try:                            # 顺手清过期，避免库无限增长
                if float(data['codes'][k].get('expires_at', 0)) < time.time():
                    data['codes'].pop(k, None)
            except (AttributeError, TypeError, ValueError):
                data['codes'].pop(k, None)
        data['codes'][_code_key(code)] = entry
        _override_write(data)
    return code


def _sanitize_log_field(text: str, limit: int = 120) -> str:
    """v8: 单行化——本日志按行解析，字段内换行必须转义。

    2026-09-22 实测根因：原 `cmd={command[:120]}` 只截长度、不处理换行 ⇒ 多行命令
    （如 `# @checkpoint:` 开头的多行脚本）被写成「1 条记录 + N 行裸续行」，
    risk_audit.sh 按物理行计数因此虚高 75%（读数 70 / 真值 40）。
    此处把 CR/LF 转义成字面量「反斜杠 n」、TAB 转成「反斜杠 t」，再截断到 limit——
    内容不丢（原文可逆读），且维持不变式「一条 override 记录 = 物理一行」。
    注意：若原文本身含字面量「反斜杠 n」，转义后与原换行不可区分（可接受的已知损失）。
    """
    if not isinstance(text, str):
        text = str(text)
    flat = (text.replace('\r\n', '\n').replace('\r', '\n')
                .replace('\n', '\\n').replace('\t', '\\t'))
    return flat[:limit]


def _log_override(code: str, command: str, session_id: str = '') -> bool:
    """override 留痕（append-only 日志，仅追加）。

    不变式：**一条 override 记录 = 物理一行**（下游 risk_audit.sh 按行计数、
    按日期锚匹配）。任何写入字段都必须先过 `_sanitize_log_field`。
    """
    try:
        OVERRIDE_LOG.parent.mkdir(parents=True, exist_ok=True)
        ts = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        # 2026-12-06 修（小D）：加 src= 来源标记。起因：fixtures/c2_dirwide_live_backup_verify.py
        #   每次全量跑会故意造 2 条 override（rsync --delete + rm -rf $FOO/x），一天刷 12 行，
        #   让人以为有野写入方，白查了半天。夹具/探针置 HERMES_RISK_OVERRIDE_TAG=<来源> 即可被
        #   `grep -v 'src=fixture:'` 秒筛掉。空值不写该字段 ⇒ 与历史行格式兼容（下游按行计数不受影响）。
        _src = os.environ.get('HERMES_RISK_OVERRIDE_TAG', '').strip()
        _src_field = f"src={_sanitize_log_field(_src, 40)} | " if _src else ''
        with open(OVERRIDE_LOG, 'a', encoding='utf-8') as f:
            f.write(f"{ts} | code={code} | cmd_sha256={_cmd_hash(command)} | "
                    f"{_src_field}"
                    f"session={_sanitize_log_field(session_id, 64)} | "
                    f"cmd={_sanitize_log_field(command, 120)}\n")
        return True
    except OSError as e:
        logger.error("destructive-gate: override log write failed: %s", e)
        return False


def _verify_override(code: str, command: str) -> tuple[bool, str]:
    """校验随机码：绑定命令哈希 + 10 分钟过期 + 5 次错误作废 + **一次性消费**（D7）。

    判据顺序与旧版一致（过期 → 绑定 → 次数 → 消费），只是真相从内存字典换成
    `state/override_pending.json`（跨进程/跨重启可见）。所有「删码」动作同步落盘，
    否则重启后同一码又能用一次 —— 那正是探针拍到的 D7③。
    """
    code = code.strip()
    with _override_store_lock():
        data = _override_read()
        key = _code_key(code)
        entry = data['codes'].get(key)
        if entry is None and code in _pending_override:   # 内存镜像回填（本进程刚发的码）
            entry = _pending_override[code]
            data['codes'][key] = entry
        if not entry:
            # 无效码 → 计入**同命令**未过期条目的尝试次数（防暴力枚举）
            for e in data['codes'].values():
                if e.get('cmd_hash') == _cmd_hash(command) and time.time() < float(e.get('expires_at', 0)):
                    e['attempts'] = int(e.get('attempts', 0)) + 1
                    if e['attempts'] >= OVERRIDE_MAX_ATTEMPTS:
                        for k2 in [k for k, v in data['codes'].items()
                                   if v.get('cmd_hash') == e['cmd_hash']]:
                            data['codes'].pop(k2, None)
                        _drop_memory_mirror(e['cmd_hash'])
                        _override_write(data)
                        return False, "❌ 尝试次数超限（5 次）——已作废，请重新请求确认码"
                    _override_write(data)
                    break
            return False, "❌ 无效随机码（或已过期）——请重新请求确认码"
        if time.time() > float(entry.get('expires_at', 0)):
            data['codes'].pop(key, None)
            _pending_override.pop(code, None)
            _override_write(data)
            return False, "❌ 随机码已过期（10 分钟）——请重新请求确认码"
        if entry.get('cmd_hash') != _cmd_hash(command):
            return False, "❌ 随机码绑定的是另一条命令——跨命令复用无效"
        if int(entry.get('attempts', 0)) >= OVERRIDE_MAX_ATTEMPTS:
            data['codes'].pop(key, None)
            _pending_override.pop(code, None)
            _override_write(data)
            return False, "❌ 尝试次数超限（5 次）——已作废，请重新请求确认码"
        # 成功：**盘上删掉**（另进程/重启后同码即失效）＋ 内存镜像同步删
        data['codes'].pop(key, None)
        _pending_override.pop(code, None)
        _override_write(data)
    return True, "✅ 已确认"


def _drop_memory_mirror(cmd_hash: str) -> None:
    """按命令哈希清内存镜像（盘上已作废时保持两侧一致）。"""
    for c in [c for c, v in _pending_override.items() if v.get('cmd_hash') == cmd_hash]:
        _pending_override.pop(c, None)


# ── v7 重启 flag 写意图检测（2026-09-12）：补 GW-002 的形态缺口 ──
# 背景：GW-002 的正则只认 `touch ... restart-flag` 一个形态；execute_code 里 open(flag,'w')、
#      shell 重定向 `> ...restart-flag`、tee/cp/install/sed -i 等换形态写入照样落文件 → 10s 内重启网关。
#      （与 8/19「换通道」同构：形态匹配必然漏掉非形态写法。）
# 设计：不看动词，只判「写目标 = restart-flag」+ 邻近写意图；命中 → 走同一软标记通道（block + 随机码）交人确认。
#      只认写、不认读（ls/cat/stat/grep 不触发）。
# 注：杀网关进程那条路不在本规则内——框架 cron/lifecycle_guard.py 的 _GATEWAY_LIFECYCLE_PATTERN
#     已覆盖 terminal + execute_code 两侧（Branch D），不重复造轮子。
_FLAG_TOKEN = 'restart-flag'
_RESTART_WRITE_TOOLS = ('write_file', 'patch', 'execute_code', 'terminal')
# 删除 flag ≠ 触发重启：删除是「取消待重启」（无副作用方向），不设闸。命中删除形态则不按写入判。
_FLAG_REMOVE_RES = (
    re.compile(r"\brm\s+(?:-\S+\s+)*[^\n|;&]*restart-flag"),
    re.compile(r"\bunlink\s+[^\n|;&]*restart-flag"),
    re.compile(r"os\s*\.\s*(?:remove|unlink)\s*\([^\n]*restart-flag"),
    re.compile(r"Path\s*\([^\n]*restart-flag[^\n]*\)\s*\.\s*unlink\s*\("),
)


def _flag_removal(scan_text: str) -> bool:
    """v7: 是否「删除 restart-flag」形态（取消待重启）——不触发闸门。"""
    return any(rx.search(scan_text) for rx in _FLAG_REMOVE_RES)
_FLAG_TEXT_RES = (
    re.compile(r"open\s*\([^\n]*restart-flag[^\n]*['\"][wax]b?['\"]"),
    re.compile(r"restart-flag[^\n]{0,60}?(?:write_text|write_bytes|\.touch\(|\.write\()"),
    # v7.1 2026-09-15 假阳性修复：`>>?` 原样会把 `2>/dev/null`、`2>&1` 这类
    #   无害重定向当成「写意图」。实测踩坑：`grep … /etc/systemd/system/ 2>/dev/null |
    #   head` 与后面的 `grep -rln "restart-flag"` 相距 75 字符（< 80）⇒ 误判为
    #   「restart-flag 写入 · 意图检测」并挡下纯只读侦察命令。
    #   修法：`>` 后紧跟 /dev/null 或 & 的不算写信号（真写文件仍照常命中）。
    re.compile(r"(?:>>?(?!\s*(?:/dev/null|&))|(?:^|[^\w])tee\s|\bdd\s|\binstall\s|\bcp\s|\bmv\s|\bln\s|\btruncate\s|\btouch\s|\bsed\s+-i|\bperl\s+-i|\bshutil\.|\bos\.(?:rename|replace|symlink|link|mkdir|makedirs))[^\n]{0,80}?restart-flag"),
)


# 2026-10-31 修（存量审查）：原来要求 `at -f` 紧邻 —— `at -m -f x.sh`、`at -q b -f x.sh`
# 都不匹配 ⇒ 补扫失效、GW-002 的「存盘再执行」绕过路径可用。现在允许中间带其它选项。
_AT_F_RE = re.compile(r"\bat\b[^\n;&|]*?(?:-f|--file)\s+([^\s'\"|;&()<>]+)")
# 2026-11-12（t_7a2279ef / D10）：at 还有 `< 文件` 这种正文来源（stdin 重定向），
# 旧实现只认 `-f` ⇒ 提交侧扫不到正文，等于没有补扫（探针实测：`at now +5 min < dirty.sh` 放行）。
# 同时去掉 `-f` 的「必须带扩展名」限制：`at -f ~/x` 这类无扩展名脚本同样会被漏掉，
# 由 isfile() 兜住误匹配（目录/设备/不存在一律跳过）。
_AT_STDIN_RE = re.compile(r"\bat\b[^\n;&|]*?<\s*([^\s'\"|;&()<>]+)")
_AT_JOB_ID_RE = re.compile(r"\bjob\s+(\d+)\s+at\b")


def _is_option_like(tok: str) -> bool:
    """正则误捕的选项/设备路径过滤器（不是文件正文来源）。"""
    return tok.startswith("-") or tok in ("/dev/null", "/dev/stdin")


def _at_script_bodies(text: str) -> list[str]:
    """命令里 `at -f <file>` / `at … < <file>` 引用的文件正文（去注释，上限同 _script_body_text）。"""
    out: list[str] = []
    seen: set[str] = set()
    for rx in (_AT_F_RE, _AT_STDIN_RE):
        for m in rx.finditer(text):
            tok = m.group(1).strip()
            if not tok or tok in seen or _is_option_like(tok):
                continue
            seen.add(tok)
            try:
                p = os.path.abspath(os.path.expanduser(tok))
                if not os.path.isfile(p) or os.path.getsize(p) > _SCRIPT_BODY_MAX_BYTES:
                    continue
                with open(p, "r", encoding="utf-8", errors="replace") as fh:
                    out.append(_strip_comment_lines(fh.read()))
            except (OSError, ValueError):
                continue
    return out


def _extra_script_bodies(text: str) -> str:
    """GW-002 补扫用：`bash script.sh` 与 `at -f script.sh` 引用的脚本正文。

    为什么不走 `_BODY_SCAN_RULE_IDS`：那个白名单只收设备级不可逆（DEV/ENC 四条），
    刻意不收 GW-002 —— 因为日常运维脚本正文里常有 flag 字样，全量扫会误伤。
    但「存盘再执行」恰恰是重启确认点的实际绕过路径（文档已记载）：
      `bash ~/x.sh` / `at -f ~/x.sh` 的命令文本里没有 flag 字面量 ⇒ 不触发确认码。
    这里只对**命令显式引用、且即将执行**的脚本补扫（深度 1 / ≤5 个 / ≤256KiB），
    范围与 `_script_body_text` 一致，不扩大到任意文件。
    """
    chunks: list[str] = []
    try:
        body = _script_body_text(text)
        if body:
            chunks.append(body)
    except Exception:  # noqa: BLE001
        logger.warning("destructive-gate: GW-002 补扫读脚本正文失败", exc_info=True)
    # 2026-11-12（D10）：正文来源统一收在 _at_script_bodies（`-f` 与 `<` 两种形态）
    chunks.extend(_at_script_bodies(text))
    # 2026-11-18（t_0108d665）：先剔「文档字符串/反引号里引用的命令」，再交判据扫。
    # 否则改文档的脚本（如 move_blocks*.py）会因为文档里写着「`touch … restart-flag` 后…」
    # 被记成「重启 hermes 网关」——实测两条误报把 7 天计数从 4 推过阈值 3。
    return _strip_doc_mentions("\n".join(chunks))


def _atrm_job(job_id: str) -> bool:
    """撤销 at 作业（D10 队列侧复检的补偿动作）。失败**出声**返回 False。"""
    try:
        r = subprocess.run(["atrm", str(job_id)], capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.SubprocessError) as e:
        logger.error("destructive-gate: atrm %s 失败（%s: %s）⇒ 违规作业仍在队列，需人工 `atq` 确认",
                     job_id, type(e).__name__, e)
        return False
    if r.returncode != 0:
        logger.error("destructive-gate: atrm %s 返回 %s（%s）⇒ 违规作业仍在队列，需人工 `atq` 确认",
                     job_id, r.returncode, (r.stderr or "").strip()[:120])
        return False
    logger.warning("destructive-gate: at 作业 %s 正文含 restart-flag 写入，已 atrm 撤销", job_id)
    return True


def _at_queue_recheck(job_id: str, dump: Any = None) -> tuple[bool, str]:
    """队列侧复检：读 at 作业表里**将要执行**的正文，命中 flag 写就撤销（t_7a2279ef D10）。

    病灶（探针实测 at 26001）：提交时命令文本干净、**提交后**再改脚本文件 ⇒ 提交侧复检放行，
    执行时照样写 flag。at 执行的是作业表里存下的正文，不是提交时刻的文件 ⇒ 只能在队列侧
    再判一次。返回 (是否判违规, 说明)；`dump` 仅供夹具注入，生产走 `at -c <id>`。
    ⚠️ 定位：这是**补偿**不是阻断（post hook 拿不到拦截权）——撤销失败必 error 出声，
    不能假装拦住了。
    """
    try:
        if dump is None:
            r = subprocess.run(["at", "-c", str(job_id)], capture_output=True, text=True, timeout=20)
            if r.returncode != 0:
                logger.warning("destructive-gate: at -c %s 失败 rc=%s ⇒ 无法复检，按违规处理（fail-closed）",
                               job_id, r.returncode)
                return True, f"at -c 失败 rc={r.returncode}"
            body = r.stdout or ""
        else:
            body = dump(job_id) or ""
    except (OSError, subprocess.SubprocessError) as e:
        logger.warning("destructive-gate: at 作业正文导出异常（%s: %s）⇒ 按违规处理（fail-closed）",
                       type(e).__name__, e)
        return True, "导出作业正文异常"
    hit = any(rx.search(body) for rx in _FLAG_TEXT_RES) and not _flag_removal(body)
    if hit:
        _atrm_job(job_id)
        return True, "正文含 restart-flag 写入 ⇒ 已撤销"
    return False, "正文干净"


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


def _restart_intent(tool_name: str, args: Any, scan_text: str) -> Optional[str]:
    """v7: 重启 flag 写意图——命中返回描述，否则 None。只认写、不认读。"""
    if tool_name in ('write_file', 'patch'):
        p = args.get('path', '') if isinstance(args, dict) else ''
        if isinstance(p, str) and p.rstrip('/').endswith(_FLAG_TOKEN):
            return '重启 hermes 网关（restart-flag 写入 · write_file/patch）'
        return None
    if not _is_write_tool(tool_name):
        return None
    try:
        for wp in _extract_write_targets(args):
            if str(wp).rstrip('/').endswith(_FLAG_TOKEN):
                if not _flag_removal(scan_text):
                    return '重启 hermes 网关（restart-flag 写入 · 写目标解析）'
    except Exception as e:  # noqa: BLE001
        # 2026-11-12（t_7a2279ef / D9）：原来静默 pass ⇒ 写目标解析器内部异常时本规则
        # **静默失效**（flag 写入既不拦也不留痕，日志里一个字都没有；探针注入异常即可让
        # restart-flag 写入直接过闸）。改为出声 + fail-closed：判不出来就当有意图，走软确认
        # 通道交人确认——多问一次的代价远小于静默放行。
        logger.error("destructive-gate: restart-flag 写目标解析异常（%s: %s）⇒ 按有意图处理（fail-closed）",
                     type(e).__name__, e, exc_info=True)
        return '重启 hermes 网关（restart-flag 写入 · 写目标解析异常，按有意图处理）'
    for rex in _FLAG_TEXT_RES:
        if rex.search(scan_text):
            return '重启 hermes 网关（restart-flag 写入 · 意图检测）'
    # 2026-10-31 补漏：`bash x.sh` / `at -f x.sh` 把写入藏进脚本正文时，
    # scan_text 里没有 flag 字面量 ⇒ 旧实现直接放行（"存盘再执行"绕过确认点）。
    # 现补扫命令显式引用的脚本正文；命中同样走软标记通道要码。
    _bodies = _extra_script_bodies(scan_text)
    if _bodies:
        for rex in _FLAG_TEXT_RES:
            if rex.search(_bodies):
                return '重启 hermes 网关（restart-flag 写入 · 脚本正文）'
        if not _flag_removal(_bodies):
            try:
                for wp in _extract_write_targets({'command': _bodies}):
                    if str(wp).rstrip('/').endswith(_FLAG_TOKEN):
                        return '重启 hermes 网关（restart-flag 写入 · 脚本正文写目标）'
            except Exception:  # noqa: BLE001
                logger.warning("destructive-gate: GW-002 脚本正文写目标解析失败", exc_info=True)
    return None


# 2026-11-07 修（用户批准，审查 66761062/2c087f98）：本文件已确立 _hermes_root()，
# 这两条却硬编码 ~/.hermes ⇒ 非 default profile 下读的是**另一个 profile** 的令牌与留痕。
# 2026-12-06 加 env 覆盖 = 测试隔离闸：plugins/*/tests/legacy_*.py 由
# scripts/tests/test_plugin_legacy_suites.py 以子进程执行，无隔离时每跑一次矩阵就往
# 生产台账追加 23 行「放行」，且断言结果随生产令牌 armed 与否漂移（12-05 六跑=115 行，
# 直接把 full-handoff-exception-watch 单日阈值打爆 ⇒ 假警）。生产环境该 env 不设，
# 路径与旧行为完全一致。
_HANDOFF_STATE_DIR = os.environ.get("HERMES_FULL_HANDOFF_STATE_DIR") or os.path.join(_hermes_root(), "state")
_HANDOFF_PERMIT_FILE = os.path.join(_HANDOFF_STATE_DIR, "full_handoff.json")
_HANDOFF_EXC = os.path.join(_HANDOFF_STATE_DIR, "full_handoff_exceptions.jsonl")
_NO_EXPIRY_LOGGED = False   # 无过期令牌的说明只记一次（进程级，避免每次求值都追加）


def _handoff_full_authority() -> bool:
    """全权令牌是否处于「已开令且未过期」状态。

    2026-10-31 口径：全权授权期间不需要人参与（用户明确授权，含改门禁本身）
    ⇒ 令牌 armed 时**所有**软确认规则一律免码，不再逐条换一句码；每次放行都写
    `full_handoff_exceptions.jsonl` 留痕，报告里必须自报。

    ⚠️ 定位：这是**留痕授权**，不是机械防伪造。令牌由 full_handoff.py open 写入，Agent
    能调用它 ⇒ 防不住「自己开令牌再自己干」；能防的是「悄悄干」——放行必留痕、必须自报。
    这也是为什么之前只放 GW-002：范围小、留痕够。现在按明确授权扩到全部软确认规则。
    ⚠️ 无 expires_at 的令牌视为长期有效（项目任务可能跨天）；这不理想，故在留痕里单记一条，
    便于事后追「谁没设过期时间」。
    """
    try:
        with open(_HANDOFF_PERMIT_FILE, "r", encoding="utf-8") as f:
            tok = json.load(f)
    except (OSError, ValueError):
        return False
    # armed 必须严格为布尔 True：手写/模板写成字符串 "false" 时 `not tok.get()` 判不出来
    # （2026-10-31 独立审查实测：armed="false"/"0"/1 全部被判成已开令）
    if not isinstance(tok, dict) or tok.get("armed") is not True:
        return False
    exp = tok.get("expires_at")
    if not exp:
        # 不过期 ≠ 失效：照放行，但留痕里显式标出来；留痕写不进去则不放行（与主路径同一纪律）
        # 只记一次：每个进程首次遇到无过期令牌记一条，否则每次规则求值都追加，放行计数翻倍
        global _NO_EXPIRY_LOGGED
        if not _NO_EXPIRY_LOGGED:
            try:
                with open(_HANDOFF_EXC, "a", encoding="utf-8") as f:
                    f.write(json.dumps({"ts": datetime.now().isoformat(timespec="seconds"),
                                        "pid": "_no_expiry",
                                        "desc": "全权令牌未设 expires_at，按长期有效处理",
                                        "task": tok.get("task"),
                                        "via": "full_handoff.full_authority"}, ensure_ascii=False) + "\n")
            except OSError:
                logger.error("destructive-gate: 无过期令牌的留痕写盘失败 ⇒ 按未授权处理", exc_info=True)
                return False
            _NO_EXPIRY_LOGGED = True
        return True
    try:
        # 令牌可能带时区（+08:00），now() 是 naive ⇒ 两边都归一化再比，否则 TypeError 逃逸成 fail-open
        exp_dt = datetime.fromisoformat(str(exp))
        if exp_dt.tzinfo is not None:
            exp_dt = exp_dt.astimezone().replace(tzinfo=None)
        return exp_dt > datetime.now()
    except (TypeError, ValueError):
        return False      # 解析不了就当作没有授权（fail-closed）


def _log_handoff_restart(desc: str, cmd_text: str, pid: str = 'GW-002') -> bool:
    """令牌授权下放行必须留痕；**留痕写不进去就不放行**（授权=这条记录本身）。

    字段说明：stage=intent 表示「软通道这一关决定放行」，同一条命令后面仍可能被 GW-001 等
    硬规则拦下（实测 `touch restart-flag; systemctl restart hermes` 就是这种：记录写了、
    最终 block）——审计时不能把「有记录」当成「执行过」。task 用来对到具体哪次授权。
    """
    try:
        os.makedirs(os.path.dirname(_HANDOFF_EXC), exist_ok=True)
        try:
            with open(_HANDOFF_PERMIT_FILE, "r", encoding="utf-8") as f:
                task = (json.load(f) or {}).get("task")
        except (OSError, ValueError):
            task = None
        with open(_HANDOFF_EXC, "a", encoding="utf-8") as f:
            f.write(json.dumps({
                "ts": datetime.now().isoformat(timespec="seconds"),
                "pid": pid,
                "stage": "intent",
                "task": task,
                "desc": desc,
                "cmd": cmd_text[:300],
                "cmd_sha256": _cmd_hash(cmd_text),
                "via": "full_handoff.full_authority",
            }, ensure_ascii=False) + "\n")
            f.flush()
            os.fsync(f.fileno())      # 「授权=这条记录」⇒ 必须真落盘，不能只到内核缓冲
        return True
    except (OSError, UnicodeError):
        logger.error("destructive-gate: 令牌放行留痕写盘失败 ⇒ 按未授权处理（fail-closed）", exc_info=True)
        return False


def _soft_confirm_gate(desc: str, cmd_text: str, confirm_match: Optional[re.Match], pid: str = '') -> tuple[str, str]:
    """软标记统一通道（v7 2026-09-12 抽取）：无码 → block + 随机码；有码且校验通过 → ('pass','')。"""
    # 2026-10-31 口径：全权授权期间不用人参与 ⇒ armed 令牌覆盖**全部**软确认规则。
    # （原先只放 GW-002：范围小、留痕够；现在按明确授权扩到全部，放行必留痕。）
    if not confirm_match and _handoff_full_authority():
        if _log_handoff_restart(desc, cmd_text, pid or 'soft-confirm'):
            logger.warning("destructive-gate: %s 由全权令牌放行（已留痕）: %s", pid or 'soft-confirm', desc)
            return 'pass', ''
        return 'block', (f"⏸ 破坏性操作待确认 · {desc}\n\n全权令牌已 armed，但**放行留痕写不进去**"
                         f"（{_HANDOFF_EXC}）⇒ 按未授权处理。\n"
                         f"两条出口：① 修好 state 目录权限/空间后重试；"
                         f"② 先跑 `python3 ~/.hermes/scripts/full_handoff.py close` 关令（此路不写留痕，可解除自锁）。")
    if confirm_match:
        code = confirm_match.group(1)
        ok, msg = _verify_override(code, cmd_text)
        if ok:
            if not _log_override(code, cmd_text):
                return 'block', ("🚨 override 留痕写入失败 ⇒ 按未授权处理（fail-closed）。"
                                 "修好 state 目录权限/空间后重试。")
            logger.info("destructive-gate: override OK for %s (code=%s)", pid or desc, code)
            return 'pass', ''
        return 'block', f"🚫 {desc}\n\n{msg}"
    existing = None
    for c, e in _pending_override.items():
        if e['cmd_hash'] == _cmd_hash(cmd_text) and time.time() < e['expires_at']:
            existing = c
            break
    code = existing or _gen_override_code(cmd_text)
    return 'block', (f"⏸ 破坏性操作待确认 · {desc}\n\n"
                     f"已生成确认码：**{code}**（10 分钟内有效）\n\n"
                     f"怎么用（重要）：把 `@confirm:{code}` 写进【命令文本本身】，再原样重发这条命令。\n"
                     f"  · 不要单独发一条聊天消息 —— 本门禁只扫描工具参数，聊天消息不会进入扫描。\n"
                     f"  · 码放命令末尾或任何注释里都行（空白差异已归一化，位置不影响校验）。\n\n"
                     f"命令预览：{cmd_text[:80]}")


def _scan_tool_call(tool_name: str, args: Any) -> tuple[str, str]:
    """返回 (action, message)。action ∈ {'block', 'pass'}。

    注：'warn' 已弃用（框架层无 warn 通道，返回 warn = 放行）；派发层保留 warn→block 兜底。
    """
    # ── v5 产出区重定向前置分支（先于一切模式匹配）：临时目录+产出扩展名 → 机械提示 ──
    _redir_path, _redir_msg = _output_redirect(tool_name, args)
    if _redir_path is not None and _redir_msg:
        # 2026-09-12: 框架 plugins.py 只认 block/approve，'warn' 被静默丢弃（工具照常执行、提示丢失）
        # → 改 block 送达提示（产出入 /tmp 属真实事故场景，见 output-persistence）
        logger.warning("destructive-gate BLOCKED (output redirect): → %s", _redir_path)
        return 'block', _redir_msg

    # ── 受保护仓 master 直推拦截（2026-10-31）：硬规则，先于通用模式匹配 ──
    # 仓清单见 protected_repos.txt（2026-11-12 D11：不再写死在代码里）
    _hn_msg = _protected_repo_push_guard(args)
    if _hn_msg:
        logger.warning("destructive-gate BLOCKED (protected repo master push)")
        return 'block', _hn_msg

    if not _patterns:
        # 2026-11-06 修（SG-01）：patterns 缺失/损坏时旧代码 return pass ⇒ 全部门禁放行。
        # 2026-11-07 修（用户批准，审查 3fcc7103/e5c153a5）：原实现只硬编码 6 个工具名
        #   ⇒ edit_file / apply_patch / str_replace_editor / MCP 写工具全部漏网，
        #   等于「闸门失效但灯是绿的」。改为**默认拒绝**：只读白名单放行，其余一律 block。
        #   代价：白名单漏了某个只读工具时 agent 会被锁死 —— 因此配了夹具
        #   （tests/test_patterns_missing_failclosed.py：只读放行 / 写工具必拦）。
        _bare = str(tool_name or '').lower().split('.')[-1]
        _READ_ONLY_TOOLS = frozenset({
            'read_file', 'search_files', 'list_dir', 'list_directory', 'glob', 'grep',
            'web_search', 'web_extract', 'vision_analyze', 'session_search', 'todo_list',
            'skill_view', 'skills_list', 'tool_search', 'tool_describe',
        })
        if _bare in _READ_ONLY_TOOLS:
            return 'pass', ''
        logger.error("destructive-gate: patterns unavailable → fail-closed for %s", tool_name)
        return 'block', ("🚨 destructive-gate: patterns.yaml 缺失/损坏，除只读工具外一律 fail-closed。"
                         "修复 /etc/hermes/destructive-gate/patterns.yaml 或插件本地副本后重试。")

    texts_to_scan: list[str] = []
    if isinstance(args, dict):
        for key in ('command', 'code', 'content', 'new_string', 'path', 'patch'):
            val = args.get(key, '')
            if isinstance(val, str) and val:
                texts_to_scan.append(val)
    elif isinstance(args, str):
        texts_to_scan = [args]

    combined = '\n'.join(texts_to_scan)
    has_checkpoint = '@checkpoint:' in combined

    # override 检测：args 中带随机码确认（格式：@confirm:XXXXXX 单行）
    confirm_match = re.search(r'@confirm:([0-9A-Fa-f]{6})\b', combined)
    # 剥离确认码再匹配规则——避免确认码干扰命令模式（如 DELETE ... @confirm:XXX 破坏结尾断言）
    scan_text = re.sub(r'@confirm:[0-9A-Fa-f]{6}\b', '', combined).strip()

    # 2026-10-21：读被调用脚本的正文（命令模式二次匹配用；补 `bash saved.sh` 侧门）
    _body_text = _script_body_text(scan_text)

    # ── v3 §2D: V4A patch 模式前置分支（🔴B 修复——先于通用 FILE-004，防 path=None 误落）──
    v4a_files = _extract_v4a_files(args)
    if v4a_files:
        now_str_v = datetime.now().strftime('%Y%m%d_%H%M')
        # v14.1（审查 e0850de6 修复）：**先全量判定，再统一补票**。
        #   原实现边循环边补票：A 补票落地、B 判定失败 ⇒ 整体 block，但 A 的 prepare
        #   已写进 history ⇒ 一次注定失败的多目标提交就能刷新 A 的 30 分钟窗口。
        #   现在只要有一个目标不可自动补，则一个都不补（零副作用）。
        _v4a_pending: list[str] = []
        _v4a_blocked: list[str] = []
        for vf in v4a_files:
            vresolved = os.path.abspath(os.path.expanduser(vf))
            if not os.path.exists(vresolved):
                continue  # 新增文件豁免（🔴B-②）
            if _s2d_ok(vresolved):
                continue
            if _AUTO_REPREPARE_ENABLED and _can_auto_reprepare(vresolved):
                _v4a_pending.append(vresolved)
            else:
                _v4a_blocked.append(vresolved)
        _v4a_fail = _v4a_blocked[0] if _v4a_blocked else ''
        if not _v4a_fail:
            for _p in _v4a_pending:
                if not (_auto_reprepare(_p) and _s2d_ok(_p)):
                    _v4a_fail = _p
                    break
        if _v4a_fail:
            vresolved = _v4a_fail
            return 'block', (f"🚫 破坏性操作门禁 · V4A patch 涉及既有文件未经 §2D 流程\n\n"
                             f"文件：{vresolved}\n\n先执行：\n"
                             f"  python3 ~/.hermes/scripts/s2d_gate.py prepare {vresolved}\n"
                             f"然后重新修改。\n\n"
                             f"（t_d985d0ee R1：若这次改动是「命令跑成功就该结案」的场景，别再手记 verify ——\n"
                             f"  python3 ~/.hermes/scripts/s2d_gate.py guard {vresolved} -- <你的写命令…>\n"
                             f"  rc=0 自动 verify 结案；rc≠0 保留台账与 at 回退点。见 s2d_gate.py guard -h）")
        # ⚠️ 2026-10-10 审查 7b0dbccc #9：原来这里直接 `return 'pass'` —— 跳过了后面的
        #   v7 restart-flag **写意图**检测 ⇒ patch 目标若是 restart-flag（且已有有效 pending），
        #   随机码确认被绕过（GW-002 形同虚设）。不改成 fall-through（会撞上通用 FILE-004 的
        #   path=None 误落），而是**显式补跑**同一判定，命中就走同一软标记通道。
        for vf in v4a_files:
            _desc = _restart_intent('patch', {'path': vf}, scan_text)
            if _desc:
                _act, _msg = _soft_confirm_gate(_desc, scan_text, confirm_match, 'GW-002')
                if _act != 'pass':
                    logger.warning("destructive-gate BLOCKED (v7 intent via V4A): path=%s", vf)
                    return _act, _msg
        return 'pass', ''  # 全部通过 → 放行（实施注意项 1：return 而非 continue）

    # ── v6 §2D 覆盖缺口修复（S09-7 修法·阶段 1）：execute_code / terminal 的「写入目标」 ──
    #    背景：FILE-004 的 tools 名单不含 execute_code / terminal（root 域 patterns 不可改），
    #    故在代码层补上同一执法。口径与 FILE-004 一致：豁免目录/新增文件放行；
    #    已有 pending + 备份 + at 存活 放行；否则 block（checkpoint 声明不能豁免 §2D）。
    if _S2D_WRITE_ENABLED and _is_write_tool(tool_name):
        _wt_targets = _extract_write_targets(args)
        # E21（t_025c1a51）：**先一次性批量判定**这批候选路径，再进下面的逐路径循环。
        #   22 个路径 → 1 次子进程（≈1.3s）而不是 22 次（≈13s / 最坏 110s）；
        #   循环里 `_s2d_exempt` 直接命中缓存。批量失败则后续循环按 fail-closed 且不补跑。
        _s2d_prefetch_exempt(_wt_targets)
        # v14.1（审查 e0850de6 修复）：先全量判定、再统一补票。
        #   原实现边循环边补票 ⇒ 前面目标补票已落地、后面目标判定失败导致整体 block，
        #   于是「注定失败的多目标提交」也能刷新前面目标的 30 分钟授权窗口。
        if _AUTO_REPREPARE_ENABLED:
            _wt_pending: list[str] = []
            _wt_blocked = False
            for wp in _wt_targets:
                if _s2d_exempt(wp) or not os.path.exists(wp) or _s2d_ok(wp):
                    continue
                if _can_auto_reprepare(wp):
                    _wt_pending.append(wp)
                else:
                    _wt_blocked = True
                    break
            if not _wt_blocked:
                for wp in _wt_pending:
                    if _auto_reprepare(wp) and _s2d_ok(wp):
                        logger.info("destructive-gate AUTO-REPREPARE ok: path=%s", wp)
        for wp in _wt_targets:
            if _s2d_exempt(wp) or not os.path.exists(wp):
                continue
            if _s2d_ok(wp):
                continue
            logger.warning("destructive-gate BLOCKED (v6 write-target): tool=%s path=%s", tool_name, wp)
            # 2026-10-22：区分「真实写入」与「脚本正文静态命中」——
            #   前者是本条命令真要写这个文件；后者只是被调用脚本的正文里出现了该路径
            #   （夹具/测试里的字面量最典型），本次并不会写。文案不区分会把人带偏。
            _in_cmd = os.path.basename(wp) in scan_text or wp in scan_text
            _loc = None if _in_cmd else _locate_in_script_bodies(scan_text, os.path.basename(wp))
            # DB-2247（2026-11-28）：命令行里没有、脚本正文里也不是写上下文 ⇒ 静态命中，直接放行
            if not _in_cmd and _loc is None:
                logger.info("destructive-gate SKIP static-hit (no write context): path=%s", wp)
                continue
            _rule = "S2D-WRITE-001（v6 写目标 · 覆盖 execute_code / terminal）"
            if _loc:
                _sp, _ln = _loc
                _head = (f"🚫 破坏性操作门禁 · 被调用脚本正文里出现该路径\n\n"
                         f"规则号：{_rule}\n"
                         f"命令行里没有 {wp} —— 是脚本 {_sp} 的第 {_ln} 行含该路径"
                         f"（行号按去注释后的正文计，可能与原文差几行）\n")
                _tail = ("  说明：门禁会读被调用脚本的正文做静态匹配（堵 `bash xx.sh` 绕过）。\n"
                         "  若这只是夹具/测试里的字面量、本次并不会真写，请把该字面量改成临时目录路径；\n"
                         "  若是真要写这个文件，按下面流程准备：\n\n")
            else:
                _head = (f"🚫 破坏性操作门禁 · 写入既有文件未经 §2D 流程\n\n"
                         f"规则号：{_rule}\n"
                         f"你要写的是：{wp}\n"
                         f"触发方式：命令行里直接出现了该路径（字面量或变量消解）\n\n")
                _tail = "先执行：\n"
            return 'block', (_head + _tail +
                             f"  python3 ~/.hermes/scripts/s2d_gate.py prepare {wp}\n"
                             "然后重新执行原操作。\n\n"
                             "（t_d985d0ee R1：常规路径不必分两步 —— 让 guard 把 prepare→执行→verify 焊起来：\n"
                             f"  python3 ~/.hermes/scripts/s2d_gate.py guard <path> -- <你的写命令…>\n"
                             "  rc=0 自动结案；rc≠0 保留台账与 at 回退点。）\n")

    # ── v8 atrm 打向 §2D 未结案回退任务（2026-10-16）：事前阻断 ──
    #    口径与背景见 _atrm_s2d_block() 注释。位置：v6 写目标之后、v7 重启意图之前。
    #    命中即硬拦——正确动作恒为 `s2d_gate.py cancel <目标>`，不存在合法的裸 atrm 场景。
    if _S2D_WRITE_ENABLED and _is_write_tool(tool_name):
        _atrm_msg = _atrm_s2d_block(scan_text)
        if _atrm_msg:
            logger.warning("destructive-gate BLOCKED (v8 atrm-s2d): tool=%s", tool_name)
            return 'block', _atrm_msg
        # ── v9 活备份被搬走/删除（2026-10-20）：同一类「回退网静默失效」的事前阻断 ──
        # C2：只有真执行（terminal/execute_code）才把文本当命令；写文档/patch 正文不算
        _exec_text = scan_text if tool_name in ('terminal', 'execute_code') else ""
        _c2_info = {}
        _reloc_msg = _relocate_s2d_block(scan_text, _exec_text, _c2_info)
        if _reloc_msg and _c2_info.get('c2_confirmable'):
            # C2-B2（用户 2026-11-19）：运维面只给一次性确认码，**不认全权令牌**、不开环境变量豁免。
            _c2act, _c2msg = _c2_confirm_gate(
                _c2_info.get('desc') or '目录级删除会销毁活回退点（运维面，需确认码）',
                scan_text, confirm_match)
            if _c2act != 'pass':
                logger.warning("destructive-gate BLOCKED (C2 dirwide confirmable): tool=%s scope=%s",
                               tool_name, _c2_info.get('c2_scope'))
                return _c2act, _reloc_msg + chr(10) + chr(10) + _c2msg
            logger.warning("destructive-gate: C2 目录级删除由确认码放行 scope=%s",
                           _c2_info.get('c2_scope'))
            _reloc_msg = ''
        if _reloc_msg:
            logger.warning("destructive-gate BLOCKED (v9 relocate-s2d): tool=%s", tool_name)
            return 'block', _reloc_msg

    # ── v7 重启 flag 写意图（2026-09-12）：补 GW-002 的形态缺口，命中走同一软标记通道 ──
    _flag_write_authorized = False
    _restart_desc = _restart_intent(tool_name, args, scan_text)
    if _restart_desc:
        _act, _msg = _soft_confirm_gate(_restart_desc, scan_text, confirm_match, 'GW-002')
        if _act == 'pass':
            _flag_write_authorized = True
        else:
            logger.warning("destructive-gate BLOCKED (v7 intent): tool=%s desc=%s", tool_name, _restart_desc)
            return _act, _msg

    for p in _patterns:
        # 2026-11-01 修（B1）：MCP 工具名与 patterns 里的 server 名不一致时，
        # 用操作名（write_file/edit_file…）兜底匹配，避免整类规则失效。
        _cands = _tool_name_candidates(tool_name)
        if not (_cands & set(p.get('tools') or [])):
            continue
        if p['id'] in NET_RULE_IDS and _net_exempt(
                scan_text + ("\n" + _body_text if _body_text else "")):
            # 2026-10-18：真正的远程登录命令 + 目标在允许清单（或本地无外联）→ 放行
            # 2026-11-11 修（审查 d1a4e978）：原先只喂 scan_text ⇒ `bash ./x.sh` 正文里
            #   藏的远程登录在**这一步**就被豁免掉，走不到下面的正文扫描（fail-open）。
            #   正文一并纳入求值：正文有非白名单主机 ⇒ 不豁免 ⇒ 正文扫描才真正生效。
            continue
        if has_checkpoint and p['id'].startswith('BATCH-'):
            continue
        # 2026-12-03 修 [14]-3：只读命令/脚本不再强制 checkpoint。
        #   原判据只看「命令行里有没有 python xx.py / 循环」，不看目标资源是否只读
        #   ⇒ gate_report.py 这类只读报表脚本每次都要写一行 checkpoint 才能跑，
        #   今晚实测误拦 2/2。现在给一个「有正面证据才豁免」的出口，fail-closed 不变。
        if p['id'].startswith('BATCH-') and _batch_is_readonly(scan_text, _body_text):
            logger.info("destructive-gate BATCH-READONLY-EXEMPT rule=%s", p['id'])
            continue

        match = p['compiled'].search(scan_text)
        _xcopy_info = None   # v15：跨盘副本判据结果（仅当走到「无最近备份」分支才有值）
        _body_hit = False
        _body_src = None
        _body_line = 0
        if not match and _body_text and p['id'] in _BODY_SCAN_RULE_IDS:
            # 2026-10-21：命令文本没命中，但被调用脚本的正文命中 → 同样算命中。
            match = p['compiled'].search(_body_text)
            _body_hit = bool(match)
            if _body_hit:
                # 2026-10-22：记下来源脚本与行号，供拦截文案说明「命令行里没有、是哪一行」
                # 2026-10-22 新批次审查（第 9/10 条）：必须定位**触发拦截的那个匹配**。
                #   取「每份正文的第一个匹配」会在同一脚本里先有 rm -rf /tmp、后面才是被拦的
                #   rm -rf /data 时指错行；多份脚本时也会归因到遍历顺序靠前的那份。
                #   _body_text 是各正文按 _script_body_sources 的顺序用 "\n" 拼接的（见
                #   _script_body_text），所以按**同样的顺序累加偏移**：match.start() 落在哪一段，
                #   那一段就是来源；行号 = 段内偏移之后的换行数 + 1。
                #   ⚠️ 万一对不上（拼接口径漂移）⇒ 保持 _body_src=None，文案走「未能定位」分支，
                #   不猜一个看起来合理的位置。
                _off = 0
                for _sp, _bd in _script_body_sources(scan_text):
                    _seg_end = _off + len(_bd)
                    if _off <= match.start() < _seg_end:
                        _body_src = _sp
                        _local = match.start() - _off
                        _body_line = _bd[:_local].count("\n") + 1
                        break
                    _off = _seg_end + 1        # +1 = 拼接时插入的那个 "\n"
        if not match:
            continue

        if _body_hit:
            # 设备级不可逆操作藏在脚本里：不给 override、不走路径提取，直接硬拦。
            # 2026-10-22：文案必须说清「命令行里没有、是脚本正文第 N 行」——
            #   否则用户会以为自己的命令写错了（整夜误拦的真因就是这句没说清）。
            _bpos = _body_line or 0
            _bsrc = _body_src or "(未定位到脚本)"
            # 定位不到时不再印「第 0 行」：那是无效信息，会把排查引到不存在的行上
            if _body_src and _body_line:
                _loc_desc = f"是脚本 {_body_src} 的第 {_body_line} 行含该操作"
            else:
                _loc_desc = "来自被调用脚本的正文（未能定位到具体脚本/行号：命中的是拼接后的正文）"
            logger.warning("destructive-gate BLOCKED (script body): tool=%s pattern=%s script=%s line=%s",
                           tool_name, p['id'], _bsrc, _bpos)
            _bguide = p['guide'].replace('{date}', datetime.now().strftime('%Y%m%d_%H%M'))
            _bguide = _bguide.replace('{filename}', '<?>').replace('{path}', '<?>')
            return 'block', (
                f"🚫 破坏性操作门禁 · 被调用脚本正文命中硬拦截规则\n\n"
                f"规则号：{p['id']}（{p['desc']}）\n"
                f"命令行里没有该操作 —— {_loc_desc}\n\n"
                f"`bash <脚本>` 不能绕过门禁——门禁会读取被调用脚本的正文并匹配规则。\n"
                f"若这只是夹具/测试里的字面量、本次并不会真执行，请把该字面量改成不对应真实设备的写法。\n"
                f"如确需执行，请直接给出操作对象并按下列引导处理。\n\n{_bguide}"
            )

        now_str = datetime.now().strftime('%Y%m%d_%H%M')

        # ── v2: 文件系统感知（仅对可提取路径的规则；无 extract_path 的规则无路径概念 → 跳过直接 block）──
        if not _FS_CHECK_OFF and p['extract_path'] is not None:
            path = _extract_target_path(p, match, args)
            if path is not None:
                # ── v3 §2D 修复（🔴C）：FILE 系列规则不走通用备份放行，走 _s2d_ok 双判据 ──
                if p['id'] in _S2D_FILE_RULES:
                    if not os.path.exists(path):
                        continue  # 新增文件豁免（v3 实现补漏——设计有，代码漏了）
                    if _is_backup_artifact(path):
                        # 2026-09-17：目标本身是备份产物 → 同 RM-001 的豁免语义。
                        # 否则「删备份」被要求先 copytree 一份等量副本（5.1G×3 实测），自相矛盾。
                        logger.info("destructive-gate: backup-artifact target %s, skip %s (file rule)", path, p['id'])
                        continue
                    if _s2d_ok(path):
                        logger.info("destructive-gate: s2d OK for %s, skip %s", path, p['id'])
                        continue  # §2D 流程完整 → 放行
                    # 无 pending/at 死/备份缺 → block（FILE-004 引导 prepare）
                    logger.warning("destructive-gate BLOCKED: tool=%s pattern=%s (s2d)", tool_name, p['id'])
                    return 'block', _build_block_message(p, match, args, now_str)
                elif _is_backup_artifact(path):
                    # 2026-09-17：目标本身就是备份产物 → 不再要求「备份的备份」
                    logger.info("destructive-gate: backup-artifact target %s, skip %s", path, p['id'])
                    continue
                elif _has_recent_backup(path):
                    logger.info("destructive-gate: backup OK for %s, skip %s", path, p['id'])
                    continue  # 非 FILE 规则：有最近备份 → 放行（既有语义）
                # v15（2026-11-22 / t_d2936be5，pending 第 70 行）：跨盘副本也算合格备份，
                #   但**必须过内容级证明**——文件 sha256 逐字节一致；目录条目数 + 总字节一致，
                #   并经 s2d_gate is-valid-backup 二次判定。名字只用于找候选，绝不用于放行。
                #   上面各分支都 continue/return 了，所以这里等价于「以上都没命中」。
                _xcopy_info = _xcopy_backup_verdict(path, scan_text)
                if _xcopy_info.get('status') == 'ok':
                    logger.info("destructive-gate: XCOPY-BACKUP-PASS target=%s %s (skip %s)",
                                path, _xcopy_info.get('detail', ''), p['id'])
                    continue  # 内容级证明通过 → 放行
            else:
                # 路径提取失败 → 降级处理（按原规则类型）
                if p['block']:
                    guide = p['guide'].replace('{date}', now_str)
                    guide = guide.replace('{filename}', '<?>')
                    guide = guide.replace('{path}', '<?>')
                    logger.warning("destructive-gate BLOCKED (path unknown, fail-closed): %s", p['id'])
                    # 原硬拦截规则但无法确定路径 → 2026-09-12 起 fail-closed（旧 'warn' 被框架静默丢弃 = 实际放行）
                    return 'block', f"🚫 命中硬拦截规则但无法确定操作目标：{p['desc']}\n\n{guide}\n\n已阻断（fail-closed）——请给出明确路径后重试，或按引导手动执行。"
                # 软标记规则 → 继续走随机码流程（不因无路径而跳过）

        # ── v3: 硬拦截 no-override / 软标记 + 随机码 ──
        if p['block']:
            # 硬拦截：不可逆操作不允许 override
            logger.warning("destructive-gate BLOCKED: tool=%s pattern=%s", tool_name, p['id'])
            return 'block', _build_block_message(p, match, args, now_str, xcopy_info=_xcopy_info)
        else:
            # 软标记：需要随机码确认（v7 2026-09-12 统一走 _soft_confirm_gate；哈希基于剥离确认码后的命令文本）
            if _flag_write_authorized and str(p.get('id', '')) == 'GW-002':
                continue  # v7 已就该命令授权（同码校验已过）→ 跳过重复校验
            _act, _msg = _soft_confirm_gate(p['desc'], scan_text, confirm_match, str(p.get('id', '')))
            if _act == 'pass':
                continue  # 确认通过 → 继续（可能还有其他模式）
            return _act, _msg

    # 2026-10-21：NET 补充判定。
    # 规则表在 /etc（root 0444 + chattr +i）不可改，其正则覆盖不全——例如 NET-002 要求
    # 「第二个非空 token 形如 user@host」，`scp user@外部:/f 白名单:/tmp`（远端作为源）
    # 根本不进正则，也就轮不到 exempt 逻辑。这里用解析结果兜底：
    # 只要解析出「有远程目标不在允许清单」，就按 NET 违规拦，不依赖 regex 是否恰好命中。
    if tool_name == "terminal":
        _off = _net_offenders(scan_text)
        if _off:
            logger.warning("destructive-gate BLOCKED (net supplement): hosts=%s", _off[:3])
            return 'block', (f"🚫 破坏性操作门禁 · 远程目标不在允许清单：{', '.join(_off[:3])}\n\n"
                             f"判据：NET 规则的 argv 求值器（命令形状 + 目标主机）——唯一判据。\n"
                             f"允许清单：{', '.join(sorted(NET_ALLOW_HOSTS))}\n"
                             f"（清单文件：{_NET_ALLOW_FILE}；一行一个，注释必须独占一行）\n"
                             f"若该主机确属受管主机，把它加进清单后**重启网关**才生效。")

    return 'pass', ''


# ─────────────────────────────────────────────────────────────────────────────
# 跨盘副本 = 合格备份（v15，2026-11-22 / 卡 t_d2936be5 / pending 第 70 行）
#
# 病象：`_has_recent_backup` 只认「目标旁边 / state/s2d_bak 镜像目录」里的 .bak*。
#   把目标先 cp 到外挂盘（<external-disk>、U 盘 /media/*）再删源 ⇒ 门禁报「无最近备份」
#   硬拦（2026-11-19 实测被误拦两次，卡 t_d2936be5）。
#
# 口径（卡面红线，改动时逐条对照）：
#   ① 放宽的唯一依据是**内容级证明**，不是路径假设：
#        文件 → 大小一致 + sha256 逐字节一致（两侧 sha 都进日志/文案）
#        目录 → 文件数与总字节数一致（两个数都打印）+ s2d_gate is-valid-backup 二次判定
#   ② 校验不一致 ⇒ 照旧 block（fail-closed，不 fall-through）；文案必须与「没找到副本」分开
#   ③ `rm -rf` 拦截规则本身一个字不动，只改「是否已有合格备份」这一条判据
#   ④ 文件名只用于**找候选**，绝不用来放行
#
# 候选来源：命令文本里的 cp/rsync 声明 + HERMES_DG_XCOPY_ROOTS（冒号分隔）
#           + 自动发现的其它块设备挂载点（/proc/mounts，与目标不同 st_dev）。
#   自动发现可用 HERMES_DG_XCOPY_AUTOROOTS=0 关掉——只会更严，不会放水。
#   网络盘（cifs/nfs）不进自动发现（扫一次几十秒），要认就显式写进 HERMES_DG_XCOPY_ROOTS。
# ─────────────────────────────────────────────────────────────────────────────
_XCOPY_SHALLOW_DEPTH = 2      # 浅层搜索深度（外挂盘根下新建目录复制是常态）
_XCOPY_MAX_DEPTH = 4          # 名字搜索深度（往外挂盘 cp 到 1–2 层是常态）
_XCOPY_FIND_TIMEOUT = 6       # 单根 find 超时（秒）
_XCOPY_SEARCH_BUDGET = 18.0   # 整轮候选搜索墙钟上限（秒）
_XCOPY_VERIFY_BUDGET = 120.0  # 单次内容校验墙钟上限（秒）
_XCOPY_AUTO_FSTYPES = {
    "ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs", "vfat", "exfat", "ntfs",
    "ntfs3", "fuseblk", "msdos", "hfsplus", "zfs", "jfs", "reiserfs",
    # 2026-11-23（t_c9e9f463）：tmpfs 系也算跨盘。实测里「先把副本落到 /dev/shm 再删」
    # 是常规操作，旧表把它们整族排除 ⇒ 已建好的副本永远不被认，正常命令被拦死。
    "tmpfs", "ramfs", "devtmpfs",
}
# 易失挂载点：算跨盘（能放行），但文案必须标注「重启即失」，别让人把 tmpfs 当长期备份。
_XCOPY_VOLATILE_FSTYPES = {"tmpfs", "ramfs", "devtmpfs"}
# 特例放行：/dev 整体是设备树、不能当搜索根，但 /dev/shm 是可用内存盘。
_XCOPY_SKIP_PREFIX_EXCEPTIONS = ("/dev/shm",)
_XCOPY_AUTO_SKIP_PREFIX = (
    "/proc", "/sys", "/dev", "/boot", "/run", "/snap", "/usr", "/etc",
    "/var/lib", "/var/snap", "/var/cache", "/opt",
)


def _xcopy_kind(p: str) -> str:
    if os.path.isdir(p):
        return '目录'
    if os.path.isfile(p):
        return '文件'
    return '不存在'


def _xcopy_shape(root: str, deadline: float):
    """(文件数, 总字节)；超时/读不动 → None。不跟随符号链接。"""
    n = 0
    total = 0
    stack = [root]
    while stack:
        cur = stack.pop()
        try:
            it = os.scandir(cur)
        except OSError:
            return None
        with it:
            for ent in it:
                if time.time() > deadline:
                    return None
                try:
                    if ent.is_dir(follow_symlinks=False):
                        stack.append(ent.path)
                    elif ent.is_file(follow_symlinks=False):
                        n += 1
                        total += ent.stat(follow_symlinks=False).st_size
                except OSError:
                    return None
    return n, total


def _xcopy_sha(path: str, deadline: float):
    h = hashlib.sha256()
    try:
        with open(path, 'rb') as f:
            while True:
                if time.time() > deadline:
                    return None
                chunk = f.read(1 << 20)
                if not chunk:
                    break
                h.update(chunk)
    except OSError:
        return None
    return h.hexdigest()


def _xcopy_deep_judge(target: str, cand: str):
    """目录副本的二次内容判定：直接问 s2d_gate is-valid-backup（口径只留那一份）。

    返回 ('valid'|'invalid'|'unavailable', 输出)。判据取不到时返回 unavailable，
    调用方退回「条目数 + 字节数」判定并在放行文案里留痕（不假装做过二次判定）。
    """
    gate = globals().get('_S2D_GATE_SCRIPT', '')
    if not gate or not os.path.exists(gate):
        return 'unavailable', f's2d_gate 不存在：{gate}'
    try:
        r = subprocess.run([sys.executable, gate, "is-valid-backup", target, cand],
                           capture_output=True, text=True, timeout=_XCOPY_VERIFY_BUDGET)
    except (subprocess.TimeoutExpired, OSError) as e:
        return 'unavailable', f'is-valid-backup 调用失败：{type(e).__name__}'
    out = ((r.stdout or '') + (r.stderr or '')).strip()
    if 'S2D-VALID-BACKUP' in out:
        return 'valid', out
    if 'S2D-INVALID-BACKUP' in out:
        return 'invalid', out
    return 'unavailable', f'is-valid-backup 无判定标记 rc={r.returncode} {out[:120]}'


def _xcopy_mount_of(path: str):
    """返回 (挂载点, fstype)；查不到 → ('', '')。用于判定副本是否落在易失盘上。"""
    try:
        ap = os.path.abspath(path)
    except (TypeError, ValueError):
        return '', ''
    best_mp, best_fs = '', ''
    try:
        with open("/proc/mounts", "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except OSError:
        return '', ''
    for line in lines:
        parts = line.split()
        if len(parts) < 3:
            continue
        mp = parts[1].replace("\\040", " ").replace("\\011", "\t")
        if ap == mp or ap.startswith(mp.rstrip("/") + "/"):
            if len(mp) >= len(best_mp):
                best_mp, best_fs = mp, parts[2]
    return best_mp, best_fs


def _xcopy_volatile_note(path: str) -> str:
    """副本落在 tmpfs 系挂载点时给出「重启即失」提示（空串＝持久盘，不加噪音）。"""
    mp, fstype = _xcopy_mount_of(path)
    if fstype in _XCOPY_VOLATILE_FSTYPES:
        return (f"［副本落在 {fstype} 挂载点 {mp or '?'}：重启即失，"
                f"长期备份请落持久盘］")
    return ''


def _xcopy_roots(target: str) -> list:
    """候选副本搜索根：显式声明优先，再按 /proc/mounts 自动发现其它块设备/内存盘。"""
    roots: list = []
    seen = set()
    for tok in (os.environ.get("HERMES_DG_XCOPY_ROOTS", "") or "").split(":"):
        tok = tok.strip()
        if not tok:
            continue
        p = os.path.abspath(os.path.expanduser(tok))
        if p not in seen and os.path.isdir(p):
            seen.add(p)
            roots.append(p)
    if (os.environ.get("HERMES_DG_XCOPY_AUTOROOTS", "1") or "1").strip() == "0":
        return roots
    try:
        tdev = os.stat(target).st_dev
    except OSError:
        tdev = None
    try:
        with open("/proc/mounts", "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except OSError:
        lines = []
    for line in lines:
        parts = line.split()
        if len(parts) < 3:
            continue
        mp = parts[1].replace("\\040", " ").replace("\\011", "\t")
        if parts[2] not in _XCOPY_AUTO_FSTYPES:
            continue
        if mp.startswith(_XCOPY_AUTO_SKIP_PREFIX) and mp not in _XCOPY_SKIP_PREFIX_EXCEPTIONS:
            continue
        if tdev is not None:
            try:
                if os.stat(mp).st_dev == tdev:
                    continue
            except OSError:
                continue
        if not os.access(mp, os.R_OK):
            continue
        if mp not in seen:
            seen.add(mp)
            roots.append(mp)
    return roots


def _xcopy_declared_copies(target: str, scan_text: str) -> list:
    """从命令文本里取 cp/rsync 声明的副本落点（「本次操作内产生」的那条路）。"""
    out: list = []
    if not scan_text:
        return out
    tgt = os.path.abspath(os.path.expanduser(target))
    for seg in re.split(r"&&|\|\||;|\n|\|", scan_text):
        seg = seg.strip()
        if not seg:
            continue
        try:
            argv = shlex.split(seg, posix=True)
        except ValueError:
            continue
        if not argv or os.path.basename(argv[0]) not in ("cp", "rsync", "install"):
            continue
        pos = [a for a in argv[1:] if not a.startswith("-")]
        if not pos:
            continue
        # -t <dir> / --target-directory=<dir>：落点在选项里，不在末尾位置参数
        tdest = ""
        args = argv[1:]
        for i, a in enumerate(args):
            if a in ("-t", "--target-directory") and i + 1 < len(args):
                tdest = args[i + 1]
            elif a.startswith("--target-directory="):
                tdest = a.split("=", 1)[1]
            elif a.startswith("-t") and len(a) > 2 and not a.startswith("--"):
                tdest = a[2:]
        if tdest:
            srcs = [a for a in pos if os.path.abspath(os.path.expanduser(a)) !=
                    os.path.abspath(os.path.expanduser(tdest))]
            dest = tdest
        else:
            if len(pos) < 2:
                continue
            srcs, dest = pos[:-1], pos[-1]
        if not dest or not srcs:
            continue
        if not any(os.path.abspath(os.path.expanduser(s)) == tgt for s in srcs):
            continue
        # 源以「/」或「/.」结尾 = 拷「内容」：落点是 dest 本身，不是 dest/basename
        contents = any(s.endswith("/") or s.endswith("/.") for s in srcs)
        d = os.path.abspath(os.path.expanduser(dest))
        if contents:
            out.append(d)
        else:
            out.append(os.path.join(d, os.path.basename(tgt)) if os.path.isdir(d) else d)
    return out


def _xcopy_find_pattern(name: str) -> str:
    """转义 find -name 的 glob 元字符（审查发现 fc792ea45）。

    名字只用于找候选，但名字里带 `*`/`?`/`[` 时会被 find 当成模式，扩出一堆无关候选；
    这里按 fnmatch 语义转义成字面量。
    """
    out = []
    for ch in name:
        if ch in '*?[' or ch == '\\':
            out.append('[' + ch + ']')
        else:
            out.append(ch)
    return ''.join(out)


def _xcopy_search(target: str, roots: list, is_ok=None):
    """在各根下按 basename 找候选。返回 (候选列表, 搜索失败列表, 搜索盲区列表)。

    两趟走：先浅层（depth 2，外挂盘根下新建目录复制是常态，几十毫秒）——
    浅层没收获才走深层（depth 4）。找候选只用名字（便宜）；能不能当备份一律由
    `_xcopy_verify` 的内容比对说了算，名字不参与放行。

    is_ok(cand)->bool（2026-11-23 t_c9e9f463）：传了判定器时，「浅层找到候选」不再等于
    「搜索结束」——只有浅层候选里真有一个内容合格才停，否则继续往深扫。旧行为（传 None）
    是浅层有候选即停，后果是浅层那个同名无关目录把结论定死、深层真副本根本没被看到。

    失败 vs 盲区（2026-11-23 t_c9e9f463）：find 对个别子目录无权限（ext4 的 lost+found
    恒为 root 700）只让 rc=1，根本身扫得了 ⇒ 记「盲区」，不许升级成「判不了」；
    rc≥2 / 超时 / 起不来 才是真失败。旧实现把 rc=1 也当失败，后果是「没找到副本」被误报成
    「无法判定」，文案也就永远出不来「未找到内容一致的副本」。
    """
    name = os.path.basename(target.rstrip('/'))
    found: list = []
    failures: list = []
    blind: list = []
    if not name or name in ('.', '..') or name == '/':
        return found, failures, blind
    deadline = time.time() + _XCOPY_SEARCH_BUDGET
    for depth in (_XCOPY_SHALLOW_DEPTH, _XCOPY_MAX_DEPTH):
        if found and depth == _XCOPY_MAX_DEPTH:
            if is_ok is None or any(is_ok(c) for c in list(found)):
                break                                # 浅层已有合格候选，不再往深里扫（省时间）
        for root in roots:
            if time.time() > deadline:
                failures.append(f"{root}: 搜索总预算 {_XCOPY_SEARCH_BUDGET:.0f}s 用尽，该根未能扫完")
                return found, failures, blind
            try:
                r = subprocess.run(
                    ["find", root, "-maxdepth", str(depth), "-xdev",
                     "(", "-name", _xcopy_find_pattern(name),
                     # 2026-11-23 v15.1：改名副本（dir_copy / dir.bak / dir-20261123）也算候选。
                     # 名字只用来「找候选」，放不放行一律由 _xcopy_verify 的内容比对说了算，
                     # 所以放宽名字不会放宽判据，只是少一次「副本存在却报没副本」的误拦。
                     "-o", "-name", "*" + _xcopy_find_pattern(name) + "*", ")",
                     "-print"],
                    capture_output=True, text=True, timeout=_XCOPY_FIND_TIMEOUT)
            except subprocess.TimeoutExpired:
                failures.append(f"{root}: find 超时 {_XCOPY_FIND_TIMEOUT}s（depth={depth}），"
                                f"该根内有无副本 = 无法判定")
                continue
            except Exception as e:   # OSError/ValueError/UnicodeEncodeError… 一律记「判不了」
                failures.append(f"{root}: find 起不来（{type(e).__name__}）")
                continue
            err = (r.stderr or '').strip()
            if r.returncode not in (0, 1):
                failures.append(f"{root}: find rc={r.returncode} {err[:80]}")
                continue
            if r.returncode == 1:
                blind.append(f"{root}(depth{depth}) {err.splitlines()[0][:70] if err else 'rc=1'}")
            for line in (r.stdout or '').splitlines():
                cand = line.strip()
                if not cand:
                    continue
                try:
                    if os.path.samefile(cand, target):        # 就是目标自己（软链/挂载别名）
                        continue
                except OSError:
                    pass
                tgt_abs = os.path.abspath(os.path.expanduser(target))
                if tgt_abs.startswith(cand.rstrip('/') + '/'):
                    continue                                   # 候选是目标的祖先目录，不是副本
                if cand != tgt_abs and cand not in found:
                    found.append(cand)
    return found, failures, blind


def _xcopy_verify(target: str, cand: str, deadline: float):
    """内容级证明。返回 (status, detail)；status ∈ ok / mismatch / absent / unknown。"""
    if not os.path.exists(cand):
        return 'absent', f'副本尚未产生/不存在：{cand}'
    t_dir, c_dir = os.path.isdir(target), os.path.isdir(cand)
    t_file, c_file = os.path.isfile(target), os.path.isfile(cand)
    if t_dir and c_dir:
        try:
            pre_t = os.stat(target)
            pre_c = os.stat(cand)
        except OSError as e:
            return 'unknown', f'取目录状态失败：{type(e).__name__}'
        s1 = _xcopy_shape(target, deadline)
        s2 = _xcopy_shape(cand, deadline)
        if s1 is None or s2 is None:
            return 'unknown', f'目录条目统计未完成/超时：{cand}'
        d1 = f'{s1[0]} 个文件 / {s1[1]} 字节'
        d2 = f'{s2[0]} 个文件 / {s2[1]} 字节'
        if s1 != s2:
            return 'mismatch', f'目录条目不一致：目标 {d1} vs 副本 {d2}（{cand}）'
        st, out = _xcopy_deep_judge(target, cand)
        if st == 'invalid':
            return 'mismatch', f'目录内容二次判定不一致：{out[:200]}（目标 {d1} / 副本 {d2}；{cand}）'
        # 审查发现 f064537d8（TOCTOU）：目录根的 mtime 只反映直接子项变化 ⇒ 弱校验，
        #   但与文件分支口径一致（算完再复取状态，变了就判不了）。
        try:
            post_t = os.stat(target)
            post_c = os.stat(cand)
        except OSError as e:
            return 'unknown', f'统计完条目后重取目录状态失败：{type(e).__name__}'
        if ((post_t.st_mtime_ns, post_t.st_ino) != (pre_t.st_mtime_ns, pre_t.st_ino)
                or (post_c.st_mtime_ns, post_c.st_ino) != (pre_c.st_mtime_ns, pre_c.st_ino)):
            return 'unknown', f'条目统计期间目标/副本目录被并发改动（TOCTOU），判不了：{cand}'
        note = '' if st == 'valid' else f'［s2d_gate 二次判定不可用（{out[:60]}），仅按条目数+字节数判定］'
        return 'ok', f'目录副本一致：目标 {d1} = 副本 {d2}{note}（{cand}）'
    if t_file and c_file:
        try:
            pre_t = os.stat(target)
            pre_c = os.stat(cand)
        except OSError as e:
            return 'unknown', f'取文件状态失败：{type(e).__name__}'
        if pre_t.st_size != pre_c.st_size:
            return 'mismatch', (f'副本大小不同：目标 {pre_t.st_size} 字节 vs 副本 '
                                f'{pre_c.st_size} 字节（{cand}）')
        h1 = _xcopy_sha(target, deadline)
        h2 = _xcopy_sha(cand, deadline)
        if h1 is None or h2 is None:
            return 'unknown', f'sha256 未算完/超时，无法判定：{cand}'
        if h1 != h2:
            return 'mismatch', f'副本内容不一致：目标 sha256={h1} vs 副本 sha256={h2}（{cand}）'
        # 审查发现 f064537d8（TOCTOU）：算 sha 期间文件被并发改写 → 判不了，不许放行
        try:
            post_t = os.stat(target)
            post_c = os.stat(cand)
        except OSError as e:
            return 'unknown', f'算完 sha 后重取状态失败：{type(e).__name__}'
        if ((post_t.st_size, post_t.st_mtime_ns) != (pre_t.st_size, pre_t.st_mtime_ns)
                or (post_c.st_size, post_c.st_mtime_ns) != (pre_c.st_size, pre_c.st_mtime_ns)):
            return 'unknown', f'sha256 校验期间目标/副本被并发改动（TOCTOU），判不了：{cand}'
        return 'ok', f'副本 sha256 一致：{h1}（目标=副本，{pre_t.st_size} 字节；{cand}）'
    return 'mismatch', (f'副本类型不同：目标 {os.path.abspath(os.path.expanduser(target))} 是'
                        f'{_xcopy_kind(target)}，候选 {cand} 是{_xcopy_kind(cand)}')


def _xcopy_backup_verdict(target: str, scan_text: str = "") -> dict:
    """跨盘副本是否构成「合格备份」。

    返回 {status, detail, roots, candidates, target}：
      ok       → 内容级证明通过（detail 里带 sha / 条目数+字节数）
      mismatch → **本次命令自己声明的**副本校验不通过（真备份错了，不是缺）
      unknown  → 判不了（find 超时 / 读失败）
      missing  → 没找到内容一致的副本（缺）；同名但内容不同的只作补充说明

    候选分两级（2026-11-23 t_c9e9f463）：
      ① 声明副本：本次命令文本里 cp/rsync 的落点 —— 优先级最高，校验通过即放行；
      ② 同名搜索：只作**补充**。同名只证明名字撞了，不证明「备份对了」也不证明「备份错了」，
         所以它的不一致不进 'mismatch' 结论，只在 missing 文案里报「另有 N 个同名目录内容不同」。
         旧实现把两级候选混在一个列表里、任一 mismatch 就整体判 'mismatch'，后果是拿
         `<external-disk>/pstest/t`（历史残留、恰好同名）当副本比对，把人往「你备份错了」上误导。
    """
    info = {'status': 'missing', 'detail': '', 'roots': [], 'candidates': [],
            'target': target}
    if not target or not os.path.exists(target):
        info['status'] = 'unknown'
        info['detail'] = f'目标不存在或不可读，无法比对：{target}'
        return info
    deadline = time.time() + _XCOPY_VERIFY_BUDGET
    roots = _xcopy_roots(target)
    info['roots'] = roots
    _cache: dict = {}

    def _verify(c: str):
        if c not in _cache:
            _cache[c] = _xcopy_verify(target, c, deadline)
        return _cache[c]

    declared: list = []
    for c in _xcopy_declared_copies(target, scan_text):
        if c not in declared:
            declared.append(c)
    # 同名搜索交给判定器：浅层候选全不合格时会继续往深扫，不拿同名无关目录凑结论。
    found, failures, blind = _xcopy_search(target, roots,
                                           is_ok=lambda c: _verify(c)[0] == 'ok')
    bn = ('；搜索盲区（下列子目录无读权限、未被搜索覆盖，请自查是否有副本落在里面'
          + (f'；共 {len(blind)} 处，仅列前 2 处' if len(blind) > 2 else '')
          + '）：' + '、'.join(blind[:2])) if blind else ''
    cands = list(declared)
    for c in found:
        if c not in cands:
            cands.append(c)
    info['candidates'] = cands
    info['declared'] = declared
    mism_d, mism_f, unknown, absent = [], [], [], []
    for c in cands:
        st, detail = _verify(c)
        tag = _xcopy_volatile_note(c)
        if st == 'ok':
            info['status'] = 'ok'
            info['detail'] = detail + (('；' + tag) if tag else '')
            info['matched'] = c
            info['volatile'] = bool(tag)
            info['declared_hit'] = c in declared
            return info
        if st == 'mismatch':
            (mism_d if c in declared else mism_f).append((c, detail))
        elif st == 'unknown':
            unknown.append(detail)
        else:
            absent.append(detail)
    if mism_d:
        # 只有「命令自己声明的副本」不一致才算备份错了（'mismatch' 语义）。
        items = [d for _, d in mism_d]
        more = f'（另有 {len(items) - 3} 个声明副本同样不一致）' if len(items) > 3 else ''
        info['status'] = 'mismatch'
        info['detail'] = '；'.join(items[:3]) + more
        if mism_f or absent:
            info['detail'] += f'；另有 {len(mism_f)} 个同名条目内容不同、{len(absent)} 个同名条目不存在'
        return info
    if unknown or failures:
        info['status'] = 'unknown'
        info['detail'] = '；'.join((unknown + failures)[:3]) + bn
        return info
    root_desc = ', '.join(roots[:4]) + ('…' if len(roots) > 4 else '') if roots else '无可用搜索根'
    info['status'] = 'missing'
    if mism_f:
        # 关键：不许把「同名目录内容不同」说成「副本校验不通过」（会被读成"你备份错了"）。
        kind = '同名目录' if all(os.path.isdir(c) for c, _ in mism_f) else '同名条目'
        paths = '、'.join(c for c, _ in mism_f[:3])
        info['detail'] = (f'未找到内容一致的副本（另有 {len(mism_f)} 个{kind}内容不同：{paths}）'
                          f'；搜索根 {len(roots)} 个：{root_desc}；例：{mism_f[0][1]}') + bn
        return info
    info['detail'] = f'未找到内容一致的副本（搜索根 {len(roots)} 个：{root_desc}）'
    if absent:
        info['detail'] += '；' + absent[0]
    info['detail'] += bn
    return info


def _build_block_message(p: dict, match: re.Match, args: Any, now_str: str,
                         xcopy_info: Optional[dict] = None) -> str:
    """渲染拦截提示。

    #2 修复（CI 3.3-A 实测，2026-09-15）：旧代码把 `{path}` 取自 `args['path']` —— 但
    **terminal 类规则（RM-001 / SQL-* / IDX-* / MV-001 / TRUNC-001）的 args 只有 `command`**，
    没有 `path` ⇒ 提示渲染成 `cp <?> <?>.bak.…`，用户拿不到可执行的补救指引（实测：`rm -r`
    被拦时输出 `? 无最近备份。先执行：cp <?> <?>.bak.20260915_2013`）。
    正解：**优先用该规则自己的捕获组提取**（与上面的 FS 检查同一套 `_extract_target_path`），
    再退回 `args['path']`（write_file 类规则）。
    """
    guide = p['guide']
    guide = guide.replace('{date}', now_str)
    extracted = _extract_target_path(p, match, args) if p.get('extract_path') is not None else None
    if extracted:
        pval = extracted
    elif isinstance(args, dict) and args.get('path'):
        pval = str(args['path'])
    else:
        pval = '<?>'
    guide = guide.replace('{path}', pval)
    if _FS_CHECK_OFF:
        guide = guide.replace('{filename}', '<unknown>')
    else:
        guide = guide.replace('{filename}', Path(pval).name if pval != '<?>' else '?')
    # v15（2026-11-22 / t_d2936be5）：把「跨盘副本」判定的结果单独讲清楚——
    #   校验不一致（错） / 判不了 / 没找到（缺）三种文案必须分开，不许合并。
    if xcopy_info:
        st = xcopy_info.get('status')
        detail = str(xcopy_info.get('detail', ''))[:600]
        if st in ('mismatch', 'unknown'):
            # 首行是 patterns.yaml 模板里的「无最近备份」——本判据下这句话会自相矛盾
            # （下文明明找到了副本，只是不合格）。只改渲染后的措辞，不动规则表本体。
            guide = guide.replace('无最近备份', '没有合格的近期备份或跨盘副本（下文给校验结果）', 1)
        if st == 'mismatch':
            guide += ("\n\n⚠️ 跨盘副本**校验不通过**（这不是「没有备份」，是这份副本不能当备份用）：\n  "
                      + detail
                      + "\n  ⇒ 放行要求：文件 sha256 逐字节一致；目录条目数与总字节数一致。"
                        "请重新完整复制（cp -a / rsync -a）后再删。")
        elif st == 'unknown':
            guide += ("\n\n⚠️ 跨盘副本**无法判定**（既不是「没有」，也不是「不一致」）：\n  " + detail
                      + "\n  ⇒ 请手工确认副本后重试，或先把副本落到可读位置。")
        elif st == 'missing':
            guide += ("\n\n（已按跨盘副本判据搜索过：文件比 sha256、目录比条目数+字节数）\n  " + detail)
    return f"🚫 破坏性操作门禁 · {p['desc']}\n\n{guide}"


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

# —— BATCH-* 只读豁免（2026-12-03 修 [14]-3）——
# 只回答一个问题：这条命令 + 它调用的脚本，有没有**任何写入特征**？
# 没有，且能证明「全是只读动作」⇒ 豁免 checkpoint；否则一律照旧要求（fail-closed）。
_BATCH_WRITE_MARKERS = (
    "rm ", "mv ", "cp ", "install ", "tee ", "dd if=", "dd of=", "truncate",
    "chmod ", "chown ", "mkdir ", "touch ", "ln -", "sed -i", "perl -pi",
    "git add", "git commit", "git push", "git reset", "git checkout", "git clean",
    "os.remove", "os.unlink", "os.rename", "shutil.rmtree", "write_text", "write_bytes",
    ".write(", "systemctl ", "pkill ", "kill -", "apt-get", "apt ", "pip install",
    "npm i", "curl -o", "curl -O", "wget -O", "chattr", "mount ", "umount ",
)
# open() 只读写法很常见（with open(p, encoding=...) as fh），不能一刀切当写特征。
# 只认显式写模式：open(..., 'w'/'a'/'wb'/'ab'/'w+'/'a+')。
_BATCH_OPEN_WRITE_RE = re.compile(r"open\s*\([^)]*?,\s*['\"](?:w|a|wb|ab|w\+|a\+)")
_BATCH_READONLY_HEADS = (
    "grep", "rg", "sed", "awk", "ls", "stat", "wc", "head", "tail", "cat", "file",
    "find", "readlink", "sha256sum", "md5sum", "diff", "jq", "echo", "printf", "date",
    "du", "df", "ps", "sort", "uniq", "cut", "tr", "atq", "at -c", "tree", "column",
    "cd", "true", "wc ", "sqlite3",
)
_BATCH_SQL_WRITE_RE = re.compile(
    r"\b(insert|update|delete|drop|alter|create|attach|detach|vacuum|replace|reindex)\b",
    re.I)
_BATCH_REDIR_RE = re.compile(r"(?<![0-9&=\-])>(?![&=])|>>")


def _batch_has_write_marker(text: str, *, is_body: bool = False) -> bool:
    if not text:
        return False
    flat = " " + text.replace("\n", " ; ") + " "
    # 重定向只在命令行层面算写特征；脚本体里的 > 多为比较/箭头（-> / =>），
    # 脚本的落盘一律走 open()/write()，由下面的标记负责。
    if not is_body and _BATCH_REDIR_RE.search(flat):
        return True
    if _BATCH_OPEN_WRITE_RE.search(flat):
        return True
    for mk in _BATCH_WRITE_MARKERS:
        if mk in flat:
            return True
    if "sqlite3" in flat and _BATCH_SQL_WRITE_RE.search(flat):
        return True
    return False


def _resolve_rel_body(cmd: str, rel: str):
    """相对路径脚本的正文解析：只认同一条命令里的 `cd <dir> &&`，不猜 cwd。

    实测（2026-12-03 重启后）：`cd ~/.hermes && python3 scripts/gate_report.py` 仍被误拦——
    网关进程的 cwd 不是用户 shell 的 cwd，_script_body_text 按相对路径读不到正文，
    于是"拿不到证据"照旧拦。这里补一条确定性解析：cd 的目标 + 相对路径。
    绝对路径却没读到正文 ⇒ 返回 None（读不到就是读不到，不豁免）。
    """
    if os.path.isabs(rel):
        return None
    m = re.match(r"^\s*cd\s+(\S+)\s*&&\s*", cmd)
    if not m:
        return None
    cand = os.path.join(os.path.expanduser(m.group(1).strip("'\"")), rel)
    try:
        if not os.path.isfile(cand):
            return None
        with open(cand, encoding="utf-8", errors="replace") as fh:
            return fh.read(2_000_000)
    except OSError:
        return None


def _batch_is_readonly(cmd: str, body: str | None = None) -> bool:
    """True = 有正面证据证明这条命令/脚本是只读的（可免 checkpoint）。

    证据两条任一即可，前提是命令与正文都没有写入特征：
      ① 每个命令段都以只读程序开头（grep/ls/cat/sqlite3 SELECT…/git log…/cd…）；
      ② 只调用了一个 .py/.sh，且读到了它的正文、正文里没有任何写入特征。
    拿不到正文、或命令里有任何一条不确定的写特征 ⇒ False（照旧要求 checkpoint）。
    """
    text = (cmd or "").strip()
    if not text:
        return False
    if _batch_has_write_marker(text):
        return False
    if body is not None and _batch_has_write_marker(body, is_body=True):
        return False

    segs = [s.strip() for s in re.split(r"&&|\|\||[;|\n]", text) if s.strip()]
    if segs:
        all_ro = True
        for seg in segs:
            s = re.sub(r"^(?:sudo|command|env|timeout\s+\S+|nice(?:\s+-\S+)?)\s+", "", seg).strip()
            if not (s.startswith(_BATCH_READONLY_HEADS)
                    or s.startswith(("git log", "git diff", "git show", "git status"))):
                all_ro = False
                break
        if all_ro:
            return True

    m = re.match(
        r"^(?:cd\s+\S+\s*&&\s*)?(?:python3?|bash|sh)\s+([^\s|;&<>]*\.(?:py|sh))(?:\s|$)",
        text)
    if m:
        b = body
        if b is None or not b.strip():
            # 空串也是"没拿到证据"：网关按相对路径解析失败时给的就是空串（实测 2026-12-03）。
            b = _resolve_rel_body(text, m.group(1))
        if b is not None and b.strip() and not _batch_has_write_marker(b, is_body=True):
            return True
    return False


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
    r"(llm\.corp\.internal|custom:hn-(ds|model-alt|audit-model)|127\.0\.0\.1:8081|"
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
