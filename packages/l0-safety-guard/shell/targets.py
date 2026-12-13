"""l0-safety-guard.shell.targets — 终端/代码里的远端目标解析（argv/SSH/代理/rsync）（S5 切片）。

源：__init__.py L1515-1822（2950 行原版；本文件头部之外为逐字节原文，未 reformat）。
依赖方向：paths.rules / checks.pre_tool → 本模块；本模块不 import 根。
  已知偏差（蓝图 §3 预设 rules → shell → state → …）：_check_terminal_targets /
  _code_argv_targets 复用 checks.pre_tool 的解析助手；而 pre_tool 又在
  _pre_tool_call_inner 函数内延迟 import 本模块的 _check_terminal_targets /
  _code_argv_targets（经根 re-export）。import 期无环（pre_tool 模块级不 import 本模块）。
  蓝图区间尾部原 L1824-1863（SCAN_TIMEOUT…DOMAIN_DESCRIPTIONS，审计序言）属 S6 审计
  模块职责，本片不搬，仍留根。
"""

import ast
import os
import re
import shlex

from ..checks.pre_tool import (
    _CONFIRM_CODE_RE,
    _DATA_COMMANDS,
    _DNS_COMMANDS,
    _IPV4_RE,
    _NET_COMMANDS,
    _REMOTE_LOGIN_COMMANDS,
    _argv_from_node,
    _cmd_index,
    _is_argv_exec_call,
    _spec_host,
    _split_segments,
)
from ..paths.rules import (
    GEM12_HOST,
    GEM12_IP,
    NOTEBOOK_ALLOWED,
    NOTEBOOK_HOSTS,
    SSH_ALLOW_HOSTS_FILE,
    _host_allowed,
    _notebook_channel_open,
    logger,
)

def _code_argv_targets(code: str) -> list:
    """execute_code 里以列表 argv 传的远程命令 ⇒ 返回不允许的目标列表（空=放行）。"""
    tree = _parse_code_tree(code)
    if tree is None:
        return []
    one_hop = _one_hop_argv(tree)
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
            violation = _code_spec_violation(cmd, spec)
            if violation:
                forbidden.append(violation)
    return forbidden


def _parse_code_tree(code):
    """AST 解析；失败记警告并返回 None（交 shlex 文本通道，刻意不在 except 里返回空）。"""
    try:
        return ast.parse(code)
    except (SyntaxError, ValueError) as _e:
        # 解析失败：AST 通道覆盖不了这段代码，交给 shlex 文本通道（_check_terminal_targets
        #   仍会跑）。这里刻意不在 except 里 return —— 避免「异常 ⇒ 直接放行」的形状。
        logger.warning("l0-safety-guard: execute_code AST 解析失败(%s)，列表 argv 通道本轮无结论", _e)
        return None


def _one_hop_argv(tree):
    """单跳变量赋值 → argv 列表映射（`cmd = ["ss" "h", ...]` 后 `run(cmd)`）。"""
    one_hop = {}
    for node in ast.walk(tree):
        if (isinstance(node, ast.Assign) and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)):
            argv = _argv_from_node(node.value)
            if argv:
                one_hop[node.targets[0].id] = argv
    return one_hop


def _code_spec_violation(cmd, spec):
    """代码通道：单个远程端点判定（文案与拆分前逐字一致）。"""
    host = _spec_host(spec)
    if not host:
        # 2026-11-23（DB-2214 A2）：解析不出主机的远程端点 ≠ 无需检查。
        #   ssh/scp/sftp/rsync 的目标必须可解析；畸形形态一律拦（fail-closed）。
        if cmd in _REMOTE_LOGIN_COMMANDS:
            return f"{spec}（目标主机无法解析）"
        return None
    if host in NOTEBOOK_HOSTS:
        # 2026-11-23（DB-2214 B2）：与 terminal 侧同判据（常量或哨兵），
        #   不再只看 NOTEBOOK_ALLOWED —— 否则「哨兵人工放行」在代码通道失效。
        if not (NOTEBOOK_ALLOWED or _notebook_channel_open()):
            return f"{spec}（笔记本）"
        return None
    if _IPV4_RE.match(host):
        # 2026-10-27：与 terminal 侧同口径 —— 清单内的 IPv4 放行
        if host != GEM12_IP and not _host_allowed(host):
            return f"{spec}（非 host-a IP 且不在允许清单）"
        return None
    if cmd in _REMOTE_LOGIN_COMMANDS and not _host_allowed(host):
        return f"{spec}（非 host-a 主机且不在允许清单）"
    return None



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
        opt, val, i = _ssh_opt_consume(args, i)
        if opt is None:
            continue
        out.extend(_ssh_opt_hosts(opt, val))
    return out


def _ssh_opt_consume(args, i):
    """读第 i 个参数 → (选项, 取值, 下一位置)；非取值选项返回 (None, "", 下一位置)。"""
    a = args[i]
    if not a.startswith("-") or a == "-":
        return None, "", i + 1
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
        return None, "", i
    return opt, val, i


def _ssh_opt_hosts(opt, val):
    """选项取值里的真实链路目标（-J 多跳 / -W / -o ProxyJump|ProxyCommand|Hostname）。"""
    out = []
    if opt in _SSH_HOST_VALUED_OPTS:
        if opt == "-J":                                 # 逗号分隔的多跳列表
            out.extend(j.strip() for j in (val or "").split(",")
                       if j.strip() and j.strip().lower() != "none")
        elif _hostish(val):
            out.append(val.strip().strip(chr(34) + chr(39)))
        return out
    if opt in ("-o", "--option"):
        key, _, oval = (val or "").partition("=")
        key = key.strip().lower()
        if key == "proxyjump":
            out.extend(j.strip() for j in oval.split(",")
                       if j.strip() and j.strip().lower() != "none")
        elif key == "proxycommand":
            out.extend(_proxy_targets(oval))
        elif key == "hostname" and _hostish(oval):
            out.append(oval.strip().strip(chr(34) + chr(39)))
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
        specs.extend(_ssh_positional_targets(args))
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


def _ssh_positional_targets(args):
    """ssh 的首个位置参数是目标；其后是远端命令，不再当主机（遇第一个目标即停）。"""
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
        return [a]
    return []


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
    _first_cmd = _first_command(segs)
    if _first_cmd in _DNS_COMMANDS and not _any_net_command(segs):
        return []                     # always list, never None

    _specs_seen = set()
    for _seg in segs:
        _ci = _cmd_index(_seg)
        _cmd = os.path.basename(_seg[_ci]) if _ci is not None else ""
        _args = _seg[_ci + 1:] if _ci is not None else _seg

        if _cmd in _NET_COMMANDS:
            for _spec in _remote_specs(_cmd, _args):
                _specs_seen.add(_spec)
                violation = _remote_spec_violation(_cmd, _spec, _nb_open)
                if violation:
                    forbidden_targets.append(violation)

        if _cmd in _DATA_COMMANDS:
            continue                  # 数据参数里的 IP 不是连接目标

        forbidden_targets.extend(_token_host_violations(_args, _nb_open, _specs_seen))

    return _dedupe(forbidden_targets)  # always list, never None


def _first_command(segs):
    """首个能识别出命令位的分段命令名（找不到 → None）。"""
    for _seg in segs:
        _ci = _cmd_index(_seg)
        if _ci is not None:
            return os.path.basename(_seg[_ci])
    return None


def _any_net_command(segs):
    """命令是否出现在 _NET_COMMANDS 里（DNS 豁免只在无网络命令时生效）。"""
    for _seg in segs:
        _ci = _cmd_index(_seg)
        if _ci is not None and os.path.basename(_seg[_ci]) in _NET_COMMANDS:
            return True
    return False


def _remote_spec_violation(cmd, spec, nb_open):
    """terminal 通道：单个远程端点判定（文案与拆分前逐字一致）。"""
    host = _spec_host(spec)
    if not host:
        # 2026-11-23（DB-2214 A2）：远程登录命令的目标必须可解析，畸形即拦；
        #   抓取类（ping/curl/wget/nc）保持原「跳过」语义。
        if cmd in _REMOTE_LOGIN_COMMANDS:
            return f"{spec}（目标主机无法解析）"
        return None
    if host in NOTEBOOK_HOSTS:
        if not nb_open:
            return f"{spec}（笔记本）"
        return None
    if _IPV4_RE.match(host):
        # 2026-10-27：允许清单对 IPv4 也要生效——原来只认 <HOST>，
        # `ssh <user>@<LAN_HOST>` 被「非 <HOST> IP」拦死，清单形同虚设。
        # 语义不变：清单之外的 IPv4 一律拦。
        if host != GEM12_IP and not _host_allowed(host):
            return f"{spec}（非 host-a IP 且不在允许清单）"
        return None
    if cmd in _REMOTE_LOGIN_COMMANDS and not _host_allowed(host):
        return f"{spec}（非 host-a 主机且不在允许清单 {SSH_ALLOW_HOSTS_FILE}）"
    return None


def _token_host_violations(_args, _nb_open, _specs_seen):
    """位置参数里的笔记本标识 / 裸 IP 判定（已当远程端点算过的不重复判）。"""
    out = []
    for token in _args:
        if token.startswith("@") or token in _specs_seen:
            continue
        if _nb_open and token in NOTEBOOK_HOSTS:
            continue
        if token in NOTEBOOK_HOSTS:
            out.append(f"{token}（笔记本——已永久退役）")
        elif token not in (GEM12_IP, GEM12_HOST, "localhost", "127.0.0.1") \
                and _IPV4_RE.match(token) and not _host_allowed(token):
            # 2026-10-27：同上——裸 IP 扫描也要认清单（否则 `ping <LAN_HOST>` 仍被拦）
            out.append(f"{token}（非 host-a IP 且不在允许清单）")
    return out


def _dedupe(items):
    """保序去重（原实现保留首见顺序）。"""
    _seen, _out = set(), []
    for f in items:
        if f not in _seen:
            _seen.add(f)
            _out.append(f)
    return _out
