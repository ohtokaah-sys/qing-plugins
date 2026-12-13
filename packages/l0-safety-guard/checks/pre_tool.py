"""checks.pre_tool — pre_tool 判据步骤：§1 主机 / NAS / 凭据 / §2 / §2C / §13 / §14（S4 切片）。

源：__init__.py L1126-1514（蓝图标 S4；下文逐字节）。
依赖方向：paths.* → checks.gate → checks.pre_tool；本模块不 import 根（无环）。
2026-12-13 F2：判据块已下沉到 checks/pre_tool_verdicts.py（纯搬家），本模块只留出口与解析工具。
例外：_CMD_PREFIXES（原 L1338-1340）已于 S2 前移到 paths/rules.py（nas.py 先引用），本片不重复搬。
"""

import ast
import os
import re

from .host_imports import load_host_module
from ..paths.nas import (
    NETWORK_TOOLS,
    _kick_auto_connect_vpn,
)
from ..paths.rules import (
    _CMD_PREFIXES,
    logger,
)
from .gate import _nas_gate_check
from .pre_tool_verdicts import (
    _audit_unavailable_verdict,
    _code_guard_verdict,
    _code_tool_verdict,
    _move_path_verdict,
    _move_tool_verdict,
    _terminal_tool_verdict,
    _write_filename_violation,
    _write_tool_verdict,
)

def _pre_tool_call_inner(tool_name: str, args: dict, **kwargs) -> dict:
    """pre_tool_call 钩子入口（判据本体；mode 折算在 _pre_tool_call 出口）

    2026-12-13 F2：各判据块原样下沉为 _*_verdict 助手（纯搬家：判据/文案/顺序不变）：
    NAS 闸门 → 审计不可用 → VPN → 写文件 → move → terminal → execute_code。
    前向引用（S5/S7 未落地的名字）改在各自助手内延迟解析，语义不变。
    """
    # ── NAS 闸门护栏（2026-09-25，置最前——对所有工具生效）──
    try:
        gate_hit = _nas_gate_check(tool_name, args)
        if gate_hit:
            return gate_hit
    except Exception as e:               # 护栏自身故障不得影响主链
    # reason: 仅记录日志，不改变后续流程（旁路降级）
        logger.warning("l0-safety-guard: nas_gate 检查异常（放行）: %s", e)
    verdict = _audit_unavailable_verdict(tool_name, args)
    if verdict:
        return verdict
    # ── VPN 按需连接（异步触发；钩子只做决策，绝不等连接完成）──
    # 原实现在这里同步跑 _auto_connect_vpn()（实测冷启动约 4.9-6.7s）；
    # 并发会话排队后超过框架 30s 钩子超时，会被熔断成「所有工具调用直接报错」。
    if tool_name in NETWORK_TOOLS:
        _kick_auto_connect_vpn()
    verdict = _write_tool_verdict(tool_name, args)
    if verdict:
        return verdict
    verdict = _move_tool_verdict(tool_name, args)
    if verdict:
        return verdict
    verdict = _terminal_tool_verdict(tool_name, args)
    if verdict:
        return verdict
    verdict = _code_tool_verdict(tool_name, args)
    if verdict:
        return verdict
    return None


# ── §1 命令解析常量（2026-10-21 审查修）──
_SHELL_SEPS = {"&&", "||", ";", "|", "&", "(", ")", "{", "}", "!"}
_NET_COMMANDS = {"ssh", "scp", "sftp", "rsync", "ping", "nc", "telnet", "curl", "wget"}
_REMOTE_LOGIN_COMMANDS = {"ssh", "scp", "sftp", "rsync"}
_DNS_COMMANDS = {"dig", "nslookup", "host", "delv", "kdig", "drill"}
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
            return load_host_module("gate_lib", "~/.hermes/scripts")  # 2026-12-13：不改 sys.path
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
    # reason: 仅记录日志，不改变后续流程（旁路降级）
        logger.warning("l0-safety-guard: apply_mode 失败（fail-secure）：%s", exc)
        verdict, should_block = "block", True
    try:
        gl.append_dec(GATE_NAME, rule_id=rule, verdict=verdict, hook="pre_tool_call",
                      tool=tool, reason_code=rule, target="")
    except Exception as exc:  # noqa: BLE001
    # reason: 仅记录日志，不改变后续流程（旁路降级）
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
