"""checks.pre_tool — pre_tool 判据步骤：§1 主机 / NAS / 凭据 / §2 / §2C / §13 / §14（S4 切片）。

源：__init__.py L1126-1514（蓝图标 S4；下文逐字节）。
依赖方向：paths.* → checks.gate → checks.pre_tool；本模块不 import 根（无环）。
前向引用：_AUDIT_UNAVAILABLE / _WRITE_LEAF_PATH_KEY / _is_high_risk_call / _write_payload_text（S7）、
  _check_terminal_targets / _code_argv_targets（S5）落地前，在 _pre_tool_call_inner 内延迟解析——
  仅此 1 处 5 行偏差，逻辑零改动。
例外：_CMD_PREFIXES（原 L1338-1340）已于 S2 前移到 paths/rules.py（nas.py 先引用），本片不重复搬。
"""

import ast
import os
import re
import shlex
import sys

from ..paths.nas import (
    NETWORK_TOOLS,
    _check_api_key_in_content,
    _kick_auto_connect_vpn,
    _nas_write_in_code,
    _nas_write_in_shell,
    _squash_identifiers,
)
from ..paths.rules import (
    CODE_TOOLS,
    CONTROL_CHARS,
    EMOJI_RE,
    GEM12_IP,
    LEADING_HYPHEN,
    MOVE_TOOLS,
    NOTEBOOK_ALLOWED,
    NOTEBOOK_ALLOW_SENTINEL,
    NOTEBOOK_HOSTS,
    TERMINAL_TOOLS,
    TRAILING_SPACE_DOT,
    WIN_RESERVED,
    WRITE_TOOLS,
    _CMD_PREFIXES,
    _NAS,
    _SENTINEL_GUARD_MSG,
    _is_backup_path,
    _is_nas_path,
    _norm_path,
    _notebook_channel_open,
    logger,
)
from .gate import _nas_gate_check


def _pre_tool_call_inner(tool_name: str, args: dict, **kwargs) -> dict:
    """pre_tool_call 钩子入口（判据本体；mode 折算在 _pre_tool_call 出口）"""
    from .. import _AUDIT_UNAVAILABLE, _WRITE_LEAF_PATH_KEY, _is_high_risk_call, _write_payload_text, _check_terminal_targets, _code_argv_targets  # 前向引用：调用时解析（S5/S7 落地后改为模块头 import）
    # ── NAS 闸门护栏（2026-09-25，置最前——对所有工具生效）──
    try:
        gate_hit = _nas_gate_check(tool_name, args)
        if gate_hit:
            return gate_hit
    except Exception as e:               # 护栏自身故障不得影响主链
    # reason: 仅记录日志，不改变后续流程（旁路降级）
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


