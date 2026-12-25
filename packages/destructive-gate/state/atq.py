"""at 队列补偿 / 重启用意（自 __init__.py 按符号名无损搬移）。"""
import json
import os
import re
import subprocess
from typing import Any, Optional

from ..rules.patterns import logger
from ..shell.bodies import (
    _SCRIPT_BODY_MAX_BYTES,
    _extract_write_targets,
    _script_body_text,
)
from ..shell.targets import _is_write_tool
from ..shell.tokens import _strip_comment_lines, _strip_doc_mentions

# ---- 以下为自 __init__.py 逐字节搬移的原文（不含任何改写）----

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


def _flag_removal_only(scan_text: str) -> bool:
    """P2 #5（2026-12-24）：只有「删 flag」且**无写 flag 信号**才算豁免。
    原实现 any(remove) 即豁免：正文同时含 rm …restart-flag 与 touch restart-flag 时被当纯删除放过。"""
    return _flag_removal(scan_text) and not any(rx.search(scan_text) for rx in _FLAG_TEXT_RES)


def _flag_write_hit(scan_text: str) -> bool:
    return any(rx.search(scan_text) for rx in _FLAG_TEXT_RES)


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
    # reason: 仅记录日志，不改变后续流程（旁路降级）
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
    hit = _flag_write_hit(body)
    if hit:
        # 上游评审 #171163 第 5 条：取消要**等删除真的成功**再报。原先丢掉 _atrm_job 的返回值，
        #   168 行无条件返回「已撤销」⇒ atrm 失败（作业仍在队列，稍后照样重启）也报成功 = 假信号。
        _cancelled = _atrm_job(job_id)
        if _cancelled:
            return True, f"正文含 restart-flag 写入 ⇒ 已 atrm 撤销作业 {job_id}"
        logger.warning("destructive-gate: atrm 撤销失败 job=%s ⇒ 作业仍在队列，必须人工处置", job_id)
        return True, (f"正文含 restart-flag 写入，且 **atrm 撤销失败**（作业 {job_id} 仍在队列，"
                      f"到点会真的重启）—— 请人工 `atrm {job_id}` 或直接停掉重启链路后重试")
    return False, "正文干净"


def _restart_intent(tool_name: str, args: Any, scan_text: str) -> Optional[str]:
    """v7: 重启 flag 写意图——命中返回描述，否则 None。只认写、不认读。"""
    if tool_name in ('write_file', 'patch'):
        p = args.get('path', '') if isinstance(args, dict) else ''
        if isinstance(p, str) and p.rstrip('/').endswith(_FLAG_TOKEN):
            return '重启 hermes 网关（restart-flag 写入 · write_file/patch）'
        return None
    if not _is_write_tool(tool_name):
        return None
    _hit = _restart_write_target_hit(scan_text, args)
    if _hit:
        return _hit
    for rex in _FLAG_TEXT_RES:
        if rex.search(scan_text):
            return '重启 hermes 网关（restart-flag 写入 · 意图检测）'
    return _restart_body_hit(scan_text)


def _restart_write_target_hit(scan_text: str, args: Any):
    """写目标解析器给出的路径落在 flag 上 → 意图文案；解析器内部异常按有意图处理。"""

    try:
        for wp in _extract_write_targets(args):
            if str(wp).rstrip('/').endswith(_FLAG_TOKEN):
                if not _flag_removal_only(scan_text):
                    return '重启 hermes 网关（restart-flag 写入 · 写目标解析）'
    except Exception as e:  # noqa: BLE001
    # reason: 沿用 2026-11-12 D9 结论：解析器内部异常不再静默 pass，改为降级文案，规则仍触发
        # 2026-11-12（t_7a2279ef / D9）：原来静默 pass ⇒ 写目标解析器内部异常时本规则
        # **静默失效**（flag 写入既不拦也不留痕，日志里一个字都没有；探针注入异常即可让
        # restart-flag 写入直接过闸）。改为出声 + fail-closed：判不出来就当有意图，走软确认
        # 通道交人确认——多问一次的代价远小于静默放行。
        logger.error("destructive-gate: restart-flag 写目标解析异常（%s: %s）⇒ 按有意图处理（fail-closed）",
                     type(e).__name__, e, exc_info=True)
        return '重启 hermes 网关（restart-flag 写入 · 写目标解析异常，按有意图处理）'
    return None


def _restart_body_hit(scan_text: str):
    """脚本正文补扫：flag 字面量不在命令行里时（存盘再执行）仍要过确认点。"""

    # 2026-10-31 补漏：`bash x.sh` / `at -f x.sh` 把写入藏进脚本正文时，
    # scan_text 里没有 flag 字面量 ⇒ 旧实现直接放行（"存盘再执行"绕过确认点）。
    # 现补扫命令显式引用的脚本正文；命中同样走软标记通道要码。
    _bodies = _extra_script_bodies(scan_text)
    if _bodies:
        for rex in _FLAG_TEXT_RES:
            if rex.search(_bodies):
                return '重启 hermes 网关（restart-flag 写入 · 脚本正文）'
        if not _flag_removal_only(_bodies):
            _hit = _restart_script_write_target(_bodies)
            if _hit:
                return _hit
    return None


def _restart_script_write_target(_bodies: str):
    """脚本正文的写目标里是否出现 flag（解析失败只留痕，不阻断本规则其余通道）。"""

    try:
        for wp in _extract_write_targets({'command': _bodies}):
            if str(wp).rstrip('/').endswith(_FLAG_TOKEN):
                return '重启 hermes 网关（restart-flag 写入 · 脚本正文写目标）'
    except Exception:  # noqa: BLE001
    # reason: 仅记录日志，不改变后续流程（旁路降级）
        logger.warning("destructive-gate: GW-002 脚本正文写目标解析失败", exc_info=True)
    return None


