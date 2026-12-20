"""交接全权 + 软确认握手（令牌判定/放行留痕/统一软通道；自 __init__.py 逐字节搬移）。"""
import json
import os
import re
import time
from datetime import datetime
from typing import Optional

from ..rules.patterns import _hermes_root, _pending_override, logger
from . import approval_bridge
from .backup import _cmd_hash
from .override import _gen_override_code, _log_override, _verify_override

# ---- 以下为自 __init__.py 逐字节搬移的原文（不含任何改写）----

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


def _reusable_override_code(cmd_text: str) -> str:
    """10 分钟内为**同一条命令**发过的确认码（复用它：重发同一条命令不换码，人抄一半不会撞空）。"""
    _h = _cmd_hash(cmd_text)
    for _c, _rec in _pending_override.items():
        if _rec['cmd_hash'] == _h and time.time() < _rec['expires_at']:
            return _c
    return ''


def _soft_confirm_gate(desc: str, cmd_text: str, confirm_match: Optional[re.Match], pid: str = '') -> tuple[str, str]:
    """软标记统一通道（v7 2026-09-12 抽取）：无码 → block + 随机码；有码且校验通过 → ('pass','')。"""
    _who = pid or 'soft-confirm'
    # 2026-10-31 口径：全权授权期间不用人参与 ⇒ armed 令牌覆盖**全部**软确认规则。
    # （原先只放 GW-002：范围小、留痕够；现在按明确授权扩到全部，放行必留痕。）
    if not confirm_match and _handoff_full_authority():
        if _log_handoff_restart(desc, cmd_text, _who):
            logger.warning("destructive-gate: %s 由全权令牌放行（已留痕）: %s", _who, desc)
            return 'pass', ''
        return 'block', (f"⏸ 破坏性操作待确认 · {desc}\n\n全权令牌已 armed，但**放行留痕写不进去**"
                         f"（{_HANDOFF_EXC}）⇒ 按未授权处理。\n"
                         f"两条出口：① 修好 state 目录权限/空间后重试；"
                         f"② 先跑 `python3 {os.path.join(_hermes_root(), 'scripts', 'full_handoff.py')} close` 关令（此路不写留痕，可解除自锁）。")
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
    # ⑥ hermes-agent#171163：能拿到真人工批准时走宿主原生审批，不再自抛确认码。
    #   确认码回给的是**同一个模型**，它自己就能抄回去 —— 那不算人工确认（上游原话）。
    #   无人可答（cron / 单查询 / 无人值守）时**不升级**：宿主对那些上下文里的插件升级
    #   一律硬 deny 且不可配置，升级等于把脱手工作打死 ⇒ 退回确认码，并在文案里写明性质。
    can_escalate, _why = approval_bridge.should_escalate()
    if can_escalate:
        logger.info("destructive-gate: %s 升级到宿主原生审批（%s）", _who, _why)
        return 'escalate', (f"⏸ 破坏性操作待确认 · {desc}\n\n"
                           f"已交给宿主的人工审批通道（原生审批 · {_why}）—— 批准后本命令才会执行。\n"
                           f"命令预览：{cmd_text[:120]}")
    logger.debug("destructive-gate: %s 走二次确认码（%s）", _who, _why)
    code = _reusable_override_code(cmd_text) or _gen_override_code(cmd_text)
    return 'block', (f"⏸ 破坏性操作待确认 · {desc}\n\n"
                     f"已生成**二次确认码**：**{code}**（10 分钟内有效）\n"
                     f"⚠️ 这不是人工确认：码是回给工具看的，模型自己就能抄回去 —— 它只防误触/手滑。\n"
                     f"   真把关在别处：全权令牌（`full_handoff.py`）与宿主原生审批通道"
                     f"（本轮未启用；具体原因只记日志，不写进面向用户的文案 —— 文案必须与机器环境无关）。\n\n"
                     f"怎么用（重要）：把 `@confirm:{code}` 写进【命令文本本身】，再原样重发这条命令。\n"
                     f"  · 不要单独发一条聊天消息 —— 本门禁只扫描工具参数，聊天消息不会进入扫描。\n"
                     f"  · 码放命令末尾或任何注释里都行（空白差异已归一化，位置不影响校验）。\n\n"
                     f"命令预览：{cmd_text[:80]}")
