"""
intent-drift-guard — 意图漂移检测插件（CI #6，T72）

pre_llm_call hook — 检测用户新指令与刚完成任务冲突（意图切换），注入确认提醒。
不自动阻断——模型判断 + 用户最终决定。

来源：微软论文 LLMs Get Lost in Evolving User Intent（Switch 任务切换最致命）
设计：CI #6 04-design-final-6.md v4（三轮审计：内部 deleg_726cd11d + 外部双模型全吸收）

关键设计（审计驱动）：
- 三闸门：系统伪消息过滤 + 任务状态门控 + 短语正则/排除表（误报 25.6%→1.3% 实测）
- 锚点：tool 路径 → tool 头 → assistant 文本（tool 优先，防锚点错误）
- 网关安全：框架自带 callback try/except + 本插件顶层 try 双保险
- 命中日志：intent_drift_log.jsonl（运行痕迹，非效果度量——无 ground truth）
"""

import logging
import os
import re
import time
import json

from .host_imports import load_host_module

from ._drift_steps import (
    _guard_user_message,
    _log_drift_hit,
    _phrase_hit,
    _write_probe,
)

logger = logging.getLogger(__name__)

DRIFT_PHRASES = [
    r"换个|换一个|改成|改回|不要了|不做了|别做了|停下来|重新来|重来|算了|先不|不做|不搞|放弃|暂停|先放|别管|作废|推翻|推倒|先跳过",
    r"换一个思路|换个思路|换个话题|不聊这个",
]
EXCLUDE = [
    "修改", "改进", "改善", "改正", "更改", "切换", "交换", "替换", "更换",
    "要不要", "做不做", "下一个", "下一步", "下一章", "重新生成", "重新跑", "重试",
    "改成",  # 同任务调整（改成B版本≠切换）
]
STATE_DIR = os.path.expanduser("~/.hermes/state")


def register(ctx):
    ctx.register_hook("pre_llm_call", _detect_drift)
    # C7a 授权账本挂载：只写账本，不返回任何内容（不改注入、不否决动作）
    ctx.register_hook("pre_llm_call", _authz_ledger)
    logger.info("intent-drift-guard: registered")


_AUTHZ_CACHE: dict = {"mod": None, "mtime": None}


def _load_authz_module(gr_dir: str):
    """按文件 mtime 热加载 authz_classify。

    网关进程在启动时就把模块装进 sys.modules；改 .py 后不重载 = 生产写的是旧代码
    （2026-11-26 复核 D5 的痛点：活体行缺 platform/enabled，看着像"不是当前源码路径"）。
    这里每次调用 stat 一次 mtime，变了就按文件重新加载；没变直接复用。
    """
    path = os.path.join(gr_dir, "authz_classify.py")
    try:
        mt = os.path.getmtime(path)
    except OSError:
        mt = None
    mod = _AUTHZ_CACHE.get("mod")
    if mod is not None and mt is not None and mt == _AUTHZ_CACHE.get("mtime"):
        return mod
    mod = load_host_module("authz_classify", gr_dir)  # 按文件路径加载，不改 sys.path
    _AUTHZ_CACHE["mod"], _AUTHZ_CACHE["mtime"] = mod, mt
    return mod


def _authz_ledger(**kwargs):
    """C7a 段 1：把本回合用户消息的授权判定写进 state/authz/<profile>/<session>.json。

    红线：只写不拦——本函数永远 return None，绝不返回 context / 否决。
    账本写失败只打日志，不影响主链。
    """
    try:
        _home = os.environ.get("HERMES_REAL_HOME") or os.path.expanduser("~")
        _gr = os.path.join(_home, ".hermes", "scripts", "gate_rules")

        _A = _load_authz_module(_gr)

        _kw = dict(kwargs)
        _kw["writer"] = "hook"  # F2：生产挂载点显式声明来源，探针/回填默认为 caller
        _A.record_turn(**_kw)
        try:  # hook 生效心跳（活体探针，验收第 1 条要打点行）
            _n = len(str(kwargs.get("user_message") or ""))
            with open(os.path.join(STATE_DIR, "authz_ledger_probe"), "w") as _f:
                _f.write("%s user_message_len=%d session=%s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), _n, kwargs.get("session_id") or ""))
        except Exception:
        # reason: 写 authz 探针文件失败：探针只用于事后取证，不参与本hook的裁决
            pass
    except Exception as _exc:  # noqa: BLE001
    # reason: 内层 try 属 probe 写入包裹，外层 102 已记 reason：探针失败不改裁决
        try:
            logger.warning("authz ledger skipped: %s", _exc)
        except Exception:
        # reason: 记录「authz ledger 跳过」时再失败：日志兜底，避免日志失败把主流程带崩
            pass
    return None


SYSTEM_PREFIX = ("IMPORTANT:", "CONTEXT COMPACTION", "ASYNC", "MEDIA:")

def _is_system_msg(text: str) -> bool:
    """系统伪消息过滤——短消息不误伤（[ 开头的用户短消息不过滤）"""
    if text.startswith(SYSTEM_PREFIX):
        return True
    if text.startswith("[") and len(text) > 100:
        return True
    return False


SYSTEM_PREFIX = ("IMPORTANT:", "CONTEXT COMPACTION", "ASYNC", "MEDIA:")

def _is_system_msg(text: str) -> bool:
    """系统伪消息过滤——短消息不误伤（[ 开头的用户短消息不过滤）"""
    if text.startswith(SYSTEM_PREFIX):
        return True
    if text.startswith("[") and len(text) > 100:
        return True
    return False




def _msg_text(m) -> str:
    """取消息正文（content 优先，api_content 兜底）——原为三处内联 or 链，2026-12-13 F2 提出。"""
    return str(m.get("content") or m.get("api_content") or "")


def _task_anchor(recent: list) -> str:
    """提取任务锚点：tool 路径 → tool 头 → assistant 文本（tool 优先）"""
    # 第一优先：tool 输出中的文件路径 / MEDIA
    for m in reversed(recent):
        if m.get("role") == "tool":
            content = _msg_text(m)
            paths = re.findall(
                r"(?:~?/[A-Za-z0-9_\-./]+\.[A-Za-z0-9]+|MEDIA:[A-Za-z0-9_\-./]+)",
                content,
            )
            if paths:
                return "「" + paths[-1] + "」"
    # 第二优先：tool 输出头
    for m in reversed(recent):
        if m.get("role") == "tool":
            content = _msg_text(m).strip()
            if content:
                return "「" + content[:40] + "」"
    # 第三优先：assistant 交付前 60 字
    for m in reversed(recent):
        if m.get("role") == "assistant":
            content = _msg_text(m).strip()
            if content:
                return "「" + content[:60] + "」"
    return "最近任务"


def _detect_drift(**kwargs):
    """顶层 try——任何异常静默返回 None（框架已有 callback try/except，双保险）"""
    try:
        guarded = _guard_user_message(kwargs)
        if guarded is None:
            return None
        text, recent, total = guarded

        hit = _phrase_hit(text)
        if not hit:
            return None

        anchor = _task_anchor(recent)

        _log_drift_hit(hit, text, total)
        _write_probe()

        return {
            "context": (
                "[意图切换检测] 你刚完成%s，新指令含「%s」——这是对旧任务的方向变更吗？"
                "如果是 → 明确向用户确认「结束旧任务，开始新任务」再执行；"
                "如果只是同任务内调整 → 忽略本提醒。" % (anchor, hit)
            )
        }
    except Exception:
    # reason: 构造提醒失败返回 None＝本次不放提醒：提醒是加法（少一条提示），不改变任何拦截/放行裁决
        return None