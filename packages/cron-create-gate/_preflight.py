"""cron-create-gate 建前预检台账层（C6）。"""
import logging

from .host_imports import load_host_module

logger = logging.getLogger(__name__)

try:
    try:
        import gate_lib as _gate_lib
    except ImportError:  # 2026-12-13：不再改 sys.path，按文件路径加载
        _gate_lib = load_host_module("gate_lib", "~/.hermes/scripts")
except Exception as _e:  # pragma: no cover；reason: gate_lib 导入失败置 None：上层退回纯静态检查，缺库时判更严
    _gate_lib = None
    logger.warning("cron-create-gate: gate_lib 不可用（%s）—— 台账降级为仅日志", _e)

GATE_ID = "cron-preflight"
RULE_ID = "CRON-PREFLIGHT-001"

# 「建前预检结果」字段候选名。现状：**没有任何生产者会填它们**（实测 0），
# 所以「缺预检」是恒真的 —— 这正是硬门禁被退役的同构原因，故只记台账不拦。
_PREFLIGHT_FIELDS = ("preflight", "preflight_result", "preflight_ok", "precheck", "预检")
_PREFLIGHT_PROMPT_MARKS = ("预检：PASS", "预检: PASS", "preflight: PASS", "preflight_ok=true")

# 上游现存、且**可满足**的「可验证性」信号
_VERIFIABILITY_FIELDS = ("script", "monitor")


def _has_preflight_field(args) -> bool:
    """有没有人能填出「建前预检结果」——现状恒 False（生产者=0），故只记不拦。"""
    if not isinstance(args, dict):
        return False
    for f in _PREFLIGHT_FIELDS:
        if args.get(f):
            return True
    prompt = str(args.get("prompt") or "")
    return any(m in prompt for m in _PREFLIGHT_PROMPT_MARKS)


def _record_preflight_absence(args, session_id="") -> dict | None:
    """C6 交付物 2：LLM cron create/update 缺建前预检字段 ⇒ 台账一条（**永不 block**）。

    返回台账记录摘要（夹具用）；不值得记的场景返回 None。
    """
    try:
        action = (args or {}).get("action", "") if isinstance(args, dict) else ""
        if action not in ("create", "update"):
            return None
        if _is_no_agent(args) or args.get("script"):
            return None  # 有机械检查（no_agent 或 建前 script）⇒ 不追"预检字段"
        if _has_preflight_field(args):
            return None
        job = str(args.get("name") or args.get("job_id") or args.get("id") or "")
        rec = {"gate": GATE_ID, "reason_code": "no_preflight_field", "action": action, "job": job}
        logger.info(
            "cron-create-gate(C6·advisory) 缺建前预检字段 action=%s job=%s / script=%s monitor=%s"
            " —— 生产者=0，只记台账不拦（恢复 block 需先造出可满足判据）",
            action, job or "-", bool(args.get("script")), bool(args.get("monitor")),
        )
        if _gate_lib is not None:
            try:
                _gate_lib.append_dec(GATE_ID, RULE_ID, "allow", hook="pre_tool_call", tool="cronjob",
                                     reason_code="no_preflight_field", target=job,
                                     session=str(session_id or ""))
            except Exception as exc:  # reason: 仅记录日志，不改变后续流程（旁路降级）
                logger.warning("cron-create-gate: 台账写入失败（不影响建 job）: %s", exc)
        return rec
    except Exception as exc:  # 观察永不抛；reason: 仅记录日志，不改变后续流程（旁路降级）
        logger.warning("cron-create-gate: _record_preflight_absence 异常（放过）: %s", exc)
        return None
