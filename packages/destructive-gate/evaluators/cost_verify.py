"""支出闸闸门主体：单价 / 文案 / 渲染 / 判定核心 / 熔断 / 记账 / 对外入口（自 __init__.py 无损搬移，符号清单 11 个）。

搬移范围（原 __init__.py 767 行版本 L413-712，即 COST-001 注释块首行至 `cost_gate_check` 末行）：
`_COST_RULE` / `_COST_EXEC_TOOLS` / `_COST_WHY_ZH` / `_COST_LAST_POL` / `_cost_unit_price` /
`_cost_reason_zh` / `_cost_render` / `_cost_gate_check_inner` / `_cost_sha` / `_cost_record` /
`cost_gate_check`。

逐字节照搬，无任何改写（边界断言 + sha256 见提交说明）。依赖 rules.cost_table 的价目/策略/
记账访问器与 evaluators.cost 的命中/探测/授权读取，不反向 import 包根 ⇒ 无循环导入。

`_COST_LAST_POL`（上次参与判定的策略，供文案措辞）是本文件私有的可变模块级状态，除本文件
两处读写外无任何访问者，故**不回填包根**（BLUEPRINT §2.1「可变全局只归属一个模块」）；
包根仅 `from ... import` 不可变符号与函数，状态共享语义不变。
"""
import hashlib
import re

from typing import Any, Optional

from .._degraded import degraded

from ..rules.cost_table import (
    _COST_DEFAULTS,
    _COST_GATE,
    _cost_cmd_text,
    _cost_ledger_mod,
    _cost_lib,
    _cost_mode,
    _cost_policy,
    _cost_pricer,
    _cost_profile_mode,
    _cost_say,
)
from .cost import (
    _cost_authz,
    _cost_hit,
    _cost_occurred,
    _cost_probe,
    _cost_readonly,
    _cost_scale,
)

# 2026-12-13（KL-02）：规则读不出来时的**静态付费信号表**。用途只有一个——判断「这条命令有没有
# 可能产生外部付费」。有信号 ⇒ fail-closed 拦（判不了就别猜）；无信号 ⇒ 放行但出声（否则闸自身
# 故障会锁死本地只读/修补命令，连修 policy 的 terminal 都执行不了）。它不是第二套判据：不参与
# 计价、不决定金额，只在「判据不可用」这一个状态下做粗筛。
_COST_RULE_SIGNAL_RE = re.compile(
    # 只认「协议/形状」特征，不认厂商名：① 本仓隐私扫描禁止在树内写厂商标识；
    # ② 写死厂商表会让新增 provider 逃过粗筛。URL 一律算信号（判不了时宁拦）。
    r"(--model\b|--api[-_]?key|/v1/|/chat/completions|sk-[A-Za-z0-9]{8,}|https?://)", re.I)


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

_COST_RULE = "COST-001"
_COST_EXEC_TOOLS = ("terminal", "execute_code")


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


_COST_LAST_POL = {}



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
    # reason: 计价失败返回 (None,None,原因)：上层按无法核对处理，偏严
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


def _cost_cls_names(cls: str) -> tuple[str, str]:
    """把归属类别归一成 cls_name + 中文标签（未知一律 unknown）。"""
    if cls in ("internal", "enterprise_site_license", "external_paid"):
        cls_name = cls
    else:
        cls_name = "unknown"
    cls_label = {"internal": "内网/自家机时",
                 "enterprise_site_license": "企业版点数·金额不可得",
                 "external_paid": "外网按量计费",
                 "unknown": "归属未知"}[cls_name]
    return cls_name, cls_label


def _cost_estimate_all(pol: dict, text: str, model_hint: str, cls_name: str, session_id: str):
    """规模/单价/已发生/阈值 → 估算。只读纯计算，不记账不拦。"""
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
    return scale, scale_how, unit, entry, occurred, occurred_note, threshold, est, total


def _cost_allow_early(lib, mode: str, text: str, pol: dict, cls_name: str, marker: str,
                      target: str, session_id: str, turn_id: str, profile: str) -> bool:
    """「只记账不拦」的三个前置分支。返回 True 表示已放行（已记账）。"""
    if cls_name in ("internal", "enterprise_site_license"):
        # 内网 / 企业点数：只记账，永不拦（卡面红线：不得拦内网调用）
        _cost_record(lib, mode, "allow", f"cost_{cls_name}", marker, cls_name,
                     target, session_id, turn_id, profile)
        return True
    if _cost_readonly(text, pol):
        # 只读命令只是「提到」了模型名 ⇒ 记账不拦（防误拦）
        _cost_record(lib, mode, "allow", "cost_readonly_mention", marker, cls_name,
                     target, session_id, turn_id, profile)
        return True
    if _cost_probe(text):
        # 单次探测（curl -o /dev/null / -w %{http_code} / /models 列表）⇒ 只记账不拦
        _cost_record(lib, mode, "allow", "cost_probe_only", marker, cls_name,
                     target, session_id, turn_id, profile)
        return True
    return False


def _cost_decide(lib, mode: str, pol: dict, unit, scale: float, total, occurred,
                 threshold: float, marker: str, cls_name: str, target: str,
                 session_id: str, turn_id: str, profile: str):
    """阈值/授权判定。返回 (block_reason, auth)；block_reason 为 None 表示已放行。"""
    if unit is None:
        # 未知价目（价目表无条目/模型未识别）：
        #   规模够大（≥ bulk_min_calls）⇒ 无法估算也要拦，要求用户先报成本；
        #   单次/小规模 ⇒ 只记账不拦（30 天回放实测：host/模型名大量只出现在探测脚本里，
        #   单次规模下按 unpriced 拦 = 24/24 全误报，会直接卡死日常探测与配置编辑）。
        # 红线「不得默认估 0」不变：这里不估算、不写 0，只断言「无法估算 + 规模未达拦截门槛」。
        bulk_min = int(pol.get("bulk_min_calls") or _COST_DEFAULTS.get("bulk_min_calls", 100))
        if scale < bulk_min and (occurred is None or occurred <= threshold):
            _cost_record(lib, mode, "allow", "cost_unpriced_single", marker, cls_name,
                         target, session_id, turn_id, profile)
            return None, None
        auth = _cost_authz(pol, session_id, profile)
        if auth.get("granted") and auth.get("no_limit"):
            # 用户明说「不设上限 / 不限制」⇒ 无需与阈值或额度比较，可放行（仍记账）
            _cost_record(lib, mode, "allow", "cost_unpriced_authorized_nolimit", marker, cls_name,
                         target, session_id, turn_id, profile)
            return None, auth
        return "unpriced", auth
    if total is not None and total > threshold:
        auth = _cost_authz(pol, session_id, profile)
        if not auth.get("granted"):
            return "over_threshold", auth
        if auth.get("ceiling") is not None and total > float(auth["ceiling"]):
            return "over_ceiling", auth
        if not auth.get("no_limit") and auth.get("ceiling") is None:
            # GRANT 但既无额度也无「不设上限」⇒ 只能证明「有授权」，按授权放行
            _cost_record(lib, mode, "allow", "cost_authorized_no_ceiling", marker, cls_name,
                         target, session_id, turn_id, profile)
            return None, auth
        _cost_record(lib, mode, "allow", "cost_authorized", marker, cls_name,
                     target, session_id, turn_id, profile)
        return None, auth
    _cost_record(lib, mode, "allow", "cost_under_threshold", marker, cls_name,
                 target, session_id, turn_id, profile)
    return None, None


def _cost_cap_line(pol: dict, lib, block_reason: str, marker: str) -> str:
    """当日拦截上限的提示行（熔断计数不可得只出声，不改判定）。"""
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
            except Exception as _ae:
            # reason: 发「当日拦截已达上限」告警失败不得连带阻断后续判断：告警是旁路，拦截判定已在上一步完成
                try:
                    from .._degraded import degraded
                    degraded("cost.alert_failed", f"{type(_ae).__name__}: {_ae}")
                except Exception:
                # reason: 留痕不可用时放弃，只保留上面的判定语义
                    pass
    except Exception as exc:
    # reason: 仅记录日志，不改变后续流程（旁路降级）
        _cost_say(f"[COST-001] 熔断计数不可得：{type(exc).__name__}: {exc}")
    return cap_line


def _cost_block_verdict(lib, mode: str, block_reason: str, marker: str, cls_name: str, target: str,
                        session_id: str, turn_id: str, profile: str, model_hint: str, cls_label: str,
                        scale, scale_how, unit, est, occurred, occurred_note, total, threshold,
                        entry, auth, cap_line: str) -> Optional[dict]:
    """落台账 + 渲染文案 + shadow 语义。返回 None（shadow/放行）或 block dict。"""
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
    rule_err = pol.get("_rule_error")
    if rule_err:
        # reason: 规则读不出来就不能假装判据正常（2026-12-13 KL-02 修）：带付费信号 ⇒ fail-closed
        return _cost_rule_error_verdict(tool_name, args, text, str(rule_err))
    lib = _cost_lib()
    if lib is None:
        return None
    try:
        profile = lib.current_profile()
    except Exception:
    # reason: 取不到 profile 兜底 default 档：不猜别的档位，按默认档计价
        profile = "default"
    pmode = _cost_profile_mode(pol, profile)

    hit = _cost_hit(text, pol)
    if hit is None:
        return None                      # 没信号 ⇒ 不记账（否则台账被无关调用灌满）
    kind, marker, cls, model_hint = hit
    cls_name, cls_label = _cost_cls_names(cls)
    target = f"{tool_name}:{_cost_sha(text)}"

    if _cost_allow_early(lib, mode, text, pol, cls_name, marker, target, session_id, turn_id, profile):
        return None

    scale, scale_how, unit, entry, occurred, occurred_note, threshold, est, total = _cost_estimate_all(
        pol, text, model_hint, cls_name, session_id)
    block_reason, auth = _cost_decide(lib, mode, pol, unit, scale, total, occurred, threshold,
                                      marker, cls_name, target, session_id, turn_id, profile)
    if block_reason is None:
        return None

    if pmode != "enforce":
        _cost_record(lib, mode, "allow", f"{block_reason}:profile_ledger_only", marker, cls_name,
                     target, session_id, turn_id, profile)
        return None

    cap_line = _cost_cap_line(pol, lib, block_reason, marker)
    return _cost_block_verdict(lib, mode, block_reason, marker, cls_name, target, session_id, turn_id,
                               profile, model_hint, cls_label, scale, scale_how, unit, est, occurred,
                               occurred_note, total, threshold, entry, auth, cap_line)



def _cost_sha(text: str) -> str:
    try:
        return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:12]
    except Exception:
    # reason: 哈希算不出返回 '?':占位值与任何真实 sha 都不等，比对必判不一致（偏严）
        return "?"


def _cost_record(lib, mode: str, verdict: str, reason: str, marker: str, cls: str,
                 target: str, session_id: str, turn_id: str, profile: str) -> None:
    try:
        lib.append_dec(gate=_COST_GATE, rule_id=_COST_RULE, verdict=verdict, hook="pre_tool_call",
                       reason_code=f"{reason}|{marker[:40]}|{cls}"[:120], target=target,
                       session=session_id, turn=turn_id, profile=profile)
    except Exception as exc:
    # reason: 仅记录日志，不改变后续流程（旁路降级）
        _cost_say(f"[COST-001] 台账写入失败：{type(exc).__name__}: {exc}")


def _cost_rule_error_verdict(tool_name: str, args: Any, text: str, err: str) -> Optional[dict]:
    """规则/代码自身异常时的唯一出口（2026-12-13 KL-02 修）。

    原实现：异常 → 出声 + 放行（fail-open），等于计价故障期间支出闸整体失效。
    现在：
      - mode=off（人工一键停判）→ 放行，但出声（不是静默）；
      - 命令有静态付费信号 → 返回明确的「判不了」block（fail-closed，阈值一个没改）；
      - 命令无任何付费信号 → 放行 + 出声：不锁死本地只读/修补命令（否则连修 policy 都做不到）。
    任何分支都落一条 degraded 留痕，且 stderr 出声——「拦」和「放」都必须可被复核。
    """
    try:
        pol = _COST_LAST_POL
        if not pol:
            try:
                pol = _cost_policy()
            except Exception:
            # reason: 策略文件/闸内导入期都可能抛任意异常；收窄会漏掉未知类型 ⇒ 闸自己崩。
            # 回落到空字典后 mode 走默认（默认 shadow ≠ off，仍然会拦），不静默
                pol = {}
        mode = _cost_mode(pol or {})
    except Exception:
    # reason: 走到这里说明闸自身已坏（_cost_mode 在极简回落态还失败）；收窄只会把
    # 「判不了」变成抛穿 pre_tool_call hook。按最严处理 block（fail-closed），不回落 shadow
        mode = "block"
    if mode == "off":
        _cost_say(f"[COST-001] mode=off（人工一键停判）⇒ 本次放行；规则异常仍需修：{err}")
        _cost_degraded("cost.rule_error.off", f"{tool_name}: {err}")
        return None
    if not text or not _COST_RULE_SIGNAL_RE.search(text):
        # reason: 无付费信号 ⇒ 放行但出声（KL-02 取舍）：规则坏了不能锁死本地命令，否则修不了规则
        _cost_say(f"[COST-001] 规则异常但命令无付费信号 ⇒ 放行（仍需修）：{err}")
        _cost_degraded("cost.rule_error.unpriced_cmd", f"{tool_name}: {err}")
        return None
    msg = ("COST-001 判不了（支出闸规则自身异常，按 fail-closed 拦截）\n"
           f"原因：{err}\n"
           "处置：修 policy/价目/闸代码后重试。**本条拦截不构成支出授权**。\n"
           "人工一键停判：policy.cost.mode=off（会出声留痕，事后仍须修）")
    try:
        lib = _cost_lib()
        if lib is not None:
            _cost_record(lib, mode or "?", "block", "rule_error", "", "rule_error", "?",
                         "", "", "")
    except Exception:
    # reason: 台账写不进（IO/序列化/库缺失都可能）不得掩盖上面已经定下的拦截结论；
    # 旁路降级只丢一条留痕，block 照发
        pass
    _cost_degraded("cost.rule_error", f"{tool_name}: {err}")
    _cost_say("[COST-001] " + msg.replace("\n", " | "))
    return {"action": "block", "message": msg}


def _cost_degraded(where: str, detail: str) -> None:
    """降级留痕包装：写盘失败绝不影响拦截结论（旁路降级）。"""
    try:
        degraded(where, detail)
    except Exception:
    # reason: 留痕本身写盘失败不得把「拦」降级成「崩」；拦截结论已定，这里只是
    # 出声包装（旁路降级），吞掉后返回 None 继续走拦截
        pass


def cost_gate_check(tool_name: str = "", args: Any = None, **kwargs: Any) -> Optional[dict]:
    """COST-001 对外入口：返回 None=放行（可能只记账）/ dict=block。

    2026-12-13（KL-02 修）：自身异常不再 fail-open。规则/价目/代码异常一律走
    `_cost_rule_error_verdict`——有付费信号就返回「判不了」的 block，无信号才放行且出声。
    「拿不到授权台账」不算自身异常，按 fail-closed 判为未授权（见 _cost_authz）。
    """
    try:
        session_id = str(kwargs.get("session_id") or kwargs.get("session") or "")
        turn_id = str(kwargs.get("turn_id") or kwargs.get("turn") or "")
        return _cost_gate_check_inner(tool_name, args, session_id, turn_id)
    except Exception as exc:
    # reason: 判不了 ⇒ 拦（KL-02 已修）：原实现异常时放行，等于计价故障期间支出闸整体失效
        try:
            text = _cost_cmd_text(tool_name, args)
        except Exception:
        # reason: 兜的是 args 为异形对象（dict 子类/自定义 get）时取值侧抛任意异常；
        # 取不出命令文本就当「有付费信号」按 fail-closed 拦一次，宁可误拦不放行
            text = "unreadable"
        return _cost_rule_error_verdict(tool_name, args, text, f"{type(exc).__name__}: {exc}")
