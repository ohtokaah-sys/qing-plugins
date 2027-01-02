#!/usr/bin/env python3
"""step_result.py — plain 步骤机读结果契约（迭代19-R19-B3 / F18-01）。

每个 ci_entry plain 步骤（及其每条命令）在收尾时调用 emit_step_result(...)：
  - 人类文本照旧打印（不改现有输出）；
  - 末尾追加一行 `GATE_STEP_RESULT {json}`：
    schema/step/total/pass/fail/unverified/rc/status/complete/digest；
  - digest = sha256(canonical JSON(payload without digest))，ci_entry 复算。

ci_entry._plain 对每条命令要求：rc==期望 + 旧完成标记 + 本机读结果契约全部成立 才算 pass；
只打印 marker 的 stub（如只打 "[baseline] OK"）没有结果行 → 契约不成立 → 不判 pass。
"""
import hashlib
import json
import sys

SCHEMA = "gate-step-result-1"
PREFIX = "GATE_STEP_RESULT "


def emit_step_result(step, total, passed, failed, unverified=0, rc=0, reason="", extra=None):
    total, passed, failed, unverified, rc = int(total), int(passed), int(failed), int(unverified), int(rc)
    if total < 0 or passed < 0 or failed < 0 or unverified < 0:
        raise ValueError("step_result counts must be non-negative")
    if passed + failed + unverified != total:
        raise ValueError("step_result counts inconsistent: pass+fail+unverified != total")
    if rc == 0 and failed == 0 and total > 0:
        status = "pass"
    elif rc == 2 and failed == 0:
        status = "unverified"
    else:
        status = "fail"
    payload = {
        "schema": SCHEMA,
        "step": str(step),
        "total": total,
        "pass": passed,
        "fail": failed,
        "unverified": unverified,
        "rc": rc,
        "status": status,
        "reason": str(reason or ""),
        "complete": True,
        "extra": extra or {},
    }
    body = dict(payload)
    payload["digest"] = hashlib.sha256(
        json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    sys.stdout.write(PREFIX + json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n")
    sys.stdout.flush()
    return payload


def emit_step_from_rc(step, rc, total=1, reason=""):
    """只按进程级 rc 汇总的步骤用（total 为该步骤聚合检查项数，至少 1）。返回 rc，便于 return emit_step_from_rc(...)。"""
    total = max(1, int(total))
    rc = int(rc)
    if rc == 0:
        emit_step_result(step, total=total, passed=total, failed=0, rc=0, reason=reason)
    elif rc == 2:
        emit_step_result(step, total=total, passed=0, failed=0, unverified=total, rc=2, reason=reason)
    else:
        emit_step_result(step, total=total, passed=0, failed=total, rc=rc, reason=reason)
    return rc
