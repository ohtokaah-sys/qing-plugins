#!/usr/bin/env python3
"""迭代10-T4：ci_entry 三态贯穿（UNVERIFIED 不折 fail/skip）。

用 module 级 ALL_STEPS 替换成假步骤验证出口规则：
  unverified step → rc=2 且 summary.unverified>0（不记 fail）
  fail + unverified → rc=1（fail 优先）
  全 pass → 0
"""
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))


def _load_ci():
    sp = importlib.util.spec_from_file_location("ci_t4_self", os.path.join(REPO, "tools", "ci_entry.py"))
    m = importlib.util.module_from_spec(sp)
    sp.loader.exec_module(m)
    return m


def _run_steps(steps, extra=None):
    m = _load_ci()
    m.STEPS = tuple(steps)
    m.EXTRA_STEPS = ()
    m.ALL_STEPS = tuple(steps)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = m.main((extra or []) + ["--json"])
    out = buf.getvalue()
    data = json.loads(out.strip().splitlines()[-1])
    return rc, data


def _result_step(step, status, rc):
    """假步骤的 argv：输出合规的 plain 机读结果行（迭代19-R19-B3 契约）。"""
    body = {"schema": "gate-step-result-1", "step": step, "total": 1,
            "pass": 1 if status == "pass" else 0,
            "fail": 1 if status == "fail" else 0,
            "unverified": 1 if status == "unverified" else 0,
            "rc": rc, "status": status, "complete": True, "extra": {}, "reason": ""}
    body["digest"] = hashlib.sha256(
        json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest()
    line = "GATE_STEP_RESULT " + json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return [step, ["-c", "import sys; print(%r); sys.exit(%d)" % (line, rc)], False]


def main():
    ok = True

    def chk(name, cond, detail):
        nonlocal ok
        print(("PASS " if cond else "FAIL ") + name + " " + str(detail)[:160])
        ok = ok and cond

    rc, d = _run_steps([
        _result_step("p1", "pass", 0),
        _result_step("u1", "unverified", 2),
    ])
    chk("unverified-not-fail", rc == 2 and d["summary"]["unverified"] == 1
        and d["summary"]["fail"] == 0 and d["summary"]["pass"] == 1, (rc, d["summary"]))

    rc, d = _run_steps([
        _result_step("f1", "fail", 1),
        _result_step("u1", "unverified", 2),
    ])
    chk("fail-beats-unverified", rc == 1 and d["summary"]["fail"] == 1
        and d["summary"]["unverified"] == 1, (rc, d["summary"]))

    rc, d = _run_steps([_result_step("p1", "pass", 0)])
    chk("all-pass-compat", rc == 0 and d["summary"]["pass"] == 1
        and {"pass", "fail", "skip", "unverified", "total"} <= set(d["summary"]), (rc, d["summary"]))

    print("SUMMARY t4_ci_tristate fail=0" if ok else "SUMMARY t4_ci_tristate fail=1")
    return 0 if ok else 1


if __name__ == "__main__":
    import pathlib as _pl
    _d = _pl.Path(__file__).resolve().parent
    while not (_d / "tools" / "gate" / "step_result.py").exists() and _d != _d.parent:
        _d = _d.parent
    _tp = str(_d / "tools")
    if _tp not in sys.path:
        sys.path.append(_tp)
    from gate.step_result import emit_step_from_rc
    sys.exit(emit_step_from_rc("generalization", main(), total=1))
