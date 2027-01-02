#!/usr/bin/env python3
"""_selftest_entry.py — 权威 selftest 结构化结果契约入口（迭代19-R19-B3 / F18-01）。

runner（tools/run_gate_selftests.py）不再直接 `python3 -m tools.gate.<mod>` 只看 rc==0；
而是以本脚本包一层子进程：

  1. 按 --root 隔离加载 `tools.gate.<mod>`，调用其 main()（或捕获 import 期的 SystemExit）
  2. 捕获模块全部 stdout，按真实判定行统计 total/pass/fail/unverified
     - CASE 行：`CASE <name> PASS|FAIL|UNVERIFIED ...`
     - 判定行首：`PASS|FAIL|UNVERIFIED <name>...`
  3. 打印一行机器可读结果：
     GATE_SELFTEST_RESULT {schema,module,source_sha256,total,pass,fail,unverified,
                           status,reason,rc,complete,digest}
     digest = sha256(canonical JSON of payload without digest)
  4. 以模块自身 rc 退出（0/1/2）

模块若 os._exit(0)、零输出、零判定行、缺 main/import 崩 → 要么没有结果行，要么 status=fail；
runner 一律不判 pass。模块源码身份（sha256）的权威绑定在 tools/gate/selftest_identity.json，
该文件的 sha256 写死在 runner 源码里（runner 自身摘要由 expected_ci_snapshot ci_plan 绑定）——
候选只自报结果行不足以放行。
"""
import argparse
import hashlib
import importlib.util
import io
import json
import os
import re
import sys
import traceback

SCHEMA = "gate-selftest-result-1"
LINE_PREFIX = "GATE_SELFTEST_RESULT "
_FAIL_RC = 1

_RE_CASE_VERDICT = re.compile(r"^CASE\s+\S+\s+(PASS|FAIL|UNVERIFIED)\b")
_RE_LEAD_VERDICT = re.compile(r"^(PASS|FAIL|UNVERIFIED)\s+\S")
_RE_KEY_MARKER = re.compile(r"^UNVERIFIED\(name-key\)(?:[:：\s]|$)")
_RE_FIXTURE_MARKER = re.compile(r"^UNVERIFIED\(fixture-missing\)(?:[:：\s]|$)")
_RE_FAIL_LINE = re.compile(r"^FAIL(?:[:\s|]|$)")


class _Tee(io.TextIOBase):
    """写透到真实流（人类文本原样保留），同时累积一份用于统计。"""

    def __init__(self, real):
        self._real = real
        self._buf = []

    def write(self, s):
        self._real.write(s)
        self._buf.append(s)
        return len(s)

    def flush(self):
        self._real.flush()

    def isatty(self):
        return False

    def getvalue(self):
        return "".join(self._buf)


def _count_verdicts(text):
    total = passed = failed = unverified = 0
    for line in text.splitlines():
        m = _RE_CASE_VERDICT.match(line)
        verdict = m.group(1) if m else None
        if verdict is None:
            m = _RE_LEAD_VERDICT.match(line)
            verdict = m.group(1) if m else None
        if verdict is None:
            continue
        total += 1
        if verdict == "PASS":
            passed += 1
        elif verdict == "FAIL":
            failed += 1
        else:
            unverified += 1
    return total, passed, failed, unverified


def _has_line(regex, text):
    return any(regex.match(line.strip()) for line in (text or "").splitlines())


def _exit_code(value):
    if value is None:
        return 0
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    return 1


def _sha256_file(path):
    if not os.path.isfile(path):
        return ""
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def _emit(payload):
    body = {k: v for k, v in payload.items() if k != "digest"}
    payload["digest"] = hashlib.sha256(
        json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    sys.__stdout__.write(LINE_PREFIX + json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n")
    sys.__stdout__.flush()
    return payload


def _load_module(modname, mod_path):
    """按 spec 加载 tools.gate.<mod>；返回 (mod, rc)。rc 非 None 表示 import 期已结束/失败。"""
    try:
        spec = importlib.util.spec_from_file_location("tools.gate." + modname, mod_path)
        if spec is None or spec.loader is None:
            raise ImportError("cannot load selftest module %r" % modname)
        mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = mod
        spec.loader.exec_module(mod)
    except SystemExit as exc:
        # 夹具模块可能在 import 期自行执行完并 sys.exit
        return None, _exit_code(exc.code)
    except BaseException:  # reason: import 期任何异常一律 fail-closed（rc=1），不静默吞
        traceback.print_exc(file=sys.stderr)
        return None, _FAIL_RC
    return mod, None


def _call_main(mod, mod_path):
    """调用模块 main()（隔离 sys.argv 避免读到入口参数）；无 main 视为 rc=0。"""
    main_fn = getattr(mod, "main", None)
    if not callable(main_fn):
        return 0
    saved_argv = sys.argv
    sys.argv = [mod_path]
    try:
        return _exit_code(main_fn())
    except SystemExit as exc:
        return _exit_code(exc.code)
    except BaseException:  # reason: 模块 main() 崩溃一律 fail-closed（rc=1），不静默吞
        traceback.print_exc(file=sys.stderr)
        return _FAIL_RC
    finally:
        sys.argv = saved_argv


def _run_module(modname, mod_path):
    """加载并执行一个 selftest 模块；import 期已给 rc 就直接用，否则调 main()。"""
    mod, early_rc = _load_module(modname, mod_path)
    if early_rc is not None:
        return early_rc
    return _call_main(mod, mod_path)


def _classify(rc, total, failed, fail_marker, fixture_marker, key_marker):
    """按 rc + 判定行/标记给出 (status, reason)。"""
    if rc == 2:
        if fixture_marker and not (fail_marker or failed):
            return "unverified", "fixture-missing"
        if key_marker and not (fail_marker or failed):
            return "unverified", "name-key"
        return "fail", "rc=2"
    if rc != 0:
        return "fail", ("rc=%d" % rc if rc != 1 else "fail")
    if fail_marker or failed > 0:
        return "fail", "fail-verdict-with-rc0"
    if total == 0:
        return "fail", "zero-cases"
    return "pass", ""


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", required=True)
    ap.add_argument("module")
    args = ap.parse_args(argv)
    root = os.path.abspath(args.root)
    modname = args.module
    for p in (root, os.path.join(root, "tools")):
        if p not in sys.path:
            sys.path.append(p)
    mod_path = os.path.join(root, "tools", "gate", modname + ".py")
    source_sha = _sha256_file(mod_path)

    real_out, real_err = sys.stdout, sys.stderr
    tee_out, tee_err = _Tee(real_out), _Tee(real_err)
    sys.stdout, sys.stderr = tee_out, tee_err
    try:
        rc = _run_module(modname, mod_path)
    finally:
        sys.stdout, sys.stderr = real_out, real_err

    combined = tee_out.getvalue() + "\n" + tee_err.getvalue()
    total, passed, failed, unverified = _count_verdicts(tee_out.getvalue())
    status, reason = _classify(
        rc, total, failed,
        _has_line(_RE_FAIL_LINE, combined),
        _has_line(_RE_FIXTURE_MARKER, combined),
        _has_line(_RE_KEY_MARKER, combined))
    payload = {
        "schema": SCHEMA,
        "module": modname,
        "source_sha256": source_sha,
        "total": total,
        "pass": passed,
        "fail": failed,
        "unverified": unverified,
        "status": status,
        "reason": reason,
        "rc": rc,
        "complete": True,
    }
    _emit(payload)
    return rc


if __name__ == "__main__":
    sys.exit(main())
