"""_check_exec.py — 单个检查器的子进程执行器（T4b4c N1/N2）。

argv: <modname> <repo_root> <out_json_path> [policy_override]
结果写 out_json_path（原子），stdout/stderr 噪声不参与结果（N2）。
任何 BaseException（含 sys.exit(0)/SystemExit/KeyboardInterrupt）→ 写 error 结果并以 3 退出（N1）。
"""
import importlib
import json
import os
import sys


def _write(out_path, payload):
    tmp = out_path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=True)
    os.replace(tmp, out_path)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) < 3:
        return 2
    modname, repo_root, out_path = argv[0], argv[1], argv[2]
    policy_override = argv[3] if len(argv) > 3 else ""
    if policy_override:
        os.environ["GATE_POLICY_OVERRIDE"] = policy_override
    try:
        mod = importlib.import_module(modname)
        r = mod.run(repo_root)
        if not isinstance(r, dict):
            raise TypeError("checker returned non-dict: %r" % (type(r).__name__,))
        _write(out_path, r)
        return 0
    except BaseException as e:  # noqa: BLE001 - N1：必须抓住 SystemExit/KeyboardInterrupt  # reason: 防御性捕获（读/解析/子进程/外部调用失败转 error/UNVERIFIED，不崩）
        try:
            _write(out_path, {"status": "error", "rc": 3, "detail": "checker raised %s: %r" % (type(e).__name__, e)})
        except Exception:  # noqa: BLE001  # reason: 防御性捕获（读/解析/子进程/外部调用失败转 error/UNVERIFIED，不崩）
            pass
        return 3


if __name__ == "__main__":
    sys.exit(main())
