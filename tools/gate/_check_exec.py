"""_check_exec.py — 单个检查器的子进程执行器（T4b4c N1/N2）。

argv: <modname> <repo_root> <out_json_path> [policy_override]
结果写 out_json_path（原子），stdout/stderr 噪声不参与结果（N2）。
任何 BaseException（含 sys.exit(0)/SystemExit/KeyboardInterrupt）→ 写 error 结果并以 3 退出（N1）。
F53-H1：候选模块 os._exit(0)/posix._exit(0) 不得造成「执行器 rc=0 且结果文件缺失」（fail-open）——
  ① 导入候选前先把 out_path 预置为 error 占位结果；② 屏蔽 os._exit/posix._exit（改抛异常→error rc=3）；
  ③ 返回 0 前自检 out_path 为合法 JSON dict，否则 error。
"""
import importlib
import json
import os
import sys

try:
    import posix as _posix
except ImportError:  # pragma: no cover - 非 POSIX
    _posix = None

# F53-H1 占位结果：候选提前退出（os._exit）时 run 侧读到的永远是合法 error，不是空文件
_PLACEHOLDER = {"status": "error", "rc": 3,
                "detail": "checker exited without writing a result (os._exit/import error)"}


class _EarlyExit(BaseException):
    """候选模块调 os._exit() 被拦截后抛出（BaseException → 走 N1 error 路径）。"""


def _blocked_exit(code=0):
    raise _EarlyExit("os._exit(%r) called by checker module" % (code,))


def _write(out_path, payload):
    tmp = out_path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=True)
    os.replace(tmp, out_path)


def _readback_ok(out_path):
    try:
        with open(out_path, "r", encoding="utf-8") as f:
            return isinstance(json.load(f), dict)
    except Exception:  # noqa: BLE001  # reason: 防御性捕获（读/解析失败→调用方转 error/UNVERIFIED）
        return False


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) < 3:
        return 2
    modname, repo_root, out_path = argv[0], argv[1], argv[2]
    policy_override = argv[3] if len(argv) > 3 else ""
    if policy_override:
        os.environ["GATE_POLICY_OVERRIDE"] = policy_override
    try:
        _write(out_path, _PLACEHOLDER)   # F53-H1①
    except Exception:  # noqa: BLE001  # reason: 防御性捕获（IO 失败转 error）
        return 3
    real_os_exit = os._exit
    real_posix_exit = getattr(_posix, "_exit", None) if _posix is not None else None
    os._exit = _blocked_exit             # F53-H1②
    if _posix is not None and real_posix_exit is not None:
        _posix._exit = _blocked_exit
    try:
        mod = importlib.import_module(modname)
        r = mod.run(repo_root)
        if not isinstance(r, dict):
            raise TypeError("checker returned non-dict: %r" % (type(r).__name__,))
        _write(out_path, r)
        if not _readback_ok(out_path):   # F53-H1③
            raise RuntimeError("result file missing/invalid JSON after write")
        return 0
    except BaseException as e:  # noqa: BLE001 - N1：必须抓住 SystemExit/KeyboardInterrupt  # reason: 防御性捕获（读/解析/子进程/外部调用失败转 error/UNVERIFIED，不崩）
        try:
            _write(out_path, {"status": "error", "rc": 3, "detail": "checker raised %s: %r" % (type(e).__name__, e)})
        except Exception:  # noqa: BLE001  # reason: 防御性捕获（读/解析/子进程/外部调用失败转 error/UNVERIFIED，不崩）
            pass
        return 3
    finally:
        os._exit = real_os_exit
        if _posix is not None and real_posix_exit is not None:
            _posix._exit = real_posix_exit


if __name__ == "__main__":
    sys.exit(main())
