"""proc.py — T13 B1：独立会话子进程执行 + 超时回收整个进程组（不留孤儿）。"""
import os
import signal
import subprocess


def _kill_group(proc):
    """killpg 回收整个进程组（start_new_session → pgid == proc.pid）。

    主进程已回收时 os.getpgid 会 ESRCH，直接按 pgid=pid 命中组内残留孙进程。
    """
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        try:
            proc.kill()
        except OSError:
            pass


def run_with_group_kill(cmd, cwd, env, timeout_s):
    """返回 dict: {rc, out, err, timed_out, spawn_error}。

    超时时 killpg + wait 回收子进程组；正常退出/失败后也 killpg 清掉组内残留孙进程
    （R14-B1 2-F-06/7-N02/8-F-04：超时或失败都不留 PPID=1 孤儿）。
    """
    try:
        proc = subprocess.Popen(cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, env=env, start_new_session=True)
    except OSError as e:  # noqa: BLE001  # reason: spawn 失败返回结构化错误由调用方折 error
        return {"rc": None, "out": "", "err": "", "timed_out": False, "spawn_error": repr(e)}
    try:
        out, err = proc.communicate(timeout=timeout_s)
        _kill_group(proc)
        return {"rc": proc.returncode, "out": out, "err": err, "timed_out": False, "spawn_error": None}
    except subprocess.TimeoutExpired:
        _kill_group(proc)
        try:
            proc.communicate(timeout=10)
        except Exception:  # noqa: BLE001  # reason: 回收兜底，不掩盖 timeout 结果
            pass
        return {"rc": None, "out": "", "err": "", "timed_out": True, "spawn_error": None}
