"""proc.py — T13 B1：独立会话子进程执行 + 超时回收整个进程组（不留孤儿）。"""
import os
import signal
import subprocess


def run_with_group_kill(cmd, cwd, env, timeout_s):
    """返回 dict: {rc, out, err, timed_out, spawn_error}。超时时 killpg + wait 回收子进程组。"""
    try:
        proc = subprocess.Popen(cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, env=env, start_new_session=True)
    except OSError as e:  # noqa: BLE001  # reason: spawn 失败返回结构化错误由调用方折 error
        return {"rc": None, "out": "", "err": "", "timed_out": False, "spawn_error": repr(e)}
    try:
        out, err = proc.communicate(timeout=timeout_s)
        return {"rc": proc.returncode, "out": out, "err": err, "timed_out": False, "spawn_error": None}
    except subprocess.TimeoutExpired:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except OSError:
            try:
                proc.kill()
            except OSError:
                pass
        try:
            proc.communicate(timeout=10)
        except Exception:  # noqa: BLE001  # reason: 回收兜底，不掩盖 timeout 结果
            pass
        return {"rc": None, "out": "", "err": "", "timed_out": True, "spawn_error": None}
