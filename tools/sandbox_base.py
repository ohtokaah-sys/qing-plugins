#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""非 /tmp 沙箱父目录（单一来源，迭代6-Q S1 / AUD-09）。

`tests/golden/run_matrix.py::_sandbox_base()` 与 `tools/evidence.py` 的 `SCRATCH` 必须用
**同一套**选基逻辑：沙箱父目录若落在 /tmp 下，`/tmp` 的豁免/产出重定向会重新接管沙箱内
路径 ⇒ 同一份夹具在「本机 HOME」与「CI 容器（TMPDIR=/tmp, HOME=/tmp/h）」判定相反。
AUD-09：evidence.py 原先写 `SCRATCH = TMPDIR or tempfile.gettempdir()`，CI 上就是 /tmp ⇒
`make evidence` 脆弱。

选基顺序：`$GOLDEN_SANDBOX_BASE`（非常规 runner 兜底）→ `/var/tmp` → `tempfile.gettempdir()`；
任何落在 `/tmp` 下的候选都跳过。全不可用返回 None（调用方必须出声，不许静默落回 /tmp）。
"""
import os
import tempfile


def sandbox_base(env_var: str = "GOLDEN_SANDBOX_BASE"):
    for base in (os.environ.get(env_var, "").strip(), "/var/tmp", tempfile.gettempdir()):
        if not base:
            continue
        try:
            real = os.path.realpath(base)
        except OSError:
            continue
        if not os.path.isdir(real) or not os.access(real, os.W_OK | os.X_OK):
            continue
        if real == "/tmp" or real.startswith("/tmp/"):
            continue
        return real
    return None
