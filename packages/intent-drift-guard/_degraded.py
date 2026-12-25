"""降级留痕：不能静默的失败必须落一条 degraded.jsonl。

来源：README「fail-closed 要出声」——异常时倾向拦截，但**必须留下告警，不能静默放行**。
外部评审 A-新-1 指出：本仓有三处只写了 `# reason:` 却没真正发出告警。

本文件在三包里各存一份（内容相同）：包之间零跨包依赖是硬约束（单包可独立安装），
所以宁可三份重复；一致性由 `make ci` 的 degraded_selftest 检查守（三份必须逐字节相同）。
"""
import json
import os
import pathlib
import time


def degraded(where: str, detail: str) -> None:
    """写一条降级留痕。自身失败不抛——否则「降级」会升级成「崩溃」。"""
    base = os.environ.get("HERMES_HOME") or os.path.join(os.path.expanduser("~"), ".hermes")  # canonical HERMES_HOME fallback (import-free, defined once here)
    p = pathlib.Path(base) / "state" / "degraded.jsonl"
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "where": where, "detail": str(detail)[:500]}
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        with p.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    except OSError:
        # reason: 留痕自身写盘失败不能再抛：抛出去等于把「降级」升级成「崩溃」，下次调用会再试
        pass
