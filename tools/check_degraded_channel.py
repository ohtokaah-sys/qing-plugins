#!/usr/bin/env python3
"""A-新-1 的机械落点：降级必须留痕，而且这条纪律要能被变异打红。

三条判据：
  1) 三份 `_degraded.py` 必须逐字节相同（包间零依赖 ⇒ 只能靠一致性检查守）；
  2) 真调用一次：写进临时 HERMES_HOME 的 degraded.jsonl 必须出现一行合法 JSON；
  3) 三个已知静默退化点必须真的调用 `degraded(`（grep 命中，防「写了辅助没人用」）。
"""

import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
PKGS = ["l0-safety-guard", "destructive-gate", "intent-drift-guard"]
SITES = [
    ("packages/intent-drift-guard", "intent-drift.chmod600"),
    ("packages/l0-safety-guard/media", "l0.flock_unlock"),
    ("packages/destructive-gate/evaluators", "cost.alert_failed"),
    # 2026-12-13（KL-02 修）：规则/价目自身异常时的 fail-closed 拦截必须同时进降级通道
    ("packages/destructive-gate/evaluators", "cost.rule_error"),
]


def _site_wired(rel, tag):
    """站点是否真接线：同一文件里同时出现锚点 tag 和 degraded( 调用。"""
    for p in sorted((ROOT / rel).rglob("*.py")):
        text = p.read_text(encoding="utf-8")
        if tag in text and "degraded(" in text:
            return True
    return False


def main():
    fails = []

    # 1) 三份助手一致
    digests = {}
    for pkg in PKGS:
        p = ROOT / "packages" / pkg / "_degraded.py"
        if not p.exists():
            fails.append(f"{pkg}: 缺 _degraded.py")
            continue
        digests[pkg] = hashlib.sha256(p.read_bytes()).hexdigest()[:12]
    if len(set(digests.values())) > 1:
        fails.append(f"三份 _degraded.py 不一致：{digests}")

    # 2) 真调用一次
    tmp = tempfile.mkdtemp(prefix="degraded-selftest-")
    code = ("import _degraded; _degraded._trusted_root=lambda: %r; _degraded.degraded('selftest', 'ok')"
            % tmp)
    # 2026-12-13：不再在子进程里改 sys.path，改用 PYTHONPATH 传包路径
    # 迭代10-T2：可信根改为 passwd 锚定（不读 HERMES_HOME）→ 夹具用代码级 _trusted_root 覆盖指到 tmp
    pkg_path = str(ROOT / "packages" / "l0-safety-guard")
    pp = os.pathsep.join([pkg_path] + ([os.environ["PYTHONPATH"]]
                                       if os.environ.get("PYTHONPATH") else []))
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                       env={**os.environ, "PYTHONPATH": pp})
    log = pathlib.Path(tmp) / "state" / "degraded.jsonl"
    if r.returncode != 0:
        fails.append(f"助手指入失败 rc={r.returncode}: {(r.stderr or '')[:120]}")
    elif not log.exists() or not log.read_text(encoding="utf-8").strip():
        fails.append("调用 degraded() 后没有写出留痕")
    else:
        try:
            rec = json.loads(log.read_text(encoding="utf-8").splitlines()[0])
            assert {"ts", "where", "detail"} <= set(rec)
        except (json.JSONDecodeError, AssertionError, TypeError) as exc:
            fails.append(f"留痕不是合法 JSON：{exc}")

    # 3) 三个站点真的接线（站点=包目录：判定点可能被纯搬家移到子模块，
    #    判据不变——同一文件里必须同时出现锚点 tag 和 degraded( 调用）
    if not SITES:
        fails.append("SITES 为空 —— 接线检查没有对象（空集合不能算通过）")
    for rel, tag in SITES:
        if not _site_wired(rel, tag):
            fails.append(f"{rel}: 未见 degraded({tag}) 调用")

    if fails:
        for f in fails:
            print("FAIL", f)
        return 2
    print(f"OK 降级留痕通道正常（3 份助手一致、真调用留痕、3 个站点已接线）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
