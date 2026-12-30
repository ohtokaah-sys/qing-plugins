"""run_guards.py — T13 B1：runner 前置守卫（跨树/超时覆盖契约）与 error→UNVERIFIED 折顶 reason。"""
import os

from . import timeouts as timeouts_mod
from .verdict import ERROR, UNVERIFIED


def preflight(result, repo_root, pkg_root):
    """跨树 fail-closed + GATE_CHECK_TIMEOUT 契约校验。返回 (override|None, handled|bool)。"""
    if os.path.realpath(pkg_root) != os.path.realpath(repo_root):
        msg = "cross-tree --repo rejected (fail-closed): runner package root %s != repo %s" % (pkg_root, repo_root)
        result.update(errors=[msg], rc=2, counts={"pass": 0, "fail": 0, "unverified": 0, "error": 1, "skip": 0})
        result["items"].append({"id": "cross-tree", "kind": "meta", "status": ERROR, "rc": 3, "detail": msg})
        return None, True
    ov, err = timeouts_mod.resolve_override(os.environ.get("GATE_CHECK_TIMEOUT"))
    if not err:
        return ov, False
    result["errors"] = [err]
    result["items"].append({"id": "timeout-config", "kind": "meta", "status": UNVERIFIED, "rc": 2, "detail": err})
    result["counts"] = {"pass": 0, "fail": 0, "unverified": 1, "error": 0, "skip": 0, "advisory": 0}
    result["not_executed"] = 0
    result["rc"] = 2
    return None, True


def fold_error_reason(result):
    """checker timeout/error → 顶层 UNVERIFIED rc=2 的 structured reason（保留 timeout 字样）。"""
    errs = [x for x in result.get("items", []) if x.get("status") == ERROR]
    if not errs:
        return
    txt = "; ".join("%s:%s" % (x.get("id"), x.get("detail", "")) for x in errs)[:400]
    result["errors"].append("checker-error folded to UNVERIFIED rc=2: " + txt)
