"""registry.py — 检查器自动发现（单一真源 = checks/*.py 的 GATE_CONTRACT；T4b4b AUD-07 严格化）。

严格化：spec_from_file_location 按文件加载（不受 import 缓存/候选目录影响）；blocking 必须 bool；
selftest 指针 "module:func" 必须可解析；run 签名必须可用；`_` 前缀文件不静默跳过（除 __init__.py）；重复 id 红。
"""
import importlib
import importlib.util
import inspect
import os
import sys

REQUIRED_KEYS = ("id", "consumes", "requires", "selftest", "alive_probe", "blocking", "profile_required")


def checks_dir():
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "checks")


class CheckLoadError(Exception):
    """R16-S1：候选检查器模块加载期失败（含 SystemExit/KeyboardInterrupt 提前退出）。"""


def _load_module(path, modname):
    spec = importlib.util.spec_from_file_location(modname, path)
    if spec is None or spec.loader is None:
        raise CheckLoadError("cannot build spec for %s" % path)
    mod = importlib.util.module_from_spec(spec)
    prev = sys.modules.get(modname)
    sys.modules[modname] = mod
    try:
        spec.loader.exec_module(mod)
    except BaseException as e:  # noqa: BLE001  # reason: R16-S1 候选模块可 raise SystemExit/KeyboardInterrupt → 转 error fail-closed，不让进程以 0 退出
        # 清理半初始化残留（exec_module 直调不经 import 机制，不会自动移除）
        if prev is None:
            sys.modules.pop(modname, None)
        else:
            sys.modules[modname] = prev
        raise CheckLoadError("module load raised %r" % (e,)) from e
    return mod


def _pointer_ok(ptr):
    if not isinstance(ptr, str) or ":" not in ptr:
        return False
    modname, _, func = ptr.partition(":")
    if not modname or not func:
        return False
    try:
        m = importlib.import_module(modname)
    except BaseException:  # noqa: BLE001  # reason: R16-S1 指针模块可 raise SystemExit/KeyboardInterrupt → 判指针不可解析
        sys.modules.pop(modname, None)
        return False
    return callable(getattr(m, func, None))


def _run_sig_ok(run):
    if not callable(run):
        return False
    try:
        sig = inspect.signature(run)
    except (TypeError, ValueError):
        return False
    params = list(sig.parameters.values())
    return any(p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD, p.VAR_POSITIONAL) for p in params)


def _contract_of(mod):
    """契约严格校验（AUD-07）；返回 (contract, err)。"""
    c = getattr(mod, "GATE_CONTRACT", None)
    if not isinstance(c, dict):
        return None, "missing GATE_CONTRACT"
    miss = [k for k in REQUIRED_KEYS if k not in c]
    if miss:
        return None, "contract missing keys %r" % (miss,)
    if not isinstance(c.get("blocking"), bool):
        return None, "blocking must be bool, got %r" % (c.get("blocking"),)
    cid = c.get("id")
    if not isinstance(cid, str) or not cid.strip():
        return None, "id must be non-empty str, got %r" % (cid,)
    err = _contract_meta_err(c)
    if err:
        return None, err
    if not _run_sig_ok(getattr(mod, "run", None)):
        return None, "run(repo_root) missing/bad signature"
    return c, None


def _contract_meta_err(c):
    """契约元数据校验（consumes/requires/selftest/alive_probe + T5c1 scope/execution）。返回 err 或 None。"""
    for k in ("consumes", "requires"):
        v = c.get(k)
        if not isinstance(v, list) or any(not isinstance(x, str) for x in v):
            return "%s must be list[str], got %r" % (k, v)
    if not _pointer_ok(c.get("selftest")):
        return "selftest pointer unresolvable: %r" % (c.get("selftest"),)
    ap = c.get("alive_probe")
    if not isinstance(ap, str) or not ap.strip():
        return "alive_probe must be non-empty str"
    # T5c1：可选执行面元数据（缺省 control）；scope=control|data，execution=control|subject（data 只读 subject，不执行候选代码）
    sc = c.get("scope", "control")
    ex = c.get("execution", "control")
    if sc not in ("control", "data"):
        return "scope must be control|data, got %r" % (sc,)
    if ex not in ("control", "subject"):
        return "execution must be control|subject, got %r" % (ex,)
    if sc == "data" and ex != "subject":
        return "scope=data requires execution=subject"


def discover(directory=None):
    """扫描 checks/*.py（文件路径加载）→ {"checks": [...], "errors": [...]}。"""
    d = directory or checks_dir()
    out, errors = [], []
    if not os.path.isdir(d):
        return {"checks": [], "errors": ["checks dir missing: %s" % d]}
    for fn in sorted(os.listdir(d)):
        if not fn.endswith(".py") or fn == "__init__.py":
            continue
        if fn.startswith("_"):
            errors.append("underscore-prefixed module not allowed in checks/: %s" % fn)
            continue
        modname = "tools.gate.checks." + fn[:-3]
        try:
            mod = _load_module(os.path.join(d, fn), modname)
        except BaseException as e:  # noqa: BLE001  # reason: R16-S1 发现期候选模块可 raise SystemExit/KeyboardInterrupt（逃逸会让 manifest --check 以 0 退出）
            sys.modules.pop(modname, None)
            errors.append("%s: import error: %r" % (fn, e))
            continue
        try:
            c, err = _contract_of(mod)
        except BaseException as e:  # noqa: BLE001  # reason: R16-S1 契约校验期（含 selftest 指针 import）不得被候选代码提前退出
            sys.modules.pop(modname, None)
            errors.append("%s: contract error: %r" % (fn, e))
            continue
        if err:
            errors.append("%s: %s" % (fn, err))
            continue
        out.append({"file": "tools/gate/checks/" + fn, "module": modname, "contract": c})
    ids = [e["contract"]["id"] for e in out]
    dups = sorted({i for i in ids if ids.count(i) > 1})
    if dups:
        errors.append("duplicate check ids: %r" % (dups,))
    return {"checks": out, "errors": errors}


def check_ids():
    return sorted(e["contract"]["id"] for e in discover()["checks"])
