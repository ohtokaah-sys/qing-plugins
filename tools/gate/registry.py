"""registry.py — 检查器自动发现（单一真源 = checks/*.py 的 GATE_CONTRACT；T4b4b AUD-07 严格化）。

严格化：spec_from_file_location 按文件加载（不受 import 缓存/候选目录影响）；blocking 必须 bool；
selftest 指针 "module:func" 必须可解析；run 签名必须可用；`_` 前缀文件不静默跳过（除 __init__.py）；重复 id 红。
"""
import importlib
import importlib.util
import inspect
import json
import os
import sys
import tempfile

from . import proc as proc_mod

REQUIRED_KEYS = ("id", "consumes", "requires", "selftest", "alive_probe", "blocking", "profile_required")
# R17-B3：发现期隔离探针超时（候选检查器可 os._exit(0) 杀进程 → 无结果 JSON → fail-closed）
PROBE_TIMEOUT_S = 120
_PROBE_CODE = ("import sys; from tools.gate.registry import _probe_main; "
               "sys.exit(_probe_main(sys.argv[1:]))")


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


def _pkg_root():
    """tools/gate/registry.py 所在仓库根（子进程 cwd / 导入 tools.gate 用）。"""
    return os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _probe_main(argv=None):
    """R17-B3：隔离子进程内加载候选检查器 + 契约校验，结构化结果写 argv[2] 文件。

    候选代码 os._exit(0) 会杀本进程 → 结果文件为空 → 父进程 fail-closed。
    """
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) < 3:
        return 2
    path, modname, out_path = argv[0], argv[1], argv[2]
    try:
        mod = _load_module(path, modname)
    except BaseException as e:  # noqa: BLE001  # reason: 候选模块可 raise SystemExit/KeyboardInterrupt → 转 error fail-closed
        payload = {"ok": False, "error": "import error: %r" % (e,)}
    else:
        try:
            c, err = _contract_of(mod)
        except BaseException as e:  # noqa: BLE001  # reason: 契约校验期（含 selftest 指针 import）候选代码可提前退出
            payload = {"ok": False, "error": "contract error: %r" % (e,)}
        else:
            if err:
                payload = {"ok": False, "error": err}
            else:
                try:
                    json.dumps(c, ensure_ascii=True)
                except (TypeError, ValueError) as e:
                    payload = {"ok": False, "error": "contract error: not JSON-serializable: %r" % (e,)}
                else:
                    payload = {"ok": True, "contract": c}
    try:
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=True)
    except OSError:
        return 2
    return 0


def _probe_one(path, modname):
    """子进程隔离发现单个检查器 → (contract|None, err|None)。无有效 JSON/非0/os._exit → error。

    P2-01：start_new_session 独立会话 + 超时 killpg 回收整棵进程树（proc.run_with_group_kill）
    ——候选检查器可 spawn 孙进程，subprocess.run 超时只杀直接子进程会留 PPID=1 孤儿。
    """
    fd, out_path = tempfile.mkstemp(prefix="gate_disc_", suffix=".json")
    os.close(fd)
    try:
        r = proc_mod.run_with_group_kill(
            [sys.executable, "-c", _PROBE_CODE, path, modname, out_path],
            _pkg_root(), dict(os.environ), PROBE_TIMEOUT_S)
        if r["spawn_error"] is not None:
            return None, "import error: discovery probe spawn failed: %s" % (r["spawn_error"],)
        if r["timed_out"]:
            return None, "import error: discovery probe timeout >%ds" % PROBE_TIMEOUT_S
        try:
            with open(out_path, "r", encoding="utf-8") as f:
                raw = f.read()
        except OSError:
            raw = ""
        data = None
        try:
            data = json.loads(raw) if raw.strip() else None
        except ValueError:
            data = None
        if not isinstance(data, dict):
            tail = ((r["out"] or "") + (r["err"] or ""))[-120:]
            return None, ("import error: discovery probe no valid JSON (rc=%s, out=%r)"
                          % (r["rc"], tail))
        if r["rc"] == 0 and data.get("ok") is True and isinstance(data.get("contract"), dict):
            return data["contract"], None
        msg = str(data.get("error") or "discovery probe reported failure")
        if r["rc"] != 0:
            msg += " (probe rc=%s)" % (r["rc"],)
        return None, msg
    finally:
        try:
            os.unlink(out_path)
        except OSError:
            pass


def discover(directory=None):
    """扫描 checks/*.py（隔离探针加载 + 契约校验）→ {"checks": [...], "errors": [...]}。"""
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
            c, err = _probe_one(os.path.join(d, fn), modname)
        except BaseException as e:  # noqa: BLE001  # reason: 发现期任何异常 → error fail-closed，不让进程以 0 退出
            c, err = None, "import error: %r" % (e,)
        if err or not isinstance(c, dict):
            errors.append("%s: %s" % (fn, err or "import error: discovery probe returned no contract"))
            continue
        out.append({"file": "tools/gate/checks/" + fn, "module": modname, "contract": c})
    ids = [e["contract"]["id"] for e in out]
    dups = sorted({i for i in ids if ids.count(i) > 1})
    if dups:
        errors.append("duplicate check ids: %r" % (dups,))
    return {"checks": out, "errors": errors}


def check_ids():
    return sorted(e["contract"]["id"] for e in discover()["checks"])
