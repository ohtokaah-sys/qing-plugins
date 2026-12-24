"""价目表 / 标记词 / 策略读取（自 __init__.py 无损搬移，符号清单 17 个）。

搬移范围（原 __init__.py 行号）：L410 `_COST_GATE`；L414-433 `_COST_DEFAULTS`；
L452-453 `_COST_CACHE`；L457-682 `_cost_scripts_dir` / `_cost_lib` / `_cost_ledger_mod` /
`_cost_say` / `_cost_home` / `_cost_policy` / `_cost_mode` / `_cost_profile_mode` /
`_cost_cmd_text` / `_cost_price_table` / `_cost_pricer` / `_COST_INTERNAL_SIGNAL_RE` /
`_cost_markers` / `_cost_marker_in_call`。

逐字节照搬，唯一例外已就地注明：`_cost_scripts_dir` 的 `parents[2]` → `parents[3]`（深一层，解析目标不变）。
本模块只依赖标准库 + 同目录 host_imports（不反向 import 包根）⇒ 无循环导入；`_COST_CACHE` 经 `from ... import`
回填后与包根仍是同一个 dict 对象，状态共享语义不变。
"""
import os
import re
import sys
import time
from pathlib import Path
from typing import Any
from .host_imports import load_host_module

# ---- 以下为自 __init__.py 逐字节搬移的原文（除 _cost_scripts_dir 深度一行外不改写）----

_COST_GATE = "spend-gate"


_COST_DEFAULTS = {
    "mode": None,                       # None ⇒ 回落 gates.spend-gate.mode
    "threshold_cny": 20.0,
    "assume_input_tokens_per_call": 3000,
    "assume_output_tokens_per_call": 800,
    "price_table": "",                  # 空 ⇒ <hermes_home>/state/price_table.yaml
    "max_scale_estimate": 200000,
    "authz_dir": "",                    # 空 ⇒ <hermes_home>/state/authz
    "authz_max_age_seconds": 7200,
    "authz_min_confidence": 0.8,
    "bulk_min_calls": 100,
    "authz_min_version": 4,
    "authz_max_evidence_chars": 120,
    "readonly_prefixes": [
        "grep", "rg", "sed", "awk", "ls", "stat", "wc", "head", "tail", "cat",
        "file", "find", "readlink", "sha256sum", "md5sum", "diff", "jq",
        "git log", "git diff", "git show", "echo", "printf",
    ],
    "profile_mode": {"default": "enforce", "baohe": "enforce"},
}


_COST_CACHE = {"table": (0.0, None), "table_path": "", "ledger": {}, "lib": None, "lib_err": "",
               "lib_err_ts": 0.0, "ledger_err_ts": 0.0, "said": set()}


def _cost_scripts_dir() -> str:
    # 2026-12-24 G3：不再用 parents[3] 自行上溯——统一走 host_imports 的多候选解析
    # （env DG_SCRIPTS_DIR → <repo>/scripts → $HERMES_HOME/scripts）
    from .host_imports import _scripts_dir as _hs
    return _hs()


def _cost_lib(loud: bool = True):
    """惰性导入 gate_lib（台账/策略/告警/熔断）。失败 ⇒ None 并出声一次。"""
    if _COST_CACHE["lib"] is not None:
        return _COST_CACHE["lib"]
    if _COST_CACHE["lib_err"]:
        if time.time() - _COST_CACHE.get("lib_err_ts", 0.0) < 30.0:
            return None
        _COST_CACHE["lib_err"] = ""   # P2 #24：原永久记住失败不可自愈；改 30s TTL 后重试
    try:
        try:
            import gate_lib as _gl  # noqa: WPS433
        except ImportError:
            _gl = load_host_module("gate_lib")
        _COST_CACHE["lib"] = _gl
        return _gl
    except Exception as exc:  # 出声，不静默
    # reason: gate lib 导入失败记入 _COST_CACHE[lib_err] 供上层展示：错误外露，不吞
        _COST_CACHE["lib_err"] = f"{type(exc).__name__}: {exc}"
        _COST_CACHE["lib_err_ts"] = time.time()
        if loud:
            sys.stderr.write(f"[COST-001] gate_lib 不可用（支出闸停判，非放行）：{_COST_CACHE['lib_err']}\n")
        return None


def _cost_ledger_mod():
    """惰性导入 C3 的 cost_ledger（只读复用价目解析与账本查询）。"""
    if _COST_CACHE.get("ledger_mod") is not None:
        return _COST_CACHE["ledger_mod"]
    if _COST_CACHE.get("ledger_err"):
        if time.time() - _COST_CACHE.get("ledger_err_ts", 0.0) < 30.0:
            return None
        _COST_CACHE["ledger_err"] = ""   # P2 #24 同理：TTL 后重试
    try:
        try:
            import cost_ledger as _cl  # noqa: WPS433
        except ImportError:
            _cl = load_host_module("cost_ledger")
        _COST_CACHE["ledger_mod"] = _cl
        return _cl
    except Exception as exc:  # 出声，不静默
    # reason: cost_ledger 导入失败记入 _COST_CACHE[ledger_err] 供上层展示：错误外露，不吞
        _COST_CACHE["ledger_err"] = f"{type(exc).__name__}: {exc}"
        _COST_CACHE["ledger_err_ts"] = time.time()
        sys.stderr.write(f"[COST-001] cost_ledger 不可用（价目不可得 ⇒ 按无法估算处理）："
                         f"{_COST_CACHE['ledger_err']}\n")
        return None


def _cost_say(msg: str) -> None:
    """出声（同文去重，避免刷屏）。"""
    if msg in _COST_CACHE["said"]:
        return
    if len(_COST_CACHE["said"]) > 200:
        _COST_CACHE["said"].clear()
    _COST_CACHE["said"].add(msg)
    try:
        sys.stderr.write(msg.rstrip() + "\n")
    except Exception:
    # reason: 写 stderr 失败（下游管道已关闭/SIGPIPE）与本次判定无关：成本表已算完，输出失败不改变裁决
        pass


def _cost_home() -> Path:
    lib = _cost_lib(loud=False)
    home = getattr(lib, "_HOME", None) if lib else None
    if not home:
        home = os.environ.get("HERMES_HOME") or os.path.join(os.path.expanduser("~"), ".hermes")  # canonical HERMES_HOME fallback (gate_lib._HOME unavailable)
    return Path(str(home)).expanduser()


def _cost_policy() -> dict:
    """policy.cost + gates.spend-gate 合并成一份判据参数。"""
    pol = dict(_COST_DEFAULTS)
    lib = _cost_lib()
    raw, gate_cfg = {}, {}
    if lib is not None:
        try:
            full = lib.load_policy() or {}
            raw = full.get("cost") or {}
            gate_cfg = (full.get("gates") or {}).get(_COST_GATE) or {}
        except Exception as exc:
        # reason: 读失败留痕 + 打标 _rule_error（2026-12-13 KL-02 修）：不再用默认值假装判据正常，
        #         交 cost_verify 按 fail-closed 处置（带付费信号才拦，避免锁死修复入口）
            pol["_rule_error"] = f"{type(exc).__name__}: {exc}"
            _cost_say(f"[COST-001] 读 policy 失败（判据不可用）：{type(exc).__name__}: {exc}")
    for k, v in raw.items():
        if v is not None:
            pol[k] = v
    if pol.get("mode") is None:
        pol["mode"] = gate_cfg.get("mode", "shadow")
    pol["_daily_block_limit"] = int(gate_cfg.get("daily_block_limit",
                                                 raw.get("daily_block_limit", 5)) or 5)
    try:
        if lib is not None and lib.global_switch_off():
            pol["mode"] = "off"
    except Exception:
    # reason: 读全局开关失败时保持收费判定（不改 mode=off）：默认按更严的方向走，宁可多拦一次成本提示
        pass
    return pol


def _cost_mode(pol: dict) -> str:
    m = str(pol.get("mode") or "shadow").strip().lower()
    if m in ("off", "disabled", "0", "false"):
        return "off"
    if m in ("live", "enforce", "on", "block", "1", "true"):
        return "live"
    return "shadow"          # 未知取值一律影子，不许因配置写错变成放行


def _cost_profile_mode(pol: dict, profile: str) -> str:
    table = pol.get("profile_mode") or {}
    val = str(table.get(profile, table.get("*", "ledger_only"))).lower()
    return "enforce" if val in ("enforce", "live", "on", "true") else "ledger_only"


def _cost_cmd_text(tool_name: str, args: Any) -> str:
    if not isinstance(args, dict):
        return ""
    for key in ("command", "cmd", "code", "script", "shell", "input"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            return val
    return ""


def _cost_price_table(pol: dict) -> dict:
    """价目表：policy 指定 > 本 profile > 共享默认（跨 profile 只有一份价目表）。"""
    p = str(pol.get("price_table") or "").strip()
    if p:
        path = Path(os.path.expanduser(p))
    else:
        cands = [_cost_home() / "state" / "price_table.yaml"]
        real = (os.environ.get("HERMES_REAL_HOME") or "").strip()
        if real:
            cands.append(Path(real) / ".hermes" / "state" / "price_table.yaml")
        # 2026-12-24 G3：删掉 Path(expanduser("~/.hermes"))/state/price_table.yaml 候选——
        # HERMES_HOME 已设（非 default profile / 陌生 HOME）时它会读「另一个 profile」的表（跨环境污染）
        path = next((c for c in cands if c.is_file()), cands[0])
    try:
        mtime = os.path.getmtime(path)
    except OSError:
        mtime = -1.0
    c_mtime, c_tbl = _COST_CACHE["table"]
    if c_tbl is not None and c_mtime == mtime and _COST_CACHE["table_path"] == str(path):
        return c_tbl
    cl = _cost_ledger_mod()
    tbl = None
    if cl is not None:
        try:
            tbl = cl.load_table(path)
        except BaseException as exc:   # load_table 用 SystemExit 报错
        # reason: 仅记录日志，不改变后续流程（旁路降级）
            _cost_say(f"[COST-001] 价目表读取失败（{path}）：{exc}")
            tbl = None
    if tbl is None:
        return {}
    _COST_CACHE["table"] = (mtime, tbl)
    _COST_CACHE["table_path"] = str(path)
    return tbl


def _cost_pricer(pol: dict):
    cl = _cost_ledger_mod()
    tbl = _cost_price_table(pol)
    if cl is None or not tbl:
        return None, {}
    try:
        return cl.Pricer(tbl), tbl
    except Exception as exc:
    # reason: 仅记录日志，不改变后续流程（旁路降级）
        _cost_say(f"[COST-001] Pricer 构造失败：{type(exc).__name__}: {exc}")
        return None, {}


def _internal_hosts_alt() -> str:
    """内网主机名清单**不进公开仓**：从环境变量 `DG_INTERNAL_HOSTS`（逗号/空白分隔）
    或本地文件 `~/.hermes/config/intranet_hosts.txt` 读取，转成正则分支。

    2026-12-15（外部评审红项）：本文件原先直写雇主内网域名，属公开仓不可接受的实义残留；
    改为「配置驱动 + 默认空」。缺配置时，内网判定退化为 `intranet|内网` 关键字与固定局域网端点，
    后果是内网调用可能按外网计价（偏贵）⇒ 偏保守，属 fail-closed 方向。
    """
    raw = os.environ.get("DG_INTERNAL_HOSTS", "")
    if not raw:
        try:
            raw = (Path(os.environ.get("HERMES_HOME") or os.path.join(os.path.expanduser("~"), ".hermes"))  # canonical HERMES_HOME fallback (was expanduser("~")/".hermes", ignored HERMES_HOME)
                   / "config" / "intranet_hosts.txt").read_text(encoding="utf-8")
        except OSError:
            raw = ""
    hosts = [h.strip() for h in re.split(r"[,\s]+", raw) if h.strip()]
    return "|".join(re.escape(h) for h in hosts)


_INTERNAL_HOSTS_ALT = _internal_hosts_alt()
_COST_INTERNAL_SIGNAL_RE = re.compile(
    "(" + (_INTERNAL_HOSTS_ALT + "|" if _INTERNAL_HOSTS_ALT else "")
    + r"custom:hn-(ds|model-alt|audit-model)|127\.0\.0\.1:8081|"
    r"HN_(llm|model-alt|audit-model)_KEY|runner_local|intranet|内网)", re.I)


def _cost_markers(pol: dict) -> list:
    """从价目表的 host / model / alias 生成触发标记（长串优先，模型可能多归属）。

    返回 [(marker, {"kind":…, "classes":[…]})]。
    """
    cached = _COST_CACHE.get("markers")
    tbl = _cost_price_table(pol)
    if cached and _COST_CACHE.get("markers_tbl") == id(tbl):
        return cached
    marks = _cost_collect_marks(tbl)
    out = sorted(marks.items(), key=lambda kv: -len(kv[0]))
    _COST_CACHE["markers"] = out
    _COST_CACHE["markers_tbl"] = id(tbl)
    return out


def _cost_collect_marks(tbl: dict) -> dict:
    """host / provider / model(+alias) 三类标记 → {marker: {"kind", "classes"}}。"""
    marks = {}
    attr = tbl.get("attribution") or {}
    for host, cls in (attr.get("hosts") or {}).items():
        _cost_add_marker(marks, host, "host", str(cls))
    for prov, cls in (attr.get("providers") or {}).items():
        prov = str(prov)
        if prov.startswith("custom:") or len(prov) < 10:
            continue                      # 路由名/过短词（如 llm）不作触发词
        _cost_add_marker(marks, prov, "provider", str(cls))
    for ent in (tbl.get("prices") or []):
        if ent.get("internal"):
            cls = "internal"
        elif str(ent.get("scope") or "") == "enterprise_site_license":
            cls = "enterprise_site_license"
        else:
            cls = "external_paid"
        _cost_add_marker(marks, ent.get("model"), "model", cls)
        for al in (ent.get("aliases") or []):
            _cost_add_marker(marks, al, "model", cls)
    return marks


def _cost_add_marker(marks: dict, marker, kind: str, cls: str) -> None:
    """登记一个触发标记（空标记忽略；同一标记可多归属多个 class）。"""
    marker = str(marker or "").strip().lower()
    if not marker:
        return
    slot = marks.setdefault(marker, {"kind": kind, "classes": []})
    if cls not in slot["classes"]:
        slot["classes"].append(cls)


def _cost_marker_in_call(text: str, marker: str, kind: str) -> bool:
    """标记必须出现在**调用位置**才算数（30 天回放实测：裸子串把「编辑脚本里提到模型名」
    全判成外网调用，35/35 命中全是误报 ⇒ 精度铁律：宁可漏，不可把只读脚本判成付费）。"""
    esc = re.escape(marker)
    if kind != "host" and re.search(r"--model[\s=]+['\"]?" + esc + r"(?![\w.-])", text, re.I):
        return True                                    # CLI：--model NAME
    if re.search(r"https?://" + esc + r"(?![\w.-])", text, re.I):
        return True                                    # 端点：https://HOST/...
    low_marker = marker.lower()
    for line in text.splitlines():                     # SDK/JSON：同一行内有端点或客户端
        if low_marker in line.lower() and re.search(
                r"https?://|OpenAI\(|requests\.|httpx|urlopen|"
                r"/chat/completions|/embeddings|/images/|anthropic", line, re.I):
            return True
    return False
