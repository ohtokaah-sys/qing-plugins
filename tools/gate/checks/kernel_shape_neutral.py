"""checks/kernel_shape_neutral.py — T12-6b：内核形状中立（阻断）。

扫描面：`tools/**`（含根级 tools/*.py）与 `packages/**` 的代码/配置（T12-9）（.py/.json/.yaml/.yml/.sh），
排除 `*_selftest.py`、任何 `tests/` 目录、`__pycache__`、`.bak*` 与 fixture 目录。
断言不出现部署形状字面（全部从当前 policy 推导，检查器自身不含部署名）：
  · profile 名（policy.profile）
  · 本仓 slug / owner / repo 名（policy.repo.slug）
  · 契约 CI job 名（policy.contract.required_ci_jobs；按字符串值/`ci:`/`gha:` 结构判定）
  · 契约生产资产片段（policy.contract.production_assets；含完整名与可辨识词干）
生产资产若写作宿主通用 `~/.hermes/<asset>`（产品插件运行时数据）不视为内核硬编码。
policy 缺/坏 → UNVERIFIED rc2（fail-closed）；命中 → FAIL rc1；干净 → PASS rc0。
"""
import ast
import json
import os
import re

from .. import checkpolicy
from .. import policy as policy_mod

GATE_CONTRACT = {
    "id": "kernel.shape_neutral",
    "consumes": ["gate-policy.json", "profile"],
    "requires": [],
    "selftest": "tools.gate.t12fix6b_selftest:main",
    "alive_probe": "injected repo slug / CI job name / production asset -> fail",
    "blocking": True,
    "profile_required": False,
}

SCAN_ROOTS = ("tools", "packages")   # T12-9：扩到 tools/**（含根级 tools/*.py）
SCAN_EXTS = (".py", ".json", ".yaml", ".yml", ".sh")
SKIP_DIRS = {"__pycache__", ".git", "tests", "fixtures", "fixture", ".pytest_cache"}
# T12-9：显式排除 CI 编排/契约工具自身（"evidence" 等 job 名就是它们的领域词汇，不是部署形状硬编码）；
# 范围窄到 3 个具体文件，不改目录级口径。其余 tools/**（含根级）照扫。
SKIP_ORCH_FILES = {"tools/ci_contract.py", "tools/conformance_guard.py", "tools/evidence.py"}
_GENERIC_STEMS = {"state", "metadata", "chunks", "results", "skills", "index", "faiss"}
_HOST_PREFIX = ".hermes/"


def _shape_from_raw(raw):
    repo = raw.get("repo") if isinstance(raw.get("repo"), dict) else {}
    slug = str(repo.get("slug") or "").strip()
    names = []
    if slug:
        names.append(slug)
        names += [x for x in slug.split("/") if len(x) >= 3]
    prof = raw.get("profile")
    contract = raw.get("contract") if isinstance(raw.get("contract"), dict) else {}
    jobs = [str(x) for x in (contract.get("required_ci_jobs") or []) if str(x).strip()]
    assets = [str(x) for x in (contract.get("production_assets") or []) if str(x).strip()]
    return {"profile": str(prof) if isinstance(prof, str) and prof else "",
            "names": sorted(set(names), key=len, reverse=True),
            "ci_jobs": sorted(set(jobs), key=len, reverse=True),
            "assets": sorted(set(assets), key=len, reverse=True)}


def _policy_shape(root):
    """→ (shape|None, err)。shape={profile, names, ci_jobs, assets}，全部来自 policy。"""
    p = checkpolicy.resolve(root)
    try:
        obj = json.loads(open(p, encoding="utf-8").read())
    except Exception as exc:  # noqa: BLE001  # reason: 读不到/坏 JSON → fail-closed
        return None, "policy-unreadable: %r" % (exc,)
    pol, rc, errs = policy_mod.load_status(p)
    if rc != 0 or pol is None:
        return None, "policy-invalid: %s" % "; ".join(errs)[:160]
    return _shape_from_raw(pol.raw if isinstance(pol.raw, dict) else obj), ""


def _scan_files(root):
    out = []
    for base in SCAN_ROOTS:
        top = os.path.join(root, base)
        if not os.path.isdir(top):
            continue
        for dp, dn, fn in os.walk(top):
            dn[:] = [d for d in dn if d not in SKIP_DIRS]
            for f in fn:
                if not f.endswith(SCAN_EXTS) or f.endswith("_selftest.py") or ".bak" in f:
                    continue
                if os.path.relpath(os.path.join(dp, f), root).replace(os.sep, "/") in SKIP_ORCH_FILES:
                    continue
                if f.startswith("test_") or f.endswith("_test.py"):
                    continue
                p = os.path.join(dp, f)
                out.append(os.path.relpath(p, root).replace(os.sep, "/"))
    return sorted(out)


def _asset_fragments(asset):
    """完整资产 + 可辨识词干（排除 state/metadata 等通用词，避免把宿主运行时文件当部署形状）。"""
    frags = [asset]
    stem = asset.rsplit(".", 1)[0] if "." in asset else asset
    if len(stem) >= 5 and stem.lower() not in _GENERIC_STEMS:
        frags.append(stem)
    return frags


def _skip_host_asset(line, start, asset):
    """宿主通用 ~/.hermes/<asset>（产品插件运行时数据）不算内核硬编码。"""
    if asset.rsplit(".", 1)[-1].lower() in ("db", "sqlite", "sqlite3"):
        return start >= len(_HOST_PREFIX) and line[start - len(_HOST_PREFIX):start] == _HOST_PREFIX
    return False


def _ns_line_hits(rel, low_lines, ns_tokens):
    hits = []
    for i, line in enumerate(low_lines, 1):
        for tok in ns_tokens:
            if tok and tok.lower() in line:
                hits.append("%s:%d:namespace:%s" % (rel, i, tok))
                break
    return hits


def _line_asset_hit(line, assets):
    for asset in assets:
        for frag in _asset_fragments(asset):
            j = line.find(frag)
            if j >= 0 and not _skip_host_asset(line, j, asset):
                return "production_asset:%s" % frag
    return None


def _asset_line_hits(rel, text, assets):
    hits = []
    for i, line in enumerate(text.splitlines(), 1):
        frag = _line_asset_hit(line, assets)
        if frag:
            hits.append("%s:%d:%s" % (rel, i, frag))
    return hits


def _raw_hits(rel, text, shape):
    """命名空间 + 生产资产：原文子串扫描（含注释/字符串，宁多不漏）。"""
    ns_tokens = [shape["profile"]] + shape["names"]
    return _ns_line_hits(rel, text.lower().splitlines(), ns_tokens) + _asset_line_hits(rel, text, shape["assets"])


def _docstring_nodes(tree):
    s = set()
    for n in ast.walk(tree):
        if isinstance(n, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and n.body:
            first = n.body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant):
                s.add(id(first.value))
    return s


def _key_ctx_nodes(tree):
    s = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Dict):
            s.update(id(k) for k in n.keys)
        elif isinstance(n, ast.Subscript) and isinstance(n.slice, ast.Constant):
            s.add(id(n.slice))
        elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) \
                and n.func.attr in ("get", "setdefault", "pop") and n.args \
                and isinstance(n.args[0], ast.Constant):
            s.add(id(n.args[0]))
    return s


def _py_string_values(text):
    """AST 取非 dict-key、非 docstring 的字符串常量值；解析失败 → None（调用方退化原文扫描）。"""
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return None
    skip = _docstring_nodes(tree) | _key_ctx_nodes(tree)
    return [n.value for n in ast.walk(tree)
            if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in skip]


def _ci_hit(v, jobs):
    for job in jobs:
        if v == job or v == "ci:" + job or v.startswith("ci:" + job + ":") \
                or v == "gha:" + job or v.startswith("gha:" + job + "["):
            return job
    return None


def _json_string_values(obj, out=None):
    """递归取 JSON 字符串值（跳过 key）。"""
    out = out if out is not None else []
    if isinstance(obj, dict):
        for v in obj.values():
            _json_string_values(v, out)
    elif isinstance(obj, list):
        for v in obj:
            _json_string_values(v, out)
    elif isinstance(obj, str):
        out.append(obj)
    return out


def _structured_ci_hits(rel, relpath, text, jobs):
    if not jobs:
        return []
    if relpath.endswith(".py"):
        vals = _py_string_values(text)
        if vals is None:
            vals = re.findall(r'["\']([^"\']+)["\']', text)
    elif relpath.endswith(".json"):
        try:
            vals = _json_string_values(json.loads(text))
        except ValueError:
            vals = re.findall(r'["\']([^"\']+)["\']', text)
    else:
        vals = re.findall(r'["\']([^"\']+)["\']', text)
    hits = []
    for v in vals:
        job = _ci_hit(v, jobs)
        if job:
            hits.append("%s:ci_job:%s" % (rel, job))
    return hits


def run(repo_root="."):
    cid = GATE_CONTRACT["id"]
    root = os.path.abspath(repo_root)
    shape, err = _policy_shape(root)
    if shape is None:
        return {"id": cid, "status": "unverified", "rc": 2, "detail": err, "fields": []}
    files = _scan_files(root)
    hits = []
    for rel in files:
        p = os.path.join(root, rel)
        try:
            text = open(p, encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        hits.extend(_raw_hits(rel, text, shape))
        for h in _structured_ci_hits(rel, rel, text, shape["ci_jobs"]):
            hits.append(h)
    hits = sorted(set(hits))
    if hits:
        return {"id": cid, "status": "fail", "rc": 1,
                "detail": "kernel shape literals: %s" % "; ".join(hits[:8])[:280],
                "fields": hits[:40]}
    return {"id": cid, "status": "pass", "rc": 0,
            "detail": "kernel neutral: %d files scanned; 0 schema shape literals" % len(files),
            "fields": []}
