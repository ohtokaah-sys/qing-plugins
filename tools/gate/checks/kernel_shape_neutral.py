"""checks/kernel_shape_neutral.py — T12-6b：内核形状中立（阻断）。

扫描面：`tools/**`（含根级 tools/*.py）与 `packages/**` 的代码/配置（T12-9）（.py/.json/.yaml/.yml/.sh），
排除 `*_selftest.py`、任何 `tests/` 目录、`__pycache__`、`.bak*` 与 fixture 目录。
（测试/自测/夹具文件豁免是已知口径，见 KNOWN_LIMITS.md「kernel.shape_neutral」条目：
夹具必须能注入部署形状字面来验证本检查器，故 test_* / *_test.py / *_selftest.py / tests/ / fixtures/ 不扫。）
断言不出现部署形状字面（全部从当前 policy 推导，检查器自身不含部署名）：
  · profile 名（policy.profile）
  · 本仓 slug / owner / repo 名（policy.repo.slug）
  · 契约 CI job 名（policy.contract.required_ci_jobs；按字符串值/`ci:`/`gha:` 结构判定；
    T13-B5 起 dict key / docstring / JSON key 位置同样检出，不再跳过）
  · 契约生产资产片段（policy.contract.production_assets；含完整名与可辨识词干）
生产资产若写作宿主通用 `~/.hermes/<asset>`（产品插件运行时数据）不视为内核硬编码。
T13-B5（5-N1）：原 `SKIP_ORCH_FILES` 整文件豁免已关闭，改为 token 级窄 allowlist
（`TOKEN_ALLOWLIST`：仅放行指定文件里的领域词 `evidence`/`full`）；同文件里的
slug/owner/profile/生产资产/其它 CI job 名照常扫描。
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
# T13-B5（5-N1）：关闭原 SKIP_ORCH_FILES 三文件整体豁免；改为 token 级窄 allowlist。
# 条目语义：(repo 相对路径, 维度, 字面) —— 只放行该文件里该维度的这个字面词。
# 仅覆盖 ci_job 维度的领域词 "evidence"（记录/清单字段名、make target、CLI 参数）与
# kl01 的模式名 "full"；同文件的 slug/owner/profile/生产资产/其它 CI job 名照常检出。
# 理由与数量见 迭代13_R13-b5_report.md（真实仓库合法命中逐文件计数）。
# 注：token 字面在本文件内用字符串拼接保存——本检查器自身也在扫描面内，直接写完整字面
# 会让它的字符串常量被 _ci_hit 命中（自引用），拼接后 AST 里只有片段常量，不构成自豁免。
_EVIDENCE = "evi" + "dence"
_FULL = "fu" + "ll"
TOKEN_ALLOWLIST = {
    ("tools/ci_contract.py", "ci_job", _EVIDENCE),
    ("tools/conformance_guard.py", "ci_job", _EVIDENCE),
    ("tools/evidence.py", "ci_job", _EVIDENCE),
    ("tools/gate/manifest.py", "ci_job", _EVIDENCE),                  # manifest 记录字段名 "evidence"
    ("tools/gate/matrix_check.py", "ci_job", _EVIDENCE),              # 矩阵字段名 "evidence"
    ("tools/gate/portability_matrix.json", "ci_job", _EVIDENCE),      # 矩阵条目字段名 "evidence"
    ("tools/gate/portability_matrix.baseline.json", "ci_job", _EVIDENCE),  # 同上（基线）
    ("tools/kl01_wide_except_diff.py", "ci_job", _FULL),              # 模式名 dict key "full"
}
# 测试/自测/夹具文件豁免（保留，写进 KNOWN_LIMITS）：夹具要注入部署形状字面来验证本检查器。
SKIP_FILE_PREFIXES = ("test_",)
SKIP_FILE_SUFFIXES = ("_test.py", "_selftest.py")
_GENERIC_STEMS = {"state", "metadata", "chunks", "results", "skills", "index", "faiss"}
_HOST_PREFIX = ".hermes/"

# R15-B5b（eval8 F-01 P1）：slug/profile 里的「通用英文词」不是部署形状。
# 判据（可解释 token 策略）：把 slug 分量按 [-_.] 拆成子词，长度 ≥3 的子词**全部**落在下面
# 这张通用词表里 → 该分量只是领域通用词（policy/core/tools/app/gate/widget/acme…），
# 不作为 kernel 形状字面去 grep；完整 slug 也仅在含 ≥1 个非通用子词时才扫（两个分量都
# 是通用词/纯占位的 slug 不是任何真仓的部署身份）。真身份子词仍在即照扫完整串 + 该分量：
# 本仓 owner/repo/profile 字面全部保留拦红；「通用 owner + 本仓 repo 名」「本仓 owner + 通用
# repo 名」两种混搭也仍红（真实部署字面未放宽）。profile 同规则（本仓 profile 保留，default/acme 不算）。
# 注：本文件也在扫描面内，注释里不得写本仓真实部署字面（否则自命中）。
GENERIC_SHAPE_TOKENS = frozenset({
    "policy", "policies", "app", "application", "check", "checks", "gate", "gates",
    "tools", "tool", "test", "tests", "main", "api", "example", "examples", "core",
    "demo", "build", "widget", "acme", "src", "lib", "package", "packages", "plugin",
    "plugins", "repo", "project", "service", "services", "server", "client", "web",
    "cli", "common", "util", "utils", "docs", "doc", "template", "sample", "sandbox",
    "default", "dev", "prod", "staging", "production", "local", "public", "private",
})   # 注：这些词在核代码里是领域词汇，不能当「身份证据」；小写、按子词整词比对。


def _shape_token_significant(part):
    """slug/profile 分量是否含非通用英文子词（=真部署身份证据）。"""
    low = str(part or "").strip().lower()
    if not low:
        return False
    subs = [s for s in re.split(r"[-_.]", low) if s and len(s) >= 3]
    if not subs:
        return low not in GENERIC_SHAPE_TOKENS
    return any(s not in GENERIC_SHAPE_TOKENS for s in subs)


def _shape_from_raw(raw):
    repo = raw.get("repo") if isinstance(raw.get("repo"), dict) else {}
    slug = str(repo.get("slug") or "").strip()
    names = []
    if slug:
        parts = [x.strip() for x in slug.split("/") if x.strip()]
        # R15-B5b：完整 slug 只在含真身份子词时扫；通用占位名（acme/widget）不扫。
        if any(_shape_token_significant(x) for x in parts):
            names.append(slug)
        names += [x for x in parts if len(x) >= 3 and _shape_token_significant(x)]
    prof = raw.get("profile")
    contract = raw.get("contract") if isinstance(raw.get("contract"), dict) else {}
    jobs = [str(x) for x in (contract.get("required_ci_jobs") or []) if str(x).strip()]
    assets = [str(x) for x in (contract.get("production_assets") or []) if str(x).strip()]
    return {"profile": str(prof) if isinstance(prof, str) and prof else "",
            "names": sorted(set(names), key=len, reverse=True),
            "ci_jobs": sorted(set(jobs), key=len, reverse=True),
            "assets": sorted(set(assets), key=len, reverse=True)}


def _policy_shape(root):
    """→ (shape|None, err)。shape={profile, names, ci_jobs, assets}，全部来自 policy（yaml-only 同源 load_status）。"""
    p = checkpolicy.resolve(root)
    pol, rc, errs = policy_mod.load_status(p)
    if rc != 0 or pol is None:
        return None, "policy-unreadable/invalid: %s" % "; ".join(errs)[:160]
    return _shape_from_raw(pol.raw if isinstance(pol.raw, dict) else {}), ""


def _skip_test_fixture_file(f):
    """test/selftest/夹具文件豁免（保留；见 KNOWN_LIMITS 2026-12-30 迭代13 B5）。"""
    return f.startswith(SKIP_FILE_PREFIXES) or f.endswith(SKIP_FILE_SUFFIXES)


def _walk_scan(top, root, stats):
    out = []
    for dp, dn, fn in os.walk(top):
        skipped_dirs = [d for d in dn if d in SKIP_DIRS]
        if stats is not None:
            stats["skipped_dirs"] = stats.get("skipped_dirs", 0) + len(skipped_dirs)
        dn[:] = [d for d in dn if d not in SKIP_DIRS]
        for f in fn:
            if not f.endswith(SCAN_EXTS) or ".bak" in f:
                continue
            if _skip_test_fixture_file(f):
                if stats is not None:
                    stats["skipped_test_fixture_files"] = stats.get("skipped_test_fixture_files", 0) + 1
                continue
            out.append(os.path.relpath(os.path.join(dp, f), root).replace(os.sep, "/"))
    return out


def _scan_files(root, stats=None):
    """扫描文件清单；stats 传 dict 时累计 test/selftest/fixture 豁免数（advisory 覆盖计数）。"""
    out = []
    for base in SCAN_ROOTS:
        top = os.path.join(root, base)
        if os.path.isdir(top):
            out.extend(_walk_scan(top, root, stats))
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


def _namespace_tokens(shape):
    """R15-B5b：profile 只在含非通用子词时进 namespace 扫描（通用英文 profile 词不是部署形状）。"""
    toks = list(shape["names"])
    prof = shape.get("profile") or ""
    if prof and _shape_token_significant(prof):
        toks.append(prof)
    return toks


def _raw_hits(rel, text, shape):
    """命名空间 + 生产资产：原文子串扫描（含注释/字符串，宁多不漏）。"""
    ns_tokens = _namespace_tokens(shape)
    return _ns_line_hits(rel, text.lower().splitlines(), ns_tokens) + _asset_line_hits(rel, text, shape["assets"])


def _py_string_values(text):
    """AST 取全部字符串常量值（T13-B5：含 docstring / dict key / subscript / .get 位置）；
    解析失败 → None（调用方退化原文扫描）。"""
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return None
    return [n.value for n in ast.walk(tree)
            if isinstance(n, ast.Constant) and isinstance(n.value, str)]


def _ci_hit(v, jobs):
    for job in jobs:
        if v == job or v == "ci:" + job or v.startswith("ci:" + job + ":") \
                or v == "gha:" + job or v.startswith("gha:" + job + "["):
            return job
    return None


def _json_string_values(obj, out=None):
    """递归取 JSON 字符串值与 key（T13-B5：dict key 位置同样检出）。"""
    out = out if out is not None else []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str):
                out.append(k)
            _json_string_values(v, out)
    elif isinstance(obj, list):
        for v in obj:
            _json_string_values(v, out)
    elif isinstance(obj, str):
        out.append(obj)
    return out


def _structured_ci_hits(rel, relpath, text, jobs, allow_stats=None):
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
            if (rel, "ci_job", job) in TOKEN_ALLOWLIST:
                if allow_stats is not None:
                    allow_stats["hits"] = allow_stats.get("hits", 0) + 1
                    allow_stats["pairs"].add((rel, job))
                continue
            hits.append("%s:ci_job:%s" % (rel, job))
    return hits


def run(repo_root="."):
    cid = GATE_CONTRACT["id"]
    root = os.path.abspath(repo_root)
    shape, err = _policy_shape(root)
    if shape is None:
        return {"id": cid, "status": "unverified", "rc": 2, "detail": err, "fields": []}
    file_stats = {}
    files = _scan_files(root, file_stats)
    if not files:
        # 迭代14-B4（7-N03）：0 个文件被扫描 = 没验证，不得 pass rc=0 假绿。
        return {"id": cid, "status": "unverified", "rc": 2,
                "detail": "kernel shape scan empty: 0 files scanned (no evidence, not pass)",
                "fields": []}
    allow_stats = {"hits": 0, "pairs": set()}
    hits = []
    for rel in files:
        p = os.path.join(root, rel)
        try:
            text = open(p, encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        hits.extend(_raw_hits(rel, text, shape))
        hits.extend(_structured_ci_hits(rel, rel, text, shape["ci_jobs"], allow_stats))
    hits = sorted(set(hits))
    advisory = {
        "files_scanned": len(files),
        "skipped_test_fixture_files": file_stats.get("skipped_test_fixture_files", 0),
        "skipped_dirs": file_stats.get("skipped_dirs", 0),
        "allowlist_token_hits": allow_stats["hits"],
        "allowlist_file_token_pairs": len(allow_stats["pairs"]),
        "allowlist_entries": len(TOKEN_ALLOWLIST),
    }
    cov = ("coverage: files=%d skipped_test_fixture=%d skipped_dirs=%d allowlist_token_hits=%d "
           "allowlist_pairs=%d allowlist_entries=%d"
           % (advisory["files_scanned"], advisory["skipped_test_fixture_files"],
              advisory["skipped_dirs"], advisory["allowlist_token_hits"],
              advisory["allowlist_file_token_pairs"], advisory["allowlist_entries"]))
    if hits:
        return {"id": cid, "status": "fail", "rc": 1,
                "detail": "kernel shape literals: %s" % "; ".join(hits[:8])[:280],
                "fields": hits[:40], "advisory": dict(advisory, coverage=cov)}
    return {"id": cid, "status": "pass", "rc": 0,
            "detail": ("kernel neutral: %d files scanned; 0 schema shape literals [%s]"
                       % (len(files), cov)),
            "fields": [], "advisory": dict(advisory, coverage=cov)}
