"""manifest.py — GateManifest 生成/校验（T4b4a：基线/单调性 + digests + 稳健解析；stdlib only）。

派生源：ci.yml（mini-YAML 子集解析）、Makefile 目标、gate-policy schema.required、registry checks、未声明 kind。
lock/输出绑定 digests（policy/schema/ci/Makefile/contracts/source_digest）。
单调性：--generate 若相对现有 lock 有删项或任一 digest 变更 → 必须 --waiver <id>（approvals/ledger.jsonl 里
kind=manifest-change 且未过期的条目），否则 rc=1 拒绝；不能把「删了/改弱了」洗成合法新基线。
--check：重算比对（手改 manifest/lock、缺必需项、errors 非空 → 红）。

用法：
  python3 -m tools.gate.manifest --generate [--waiver ID]
  python3 -m tools.gate.manifest --check
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys

from . import registry as registry_mod

# 迭代17-B6：consumer 自声明——经 compile_policy 读 GATE_POLICY_OVERRIDE（ci_entry 的 PROFILE_AWARE 由此派生）
GATE_PROFILE_CONSUMER = "compile_policy"
MANIFEST = "gate-manifest.json"
LOCK = "gate-manifest.lock.json"
LEDGER = os.path.join("approvals", "ledger.jsonl")
KINDS_UNDECLARED = ("review", "s2d", "doc")


def load_contract(repo_root):
    """T12-9：契约必需集合来自 compile_policy(repo_root).contract（缺省空；不再硬编码本仓形状）。"""
    from . import compiled_policy as _cp
    try:
        policy_obj = _cp.compile_policy(repo_root=repo_root).to_dict()
    except Exception:  # noqa: BLE001  # reason: 无 policy/坏 JSON → 空契约（schema 校验在别处报）
        return {"required_ci_jobs": [], "required_make_targets": [], "production_assets": [], "ci_packages": ""}
    c = policy_obj.get("contract") if isinstance(policy_obj, dict) else {}
    c = c if isinstance(c, dict) else {}
    vj = c.get("required_ci_jobs")
    vm = c.get("required_make_targets")
    va = c.get("production_assets")
    vp = c.get("ci_packages")
    return {"required_ci_jobs": [str(x) for x in vj] if isinstance(vj, list) else [],
            "required_make_targets": [str(x) for x in vm] if isinstance(vm, list) else [],
            "production_assets": [str(x) for x in va] if isinstance(va, list) else [],
            "ci_packages": str(vp) if isinstance(vp, str) else ""}

def  canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)

def  sha_bytes(b):
    return hashlib.sha256(b).hexdigest()

def  sha_json(obj):
    return sha_bytes(canonical(obj).encode("utf-8"))


# ---------------- mini YAML（T5a2a：实现迁到 tools/yaml_mini.py，manifest 保留兼容入口） ----------------

def parse_yaml_subset(text):
    """返回 (doc, error)。T5a2a 起委托 tools.yaml_mini.load（仓内 13 个 yaml 与 PyYAML 逐键一致）。"""
    from .. import yaml_mini  # noqa: PLC0415  # reason: 延迟导入；保持 manifest 顶层依赖不变
    try:
        return yaml_mini.load(text), None
    except Exception as e:  # noqa: BLE001  # reason: 解析失败按 (None, err) 契约返回
        return None, str(e)


def _matrix_pythons(job):
    out = []
    if not isinstance(job, dict):
        return out
    mat = ((job.get("strategy") or {}).get("matrix")) or {}
    pv = mat.get("python-version")
    if isinstance(pv, list):
        out += [str(x) for x in pv]
    elif isinstance(pv, str) and pv:
        out.append(pv)
    inc = mat.get("include")
    if isinstance(inc, list):
        for it in inc:
            if isinstance(it, dict) and it.get("python-version"):
                out.append(str(it["python-version"]))
    return [x for x in out if x]


def parse_ci_text(text):
    doc, err = parse_yaml_subset(text)
    if err:
        return {"jobs": [], "pythons": [], "error": "ci yaml parse error: %s" % err}
    jobs = doc.get("jobs")
    if not isinstance(jobs, dict) or not jobs:
        return {"jobs": [], "pythons": [], "error": "jobs missing/empty in ci.yml"}
    names = list(jobs.keys())
    pys = []
    by_job = {}
    for jn, jb in jobs.items():
        jp = _matrix_pythons(jb)
        if jp:
            by_job[jn] = jp
            pys += jp
    seen = []
    for p in pys:
        if p not in seen:
            seen.append(p)
    return {"jobs": names, "pythons": seen, "pythons_by_job": by_job, "error": None}


def parse_ci(path):
    if not os.path.isfile(path):
        return {"jobs": [], "pythons": [], "error": "ci.yml missing"}
    return parse_ci_text(open(path, encoding="utf-8").read())


def parse_makefile_targets(path):
    if not os.path.isfile(path):
        return {}
    out = {}
    for i, ln in enumerate(open(path, encoding="utf-8").read().splitlines(), 1):
        m = re.match(r"^([A-Za-z0-9_.-]+)\s*:", ln)
        if m and not ln.startswith(("\t", "#")):
            out.setdefault(m.group(1), i)
    return out


def _read(repo_root, rel):
    try:
        return open(os.path.join(repo_root, rel), "rb").read()
    except OSError:
        return None


def _ci_items(ci):
    """T12-6b：任意 job 的 python matrix 都展开为 ci:<job>:<ver>，不再特判部署 job 名。"""
    items = []
    by_job = ci.get("pythons_by_job") or {}
    for job in ci["jobs"]:
        pys = by_job.get(job) or []
        if not pys and ci.get("pythons") and len(ci["jobs"]) == 1:
            pys = ci["pythons"]   # 兼容只解析出单一 job 的旧调用面
        for v in pys:
            items.append({"id": "ci:%s:%s" % (job, v), "kind": "ci-job", "source": ".github/workflows/ci.yml",
                          "runner": "gha:%s[%s]" % (job, v), "scope": "repo", "clean_env": True,
                          "expected": "job success", "evidence": "ci status context"})
        if not pys:
            items.append({"id": "ci:%s" % job, "kind": "ci-job", "source": ".github/workflows/ci.yml",
                          "runner": "gha:%s" % job, "scope": "repo", "clean_env": True,
                          "expected": "job success", "evidence": "ci status context"})
    return items


def _ci_errors(ci, contract):
    errs = []
    if ci["error"]:
        errs.append("ci_error: %s" % ci["error"])
    for j in contract["required_ci_jobs"]:
        if j not in ci["jobs"]:
            errs.append("required ci job missing: %s" % j)
    return errs


def _make_items(mk, errs, contract):
    items = []
    for t in contract["required_make_targets"]:
        if t in mk:
            items.append({"id": "make:%s" % t, "kind": "make-target", "source": "Makefile:%d" % mk[t],
                          "runner": "make %s" % t, "scope": "repo", "clean_env": True,
                          "expected": "rc=0", "evidence": "stdout + RC"})
        else:
            errs.append("required make target missing: %s" % t)
    return items


def _policy_items(schema_bytes, errs):
    try:
        req = json.loads(schema_bytes.decode("utf-8")).get("required") or []
    except Exception:  # noqa: BLE001  # reason: schema 不可读一律记 error（红）
        req = []
        errs.append("schema unreadable")
    return [{"id": "policy:%s" % k, "kind": "policy-section", "source": "gate-policy.json",
             "runner": "-", "scope": "repo", "clean_env": True,
             "expected": "present+valid", "evidence": "policy.schema"} for k in req]


def _check_items(repo_root, disc, errs):
    check_digests = {}
    blocking_ids = []
    items = []
    for e in disc["checks"]:
        c = e["contract"]
        src = _read(repo_root, e["file"])
        if src is None:
            errs.append("check source missing: %s" % e["file"])
            continue
        check_digests[c["id"]] = sha_bytes(src)
        if c.get("blocking") is not False:
            blocking_ids.append(c["id"])
        items.append({"id": "check:%s" % c["id"], "kind": "check", "source": e["file"],
                      "runner": e["module"] + ":run", "scope": "profile:required" if c.get("profile_required") else "repo",
                      "clean_env": True, "expected": "selftest+alive_probe pass",
                      "evidence": "check result json", "blocking": bool(c.get("blocking")),
                      "profile_required": bool(c.get("profile_required")),
                      "selftest": c.get("selftest"), "alive_probe": c.get("alive_probe")})
    return items, check_digests, blocking_ids


def _kind_items():
    return [{"id": "kind:%s" % k, "kind": "repo-kind", "source": "repo-declaration",
             "runner": "-", "scope": "repo", "clean_env": True, "expected": "declared or N/A",
             "status": "N/A-UNVERIFIED", "reason": "no repository declaration (kind=%s)" % k}
            for k in KINDS_UNDECLARED]


SOURCE_FILES = ("tools/quality_checks.py", "tools/threshold_audit.py", "tools/quality_thresholds.json",
                "tools/quality_baseline.json", "Makefile", "GNUmakefile", "makefile", "gate-policy.json",
                "release-gate.policy.yaml", "docs/REVIEW_LEDGER.md")   # T8-fix1 F05/F12


def _git_env(repo_root):
    """B7：禁止 git 向上发现外层仓（TMPDIR 落在别的 git 树内时临时树会误认成该仓的 subdir）。"""
    env = dict(os.environ)
    root = os.path.realpath(os.path.abspath(repo_root))
    parent = os.path.dirname(root)
    if parent and parent != root:
        env["GIT_CEILING_DIRECTORIES"] = parent
    return env, root


def _tracked_files(repo_root):
    """T12-3：git 跟踪文件集合；非独立 git 仓（或 git 不可用）返回 None（退化时仍跳过 *.bak.*）。
    B7：必须本树自身是 git 顶层（--show-toplevel == repo_root），否则按非 git 树退化。"""
    env, root = _git_env(repo_root)
    r = subprocess.run(["git", "-C", root, "rev-parse", "--show-toplevel"],
                       capture_output=True, text=True, timeout=60, env=env)
    if r.returncode != 0 or os.path.realpath(r.stdout.strip()) != root:
        return None
    r = subprocess.run(["git", "-C", root, "ls-files", "-z"], capture_output=True, text=True,
                       timeout=60, env=env)
    return set(r.stdout.split("\0")) if r.returncode == 0 else None


def _dir_map(repo_root, d, tracked):
    m = {}
    base = os.path.join(repo_root, d)
    if not os.path.isdir(base):
        return m
    for dp, dn, fn in os.walk(base):
        dn[:] = [x for x in dn if x != "__pycache__"]
        for f in sorted(fn):
            if f.endswith(".pyc") or (tracked is None and ".bak." in f):
                continue
            rel = os.path.relpath(os.path.join(dp, f), repo_root).replace(os.sep, "/")
            if tracked is not None and rel not in tracked:
                continue
            b = _read(repo_root, rel)
            if b is not None:
                m[rel] = sha_bytes(b)
    return m


def _root_map(repo_root, tracked):
    m = {}
    for f in sorted(os.listdir(repo_root)):
        if not (f.endswith(".py") and os.path.isfile(os.path.join(repo_root, f))):
            continue
        if tracked is not None and f not in tracked:
            continue
        b = _read(repo_root, f)
        if b is not None:
            m[f] = sha_bytes(b)
    return m


def _source_map(repo_root):
    """T4d-fix4a P0-2 + T12-3：源码哈希表；只计 git 跟踪文件（未跟踪 .bak 等噪声不入摘要）。"""
    tracked = _tracked_files(repo_root)
    m = {}
    for d in ("tools", "tests", ".github/workflows", "profile", "scripts", "quickstart", "demo", "examples"):
        m.update(_dir_map(repo_root, d, tracked))
    m.update(_root_map(repo_root, tracked))
    for rel in list(SOURCE_FILES) + ["ADOPT.md"]:
        if tracked is not None and rel not in tracked:
            continue
        b = _read(repo_root, rel)
        if b is not None:
            m[rel] = sha_bytes(b)
    return m


def _manifest_digests(repo_root, schema_bytes, check_digests):
    # T12-6b：overlay 路径由 policy.profile（或 profile/* 唯一命中）推导，不硬编码 profile 名
    # R13-b3：yaml-only 仓从 release-gate.policy.yaml 取 policy 源（不再 json.loads 失败/空摘要）
    _ovb = b""
    _pb = b""
    try:
        from . import profile as _pm
        _src = None
        for _nm in ("gate-policy.json", "release-gate.policy.yaml"):
            _b = _read(repo_root, _nm)
            if _b is not None:
                _src, _pb = _nm, _b
                break
        _pobj = {}
        if _src is not None:
            if _src.endswith(".yaml"):
                from tools import yaml_mini
                _pobj = yaml_mini.load(_pb.decode("utf-8")) or {}
            else:
                _pobj = json.loads(_pb.decode("utf-8"))
        _ovp = _pm.resolve_overlay_file(repo_root, policy_obj=_pobj)
        if _ovp and os.path.isfile(_ovp):
            _ovb = open(_ovp, "rb").read()
    except Exception:  # noqa: BLE001  # reason: policy/overlay 读取失败由 --check 的 policy 项报错
        _ovb = b""
    digests = {
        "policy": sha_bytes(_pb + b"\n" + _ovb),   # T6b2c2：含 overlay
        "schema": sha_bytes(schema_bytes or b""),
        "ci": sha_bytes(_read(repo_root, ".github/workflows/ci.yml") or b""),
        "makefile": sha_bytes(_read(repo_root, "Makefile") or b""),
        "contracts": sha_json(check_digests),
        "gate_source": sha_json(_source_map(repo_root)),
    }
    digests["source_digest"] = sha_json({k: v for k, v in digests.items() if k != "source_digest"})
    return digests


def _manifest_counts(items):
    count = lambda kind: sum(1 for x in items if x["kind"] == kind)  # noqa: E731
    return {"ci": count("ci-job"), "make": count("make-target"), "policy": count("policy-section"),
            "check": count("check"), "kinds_na": count("repo-kind"), "total": len(items)}


def build(repo_root="."):
    ci = parse_ci(os.path.join(repo_root, ".github", "workflows", "ci.yml"))
    mk = parse_makefile_targets(os.path.join(repo_root, "Makefile"))
    errs = []
    contract = load_contract(repo_root)
    items = _ci_items(ci)
    errs.extend(_ci_errors(ci, contract))
    items += _make_items(mk, errs, contract)
    schema_bytes = _read(repo_root, "tools/gate/schema/policy-1.0.json")
    items += _policy_items(schema_bytes, errs)
    disc = registry_mod.discover()
    errs.extend(disc["errors"])
    if not disc["checks"]:
        errs.append("registry empty (no checks discovered)")
    citems, check_digests, blocking_ids = _check_items(repo_root, disc, errs)
    items += citems + _kind_items()
    items.sort(key=lambda x: x["id"])
    ids = [x["id"] for x in items]
    dups = sorted({i for i in ids if ids.count(i) > 1})
    digests = _manifest_digests(repo_root, schema_bytes, check_digests)
    required = {"ci_jobs": list(contract["required_ci_jobs"]), "make_targets": list(contract["required_make_targets"]),
                "checks": sorted(blocking_ids),
                "advisory_checks": sorted(k for k in check_digests if k not in blocking_ids)}
    manifest = {
        "schema": "gate-manifest-1",
        "items": items,
        "counts": _manifest_counts(items),
        "duplicate_ids": dups,
        "errors": errs,
        "required": required,
        "digests": digests,
        "ci_jobs": ci["jobs"],
        "ci_python_matrix": ci["pythons"],
    }
    lock = {"manifest_sha256": sha_json(manifest), "item_ids": ids,
            "required": required, "digests": digests}
    return manifest, lock


def _load_json(path):
    try:
        return json.load(open(path, encoding="utf-8"))
    except Exception:  # noqa: BLE001  # reason: 防御性捕获（读/解析/子进程/外部调用失败转 error/UNVERIFIED，不崩）
        return None


def _ledger_rel(repo_root, base_sha):
    """AUD-09/T4d P1-4：ledger_path 只读 **base 提交里的 policy**（候选改 ledger_path 不生效）。
    R13-b3：gate-policy.json / release-gate.policy.yaml 同源（waiver._base_policy_obj）。"""
    try:
        policy_obj = waiver_mod._base_policy_obj(repo_root, base_sha)
        if isinstance(policy_obj, dict):
            lp = policy_obj.get("ledger_path") or ((policy_obj.get("anchor") or {}).get("ledger_path"))
            if isinstance(lp, str) and lp.strip():
                return lp.strip()
    except Exception:  # noqa: BLE001  # reason: 读不到 base policy → 回落默认账本路径
        pass
    return LEDGER


from . import waiver as waiver_mod  # noqa: E402  # reason: P0-A waiver 授权绑定拆到 tools/gate/waiver.py

_base_ancestor_ok = waiver_mod.base_ancestor_ok
_base_ledger_text = waiver_mod.base_ledger_text
_waiver_entry_ok = waiver_mod.waiver_entry_ok
_waiver_ok = waiver_mod.waiver_ok


def base_allowed(repo_root, base_sha, local_dev=False):
    """T4d-fix5 P0-A：base 只允许 event 锚（GATE_ANCHOR_SHA）或显式 --local-dev 的 HEAD~1。"""
    return waiver_mod.base_ref_allowed(repo_root, base_sha, local_dev=local_dev)


def _shrink_or_change(old_lock, new_lock):
    diffs = []
    if old_lock:
        old_ids = set(old_lock.get("item_ids") or [])
        new_ids = set(new_lock.get("item_ids") or [])
        removed = sorted(old_ids - new_ids)
        if removed:
            diffs.append("removed items: %r" % (removed[:8],))
        od, nd = old_lock.get("digests") or {}, new_lock.get("digests") or {}
        for k in sorted(set(od) | set(nd)):
            if od.get(k) != nd.get(k):
                diffs.append("digest changed: %s" % k)
    return diffs


def verify(manifest_obj, lock_obj, computed_manifest, computed_lock):
    errs = []
    if canonical(manifest_obj) != canonical(computed_manifest):
        a = {x["id"] for x in manifest_obj.get("items", [])}
        b = {x["id"] for x in computed_manifest.get("items", [])}
        errs.append("manifest on disk != recomputed (only_disk=%r only_computed=%r)" % (
            sorted(a - b)[:5], sorted(b - a)[:5]))
    if canonical(lock_obj) != canonical(computed_lock):
        errs.append("lock on disk != recomputed (sha=%s want=%s)" % (
            str(lock_obj.get("manifest_sha256"))[:12], computed_lock["manifest_sha256"][:12]))
    if lock_obj.get("manifest_sha256") != sha_json(manifest_obj):
        errs.append("lock sha != sha(manifest on disk)")
    if computed_manifest.get("duplicate_ids"):
        errs.append("duplicates: %r" % (computed_manifest["duplicate_ids"][:5],))
    if computed_manifest.get("errors"):
        errs.append("manifest errors: %r" % (computed_manifest["errors"][:4],))
    return errs


def check(repo_root="."):
    disk_m = _load_json(os.path.join(repo_root, MANIFEST))
    disk_l = _load_json(os.path.join(repo_root, LOCK))
    if disk_m is None or disk_l is None:
        return {"ok": False, "errors": ["manifest/lock unreadable or missing"], "item_ids": []}
    cm, cl = build(repo_root)
    errs = verify(disk_m, disk_l, cm, cl)
    return {"ok": not errs, "errors": errs, "item_ids": disk_l.get("item_ids", []),
            "digests": cl.get("digests")}


def _atomic_write(path, text):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def generate(repo_root=".", waiver=None, base=None, local_dev=False):
    """→ (manifest, lock, rc, errors)。digest 变更需显式 base（event 锚或 --local-dev HEAD~1）+ 有效 waiver（P0-A）。"""
    cm, cl = build(repo_root)
    if base and not base_allowed(repo_root, base, local_dev=local_dev)[0]:
        return cm, cl, 1, [base_allowed(repo_root, base, local_dev=local_dev)[1]]
    old_l = _load_json(os.path.join(repo_root, LOCK))
    diffs = _shrink_or_change(old_l, cl) if old_l else []
    if diffs:
        if not base:
            return cm, cl, 1, ["base-required: digest change needs explicit --base: " + "; ".join(diffs)]
        keys = waiver_mod.changed_digest_keys(old_l, cl)
        if not _waiver_ok(repo_root, waiver, base=base, changed_keys=keys, local_dev=local_dev):
            return cm, cl, 1, ["refuse to regenerate: waiver invalid (owner∈governance.owners, targets⊇%s): %s"
                               % (",".join(keys), "; ".join(diffs))]
    mp = os.path.join(repo_root, MANIFEST)
    lp = os.path.join(repo_root, LOCK)
    _atomic_write(mp, json.dumps(cm, ensure_ascii=True, indent=1, sort_keys=True) + "\n")
    _atomic_write(lp, json.dumps(cl, ensure_ascii=True, indent=1, sort_keys=True) + "\n")
    return cm, cl, 0, []


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python3 -m tools.gate.manifest")
    ap.add_argument("--repo", default=".")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--generate", action="store_true")
    g.add_argument("--check", action="store_true")
    ap.add_argument("--waiver", default=None)
    ap.add_argument("--base", default=None,
                    help="base sha: event anchor (GATE_ANCHOR_SHA) or HEAD~1 with --local-dev")
    ap.add_argument("--local-dev", action="store_true",
                    help="self-asserted local regen: allow --base HEAD~1 (NOT for PR/push authorization)")
    args = ap.parse_args(argv)
    if args.generate:
        cm, cl, rc, errs = generate(args.repo, waiver=args.waiver, base=args.base, local_dev=args.local_dev)
        if rc == 0:
            print("GENERATED items=%d total_id=%s" % (len(cm["items"]), cl["item_ids"][:3]))
        else:
            print("REFUSED rc=%d %s" % (rc, "; ".join(errs)[:400]))
        return rc
    if args.base and not base_allowed(args.repo, args.base, local_dev=args.local_dev)[0]:
        print("MANIFEST-CHECK FAIL %s" % base_allowed(args.repo, args.base, local_dev=args.local_dev)[1])
        return 1
    r = check(args.repo)
    print("MANIFEST-CHECK %s %s" % ("OK" if r["ok"] else "FAIL", "; ".join(r["errors"])[:400]))
    return 0 if r["ok"] else 1


if __name__ == "__main__":
    from tools.gate.step_result import emit_step_from_rc
    sys.exit(emit_step_from_rc("manifest_check", main(), total=1))
