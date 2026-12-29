"""t5c2_selftest — T5c2：23 meta 分类 + --external-results 语义夹具（shadow E2E）。

用例：
1. 全 external pass（6 context success、head=HEAD）→ rc0（counts pass=27 unverified=0 fail=0；na 不进 counts）
2. full=failure → rc1（fail=3：ci:full + make:baseline-check + make:ci）
3. 缺 evidence → rc2（unverified=2：ci:evidence + make:evidence）
4. secrets=skipped → rc2（unverified 含 ci:secrets；skip 不当 pass）
5. 坏 JSON → rc2（external 9 全 unverified）
6. head 不符 → rc2（external 9 全 unverified）
7. 无 --external-results → rc2（external 9 unverified；na 3 项 status=na 且 not_executed=0）
8. 不本地冒充：external 项 detail 只可能来自 --external-results/missing（不出现本地 tool 名，如 privacy_scan）
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
if REPO not in sys.path:
    sys.path.append(REPO)

ALL_CTX = ["portable (3.10)", "portable (3.11)", "portable (3.12)", "full", "evidence", "secrets"]


def _head():
    return subprocess.run(["git", "-C", REPO, "rev-parse", "HEAD"], capture_output=True, text=True,
                          timeout=30).stdout.strip()


def _run(subj, ext_path):
    argv = [sys.executable, "-B", "-m", "tools.gate.run", "--repo", REPO, "--mode", "shadow",
            "--shadow", "--head", _head(), "--subject", subj]   # T8-fix4：F11 后 subject 须显式 head
    if ext_path:
        argv += ["--external-results", ext_path]
    p = subprocess.run(argv, capture_output=True, text=True, timeout=300,
                       env={"PATH": os.environ.get("PATH") or os.defpath,
                            "GATE_NAME_ALIAS_KEY": os.environ.get("GATE_NAME_ALIAS_KEY", "")}, cwd=REPO)
    return json.loads(p.stdout)


def _write_ext(tmp, name, ctxs, head=None):
    path = os.path.join(tmp, name)
    doc = {"head_sha": head or _head(), "contexts": {k: {"status": v} for k, v in ctxs.items()}}
    json.dump(doc, open(path, "w"))
    return path


def _rec(results, name, ok, detail=""):
    results.append((name, bool(ok), detail))
    print("%s %s %s" % ("PASS" if ok else "FAIL", name, str(detail)[:180]))


def _count_unverified(d):
    return sum(1 for x in d["items"] if x["status"] == "unverified")


def _case_pass_and_full(subj, tmp, good, results):
    d = _run(subj, _write_ext(tmp, "all.json", good))
    _rec(results, "all_external_pass_rc0",
         d["rc"] == 0 and d["counts"].get("pass") == 27 and d["counts"].get("unverified") == 0
         and d["counts"].get("fail") == 0 and d["counts"].get("na") is None and d["not_executed"] == 0,
         (d["rc"], d["counts"], d["not_executed"]))
    d = _run(subj, _write_ext(tmp, "fullfail.json", {**good, "full": "failure"}))
    three = all(x["status"] == "fail" for x in d["items"]
                if x["id"] in ("ci:full", "make:baseline-check", "make:ci"))
    _rec(results, "full_failure_rc1_three_fails", d["rc"] == 1 and d["counts"].get("fail") == 3 and three,
         (d["rc"], d["counts"]))


def _case_missing_skip(subj, tmp, good, results):
    d = _run(subj, _write_ext(tmp, "noev.json", {k: v for k, v in good.items() if k != "evidence"}))
    two = all(x["status"] == "unverified" for x in d["items"] if x["id"] in ("ci:evidence", "make:evidence"))
    _rec(results, "missing_evidence_unverified", d["rc"] == 2 and d["counts"].get("unverified") == 2 and two,
         (d["rc"], d["counts"]))
    d = _run(subj, _write_ext(tmp, "skip.json", {**good, "secrets": "skipped"}))
    _rec(results, "skip_not_pass_unverified",
         d["rc"] == 2 and any(x["id"] == "ci:secrets" and x["status"] == "unverified" for x in d["items"]),
         (d["rc"], d["counts"]))


def _case_bad_head_none(subj, tmp, good, results):
    bad = os.path.join(tmp, "bad.json")
    open(bad, "w").write("{bad json")
    d = _run(subj, bad)
    _rec(results, "bad_json_external_unverified", d["rc"] == 2 and _count_unverified(d) == 9, (d["rc"], d["counts"]))
    d = _run(subj, _write_ext(tmp, "wronghead.json", good, head="0" * 40))
    _rec(results, "head_mismatch_unverified", d["rc"] == 2 and _count_unverified(d) == 9, (d["rc"], d["counts"]))
    d = _run(subj, None)
    na = [x for x in d["items"] if x["status"] == "na"]
    _rec(results, "no_external_unverified_na_excluded",
         d["rc"] == 2 and len(na) == 3 and d["not_executed"] == 0 and d["counts"].get("na") is None
         and _count_unverified(d) == 9, (d["rc"], d["counts"], d["not_executed"], len(na)))


def _case_no_impersonation(subj, tmp, good, results):
    d = _run(subj, None)
    ext_items = [x for x in d["items"] if x["kind"] != "check" and x["id"].split(":")[0] in ("ci", "make")
                 and x["id"] not in ("make:quality", "make:ledger")]
    no_local = all("privacy_scan" not in str(x.get("detail", "")) and "not impersonated" in str(x.get("detail", ""))
                   for x in ext_items)
    _rec(results, "external_not_impersonated_locally", no_local and len(ext_items) == 9, len(ext_items))


def main():
    if not os.environ.get("GATE_NAME_ALIAS_KEY"):
        print("UNVERIFIED(name-key)：本套需 GATE_NAME_ALIAS_KEY 才能判定 pass/红（不装绿）")
        return 2
    results = []
    tmp = tempfile.mkdtemp(prefix="t5c2_")
    subj = os.path.join(tmp, "subj")
    shutil.copytree(REPO, subj, ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc"))
    good = {k: "success" for k in ALL_CTX}
    for fn in (_case_pass_and_full, _case_missing_skip, _case_bad_head_none, _case_no_impersonation):
        fn(subj, tmp, good, results)
    npass = sum(1 for _n, ok, _d in results if ok)
    print("T5C2_SELFTEST total=%d pass=%d fail=%d" % (len(results), npass, len(results) - npass))
    return 0 if npass == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
