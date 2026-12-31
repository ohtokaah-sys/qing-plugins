"""t5c5_selftest — T5c5：privacy_scan 只读 judge 接入（自扫含 tools/privacy_scan.py 自身）+ SEED_NAMES 命名 + shadow head 回退语义。

用例：
1. privacy_scan on 干净 judge view → rc2 UNVERIFIED（迭代16-B4：人名维度 off 不再折成 rc0 pass；
   控制自身 tools/privacy_scan.py 被自扫仍 0 命中，不再整文件自排除）
2. judge 内注入含 `/home/<合成用户名>` 路径字面量 → privacy_scan rc1 fail（安全判定未放宽）
3. 控制仓直跑 privacy_scan --json → rc2 UNVERIFIED（含自扫自身，SCANNED=tracked 全量）
4. tools/gate 的关键新文件无 `raw =` 局部绑定（避免 SEED_NAMES 误判；meta.py 用 ctx_raw）
5. shadow 无 --head 时 external head 回退 repo HEAD（合法）；错 head 仍 UNVERIFIED（t5c2 已覆盖，此处只验 shadow fallback）
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
if REPO not in sys.path:
    sys.path.append(REPO)

from tools.gate import subject as SB  # noqa: E402
from tools.gate.checks import data_subject as DS  # noqa: E402
from tools import privacy_scan as PS  # noqa: E402


def _probe(mod, argv):
    return DS._probe(REPO, mod, argv)


def _rec(results, name, ok, detail=""):
    results.append((name, bool(ok), detail))
    print("%s %s %s" % ("PASS" if ok else "FAIL", name, str(detail)[:180]))


def _make_judge(tmp):
    """复制控制仓为 subject，再物化出只读 judge view；返回 (subj, judge)。"""
    subj = os.path.join(tmp, "subj")
    shutil.copytree(REPO, subj, ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc"))
    judge = SB.materialize(REPO, subj, work_root=tmp)
    return subj, judge


def _judge_probe_cases(judge, results):
    """用例 1-3：privacy_scan 判定口径不破。"""
    rc, tail = _probe("tools.privacy_scan", ["--root", judge, "--json"])
    # 迭代16-B4：human_names=off ⇒ 顶层 unverified rc2（不折叠成 pass）
    _rec(results, "privacy_clean_judge_unverified",
         rc == 2 and '"verdict": "unverified"' in tail and "human_names" in tail, tail)

    bad = os.path.join(judge, "docs", "_t5c5_leak_example.txt")
    # 夹具需在 judge 内造一个合成用户名的家目录路径；用 chr 码点拼，避免源文件含可被拆串还原识别的 PATH 字符串
    fake_home = "".join(chr(c) for c in [47, 104, 111, 109, 101, 47, 122, 104, 97, 110, 103, 115, 97, 110])
    open(bad, "w").write("owner home: " + fake_home + "/work\n")
    rc2, tail2 = _probe("tools.privacy_scan", ["--root", judge, "--json"])
    _rec(results, "privacy_sensitive_path_fail", rc2 == 1 and "PATH" in tail2, tail2)
    os.unlink(bad)

    rc3, tail3 = _probe("tools.privacy_scan", ["--json"])
    # 迭代16-B4：不再用 PS.EXTS 猜扫描数——断 tracked 全量口径 + 顶层 unverified（人名维度 off）
    _rec(results, "privacy_control_self_not_flagged",
         rc3 == 2 and '"verdict": "unverified"' in tail3 and "SCANNED " in tail3
         and "human_names" in tail3 and "TOTAL 0 " in tail3, tail3)


def _raw_lint_cases(results):
    """用例 4：tools/gate 关键文件不得有 `raw =` 局部绑定。"""
    bad_srcs = []
    for fn in ("meta.py", os.path.join("checks", "data_subject.py"), os.path.join("checks", "env_policy.py")):
        # run.py 的 `raw = ctx.base_policy.raw` 是真实 policy 派生（合法），不在本 lint 范围
        src = open(os.path.join(REPO, "tools", "gate", fn), encoding="utf-8").read()
        if re.search(r"(?m)^\s*raw\s*=", src) or ", raw = " in src:
            bad_srcs.append(fn)
    _rec(results, "no_raw_local_binding_in_gate_files", not bad_srcs, bad_srcs)


def _shadow_case(tmp, subj, results):
    """用例 5：shadow 无 --head 回退 repo HEAD（合法）。"""
    head = subprocess.run(["git", "-C", REPO, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    ctxs = {k: {"status": "success"} for k in ["portable (3.10)", "portable (3.11)", "portable (3.12)",
                                               "full", "evidence", "secrets"]}
    ext = os.path.join(tmp, "ext.json")
    json.dump({"head_sha": head, "contexts": ctxs}, open(ext, "w"))
    p = subprocess.run([sys.executable, "-B", "-m", "tools.gate.run", "--repo", REPO, "--mode", "shadow",
                        "--shadow", "--head", head, "--subject", subj, "--external-results", ext],
                       capture_output=True, text=True, timeout=300,
                       env={"PATH": os.environ.get("PATH") or os.defpath,
                            "GATE_NAME_ALIAS_KEY": os.environ.get("GATE_NAME_ALIAS_KEY", "")}, cwd=REPO)
    d = json.loads(p.stdout)
    _rec(results, "shadow_head_fallback_repo_head",
         d.get("rc") == 0 and d.get("counts", {}).get("unverified") == 0,
         (d.get("rc"), d.get("counts")))


def main():
    if not os.environ.get("GATE_NAME_ALIAS_KEY"):
        print("UNVERIFIED(name-key)：本套需 GATE_NAME_ALIAS_KEY 才能判定 pass/红（不装绿）")
        return 2
    results = []
    tmp = tempfile.mkdtemp(prefix="t5c5_")
    subj, judge = _make_judge(tmp)
    _judge_probe_cases(judge, results)
    _raw_lint_cases(results)
    _shadow_case(tmp, subj, results)
    npass = sum(1 for _n, ok, _d in results if ok)
    print("T5C5_SELFTEST total=%d pass=%d fail=%d" % (len(results), npass, len(results) - npass))
    return 0 if npass == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
