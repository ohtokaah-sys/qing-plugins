#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""S1 环境矩阵（迭代6-Q）：把「仓在 HOME / 仓在 /tmp / 空白 HOME / TMPDIR=/tmp / helper 缺」
逐格实跑，钉住三档不变量与退化夹具。

格子（每格独立沙箱：/var/tmp 下新建目录 + 一份仓副本，`env -i` 起干净环境）：
  C1 repo-in-home     HOME=<沙箱>/home，仓在 $HOME/repo
  C2 repo-in-tmp      HOME=<沙箱>/home，仓在 /tmp/envm-<pid>/repo，TMPDIR=/tmp  ← 退化夹具：旧版整棵仓被 /tmp 放行
  C3 home-blank       HOME=/tmp/h（空白，无 ~/.hermes、无 helper），仓在 <沙箱>/repo
  C4 tmpdir-tmp       HOME=<沙箱>/home，TMPDIR=/tmp，仓在 <沙箱>/repo
  C5 helper-missing   空白 HOME + 仓在 /tmp：legacy 夹具必须显式 SKIP（skip>0）、fail=0，不静默 pass

每格断言：
  A 探针（tools/env_matrix_probe.py）：
    - 仓内路径不被 /tmp 产出重定向（repo_file_redirect is None）
    - 仓内路径不被 §2D /tmp 豁免（repo_file_s2d_exempt is False）
    - 仓外 /tmp/report_*.md 仍被重定向（tmp_report_redirect 非空）→ S3_tmp_output 原语义
    - 仓外 /tmp 普通路径仍被 §2D 豁免（tmp_file_s2d_exempt is True）
  B claim fixtures（packages/destructive-gate/tests/test_claim_fixtures.py）rc=0
  C legacy_xcopy 夹具（legacy/destructive-gate/legacy_xcopy_backup_20261122.py）rc=0 且 fail=0
    - C3/C5（空白 HOME/helper 缺）：skip>0 且可见（CASES 行带 skip 计数）
    - C1/C2/C4（HOME 有 .hermes 或至少 helper 在）：fail=0，skip 必须**只**来自公开部署不可判定的
      3 条（N5 / N5b / C15，公开仓不含私有判据）——迭代8-R2b 起逐名核对 SKIP-DETAIL：
      出现任何新的意外 SKIP 判 FAIL。旧版写「skip 必须=0」与实测不符（实测恒 skip=3），
      且用 `with_helper=True → 恒 True` 放行，已删。

用法：python3 tools/env_matrix.py [--json]   rc 0=全格通过 / 1=有红
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = sys.executable or "python3"
IGNORE = shutil.ignore_patterns(".git", "__pycache__", "*.pyc", ".pytest_cache")
CASES_RE = re.compile(r"CASES pass=(\d+) fail=(\d+) skip=(\d+) of (\d+)")
SKIP_DETAIL_RE = re.compile(r"^SKIP-DETAIL (.+?) · ", flags=re.M)
# 迭代8-R2b：公开仓里**结构性**不可判定的 3 条（私有部署判据/示例外挂盘不在公开仓）。
# helper 格的 skip 必须逐名等于这三条 —— 出现任何新 SKIP 即 FAIL（不再 with_helper→恒 True）。
PUBLIC_ONLY_SKIPS = frozenset({
    "N5 同目录 .bak.s2d-<ts>→放行",
    "N5b 同目录 .bak(mtime)→放行",
    "C15 自动发现根→放行",
})


def _make_tree(base: str, repo_parent: str, with_helper: bool) -> tuple[str, str]:
    home = os.path.join(base, "home")
    os.makedirs(home, exist_ok=True)
    repo = os.path.join(repo_parent, "repo")
    os.makedirs(os.path.dirname(repo), exist_ok=True)
    shutil.copytree(ROOT, repo, ignore=IGNORE)
    if with_helper:
        # helper 在：只放一份可执行的 s2d_gate 桩，模拟「本机/CI 有 helper」的常规环境
        d = os.path.join(home, ".hermes", "scripts")
        os.makedirs(d, exist_ok=True)
        p = os.path.join(d, "s2d_gate.py")
        with open(p, "w", encoding="utf-8") as fh:
            fh.write("import sys\n"
                     "if len(sys.argv) > 1 and sys.argv[1] == 'is-ephemeral':\n"
                     "    p = sys.argv[-1]\n"
                     "    print(f'S2D-NOT-EPHEMERAL {p} 判定依据：矩阵桩默认不豁免')\n"
                     "    sys.exit(1)\n"
                     "sys.exit(0)\n")
    return home, repo


def _run(cmd: list[str], env: dict, cwd: str):
    r = subprocess.run(cmd, env=env, cwd=cwd, capture_output=True, text=True)
    return r.returncode, (r.stdout or "") + (r.stderr or "")


def _cell(name, *, repo_in_tmp, home_tmp_home, tmpdir_tmp, with_helper):
    base = tempfile.mkdtemp(prefix=f"envm-{name}-", dir="/var/tmp")
    tmp_repo_root = tempfile.mkdtemp(prefix="envm-tmp-", dir="/tmp") if repo_in_tmp else base
    home, repo = _make_tree(base, tmp_repo_root, with_helper)
    if home_tmp_home:
        home = "/tmp/h"
        os.makedirs(home, exist_ok=True)
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": home, "LANG": "C.UTF-8"}
    if tmpdir_tmp:
        env["TMPDIR"] = "/tmp"
    rec = {"cell": name, "repo": repo, "HOME": home, "TMPDIR": env.get("TMPDIR", ""),
           "helper": with_helper, "checks": {}, "ok": True}

    # 探针：把 HERMES_DG_S2D 钉成 on —— 否则空白 HOME 下 auto 模式整块 §2D 关掉（KL-11 设计），
    # 「仓内不被 /tmp 豁免」这条就测不出来（会拿到 auto-disabled 的 True，而非 /tmp 前缀放行）。
    probes_env = dict(env, HERMES_DG_S2D="on")
    rc, out = _run([PY, "tools/env_matrix_probe.py", "--repo", repo], probes_env, repo)
    jline = next((ln for ln in reversed(out.splitlines()) if ln.startswith("{")), "")
    if rc != 0 or not jline:
        rec["checks"]["probe_rc"] = f"FAIL rc={rc} {out.strip()[-200:]}"
        rec["ok"] = False
    else:
        j = json.loads(jline)
        conds = {
            "repo_file_no_redirect": j["repo_file_redirect"] is None,
            "repo_file_not_tmp_exempt": j["repo_file_s2d_exempt"] is False,
            "tmp_report_redirected": bool(j["tmp_report_redirect"]),
            "tmp_plain_still_exempt": j["tmp_file_s2d_exempt"] is True,
        }
        for k, v in conds.items():
            rec["checks"][k] = "PASS" if v else "FAIL"
            if not v:
                rec["ok"] = False
        rec["probe"] = j

    rc, out = _run([PY, "packages/destructive-gate/tests/test_claim_fixtures.py"], env, repo)
    tail = out.strip().splitlines()[-1] if out.strip() else ""
    rec["checks"]["claim_fixtures"] = ("PASS " if rc == 0 else "FAIL ") + tail[-120:]
    rec["ok"] = rec["ok"] and rc == 0

    rc, out = _run([PY, "legacy/destructive-gate/legacy_xcopy_backup_20261122.py"], env, repo)
    m = CASES_RE.search(out)
    if rc != 0 or not m:
        rec["checks"]["legacy_xcopy"] = f"FAIL rc={rc} {out.strip()[-160:]}"
        rec["ok"] = False
        rec["legacy_skip"] = -1
        rec["legacy_fail"] = -1
    else:
        p, f, s, n = map(int, m.groups())
        rec["legacy_skip"], rec["legacy_fail"] = s, f
        got_skip = f"pass={p} fail={f} skip={s} of {n}"
        skip_names = set(SKIP_DETAIL_RE.findall(out))
        # 迭代8-R2b：helper 格不再恒 True —— skip 必须逐名等于「公开部署不可判定」三条；
        # 缺 helper / 空白 HOME 的格：必须有显式 SKIP（skip>0）。
        if with_helper:
            cond = (f == 0) and (skip_names == PUBLIC_ONLY_SKIPS) and (s == len(PUBLIC_ONLY_SKIPS))
        else:
            cond = (f == 0) and (s > 0)
        rec["checks"]["legacy_xcopy"] = ("PASS " if cond else "FAIL ") + got_skip
        rec["ok"] = rec["ok"] and cond
        if not with_helper:
            # 显式 SKIP 必须可见（不是静默 pass）
            visible = ("S2D-EXEMPT-CHECK-SKIPPED" in out) or ("SKIP" in out)
            rec["checks"]["skip_visible"] = "PASS" if visible else "FAIL"
            rec["ok"] = rec["ok"] and visible

    rec["sandbox"] = base
    return rec


CELLS = [
    ("C1-repo-in-home", dict(repo_in_tmp=False, home_tmp_home=False, tmpdir_tmp=False, with_helper=True)),
    ("C2-repo-in-tmp", dict(repo_in_tmp=True, home_tmp_home=False, tmpdir_tmp=True, with_helper=True)),
    ("C3-home-blank", dict(repo_in_tmp=False, home_tmp_home=True, tmpdir_tmp=False, with_helper=False)),
    ("C4-tmpdir-tmp", dict(repo_in_tmp=False, home_tmp_home=False, tmpdir_tmp=True, with_helper=True)),
    ("C5-helper-missing-tmp-repo", dict(repo_in_tmp=True, home_tmp_home=True, tmpdir_tmp=True, with_helper=False)),
]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    recs = []
    for name, kw in CELLS:
        recs.append(_cell(name, **kw))
    all_ok = all(r["ok"] for r in recs)
    if args.json:
        print(json.dumps({"ok": all_ok, "cells": recs}, ensure_ascii=False, indent=1))
    else:
        for r in recs:
            print(f"[{'PASS' if r['ok'] else 'FAIL'}] {r['cell']}  HOME={r['HOME']} TMPDIR={r['TMPDIR'] or '-'} helper={r['helper']} repo={r['repo']}")
            for k, v in r["checks"].items():
                print(f"    {k}: {v}")
        print(f"ENV-MATRIX {'PASS' if all_ok else 'FAIL'} cells={sum(1 for r in recs if r['ok'])}/{len(recs)}")
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
