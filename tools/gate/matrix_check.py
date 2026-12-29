"""matrix_check.py — T7b：portability matrix 棘轮（只降不升）。T8-pre2：blackbox 格亦须 evidence。

矩阵：{"version":1,"cells":[{"id": "provider=github/...", "tested": bool, "evidence": str|null}]}
规则：
- cells 非空、id 不重复；
- tested=true 必须有非空 evidence（虚标 tested 直接 fail）；
- 对照 baseline：baseline 里 tested=false（或不存在）的格，当前不得变 tested=true
  （要升格必须显式更新 baseline 文件，即人工复核；降格 false 允许）；
- baseline 缺失/坏 → rc2 UNVERIFIED（明确 no-baseline，不默认通过）。
"""
import json
import os

MATRIX = os.path.join("tools", "gate", "portability_matrix.json")
BASELINE = os.path.join("tools", "gate", "portability_matrix.baseline.json")


def _load(path):
    doc = json.load(open(path, encoding="utf-8"))
    cells = doc.get("cells") if isinstance(doc, dict) else None
    if not isinstance(cells, list) or not cells:
        raise ValueError("cells empty/invalid")
    out = {}
    for c in cells:
        if not isinstance(c, dict) or not isinstance(c.get("id"), str) or not c["id"]:
            raise ValueError("bad cell: %r" % (c,))
        if c["id"] in out:
            raise ValueError("duplicate cell id: %s" % c["id"])
        out[c["id"]] = c
    return out


def _validate_cells(cur):
    problems = []
    for cid, c in cur.items():
        if c.get("tested") is True and not (isinstance(c.get("evidence"), str) and c["evidence"].strip()):
            problems.append("tested without evidence: %s" % cid)
        if not isinstance(c.get("tested"), bool):
            problems.append("tested not bool: %s" % cid)
    return problems


def _ratchet(cur, base):
    problems, lowered = [], []
    for cid, c in cur.items():
        was = bool((base.get(cid) or {}).get("tested"))
        now = c.get("tested") is True
        if now and not was:
            problems.append("ratchet: newly tested without baseline: %s" % cid)
        if was and not now:
            lowered.append(cid)
    return problems, lowered


def check(root=".", current=None, baseline=None):
    root = os.path.abspath(root)
    cur_p = current or os.path.join(root, MATRIX)
    base_p = baseline or os.path.join(root, BASELINE)
    try:
        cur = _load(cur_p)
    except (OSError, ValueError) as e:  # noqa: BLE001  # reason: 矩阵坏 → fail-closed
        return {"ok": False, "rc": 1, "problems": ["current matrix: %s" % e]}
    problems = _validate_cells(cur)
    if not os.path.isfile(base_p):
        return {"ok": False, "rc": 2, "problems": problems + ["no-baseline: %s" % BASELINE], "cells": len(cur)}
    try:
        base = _load(base_p)
    except (OSError, ValueError) as e:  # noqa: BLE001  # reason: baseline 坏 → fail-closed
        return {"ok": False, "rc": 2, "problems": problems + ["baseline unreadable: %s" % e]}
    rp, lowered = _ratchet(cur, base)
    problems += rp
    return {"ok": not problems, "rc": 0 if not problems else 1, "problems": problems,
            "cells": len(cur), "lowered": lowered, "tested": sum(1 for c in cur.values() if c.get("tested") is True)}


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=".")
    ap.add_argument("--current")
    ap.add_argument("--baseline")
    a = ap.parse_args(argv)
    r = check(a.root, a.current, a.baseline)
    print("MATRIX-CHECK rc=%d ok=%s cells=%s tested=%s lowered=%d" % (
        r["rc"], r.get("ok"), r.get("cells"), r.get("tested"), len(r.get("lowered") or [])))
    for p in r["problems"]:
        print("  - " + p)
    return r["rc"]


if __name__ == "__main__":
    raise SystemExit(main())
