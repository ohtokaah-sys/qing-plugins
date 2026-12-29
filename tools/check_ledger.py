#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""校验 docs/REVIEW_LEDGER.md 的「逐条明细 ⟷ 汇总表 ⟷ 口径行」三处一致。

为什么需要它：这张台账是「诚实分」的底账，之前出过「逐条已是 21/9/18/4，口径行还写着 24/10/18」
—— 人眼对不齐，纸面数字就开始说话。三处必须由机械比对钉住：

  1) 明细行 = `| 序号 | ... | 判定 | ...`，每行一条，按「判定」列分布计数；
  2) 汇总表（`| 项 | 值 |` 那张）逐格数字；
  3) 文末口径行 `` `LEDGER total=N misjudge=N bydesign=N pending=N failopen=N` ``。

任一处不一致 ⇒ 非 0，并在 stdout 打出一行 `LEDGER-CHECK FAIL | ...`（说清哪一格不对）。

用法：python3 tools/check_ledger.py [--doc docs/REVIEW_LEDGER.md]
退出码：0 = 三处一致｜1 = 有不一致（或明细为空）｜2 = 用法/文件错误
"""
import argparse
import collections
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_DOC = ROOT / "docs" / "REVIEW_LEDGER.md"

# 判定列取值 → 口径行里的键名（口径行的键是英文，明细是中文，映射写死一处，改口径改这里）
KEYS = {
    "误判": "misjudge",
    "设计如此": "bydesign",
    "另案待修": "pending",
    "已知 fail-open": "failopen",
    "已修": "fixed",
}

ROW = re.compile(r"^\|\s*(\d+)\s*\|")          # 明细行：首列是纯数字序号
COL = re.compile(r"^\|\s*判定＝([^|]+?)\s*\|\s*\**(\d+)\**\s*\|")  # 汇总表：| 判定＝X | N |
TOTAL = re.compile(r"^\|\s*总条数\s*\|\s*\**(\d+)\**\s*\|")
SUMCHECK = re.compile(r"^\|\s*加总校验\s*\|")
LINE = re.compile(r"`?LEDGER\s+total=(\d+)\s+misjudge=(\d+)\s+bydesign=(\d+)\s+pending=(\d+)\s+failopen=(\d+)(?:\s+fixed=(\d+))?")


def main(argv=None):
    ap = argparse.ArgumentParser(description="台账三处一致校验（明细 / 汇总表 / 口径行）")
    ap.add_argument("--doc", default=str(DEFAULT_DOC), help="台账路径（默认 docs/REVIEW_LEDGER.md）")
    args = ap.parse_args(argv)

    doc = pathlib.Path(args.doc)
    if not doc.is_file():
        print("LEDGER-CHECK FAIL | 找不到台账 %s" % doc)
        return 2
    text = doc.read_text(encoding="utf-8")
    lines = text.splitlines()

    # 1) 明细分布
    dist = collections.Counter()
    n_rows = 0
    for ln in lines:
        if ROW.match(ln):
            cells = [c.strip() for c in ln.split("|")]
            # cells[0] 是行首空串；序号 cells[1]，判定在明细的固定列（第 3 列之后）
            verdict = None
            for cell in cells[2:]:
                for zh in KEYS:
                    if cell.startswith(zh):
                        verdict = zh
                        break
                if verdict:
                    break
            if not verdict:
                print("LEDGER-CHECK FAIL | 第 %d 行有明细行但认不出判定列：%s" % (n_rows + 1, ln[:80]))
                return 1
            dist[verdict] += 1
            n_rows += 1
    if n_rows == 0:
        print("LEDGER-CHECK FAIL | 明细一条都没解析出来（台账格式变了？）")
        return 1

    # 2) 汇总表
    table_total, table = None, {}
    for ln in lines:
        m = TOTAL.match(ln)
        if m:
            table_total = int(m.group(1))
            continue
        m = COL.match(ln)
        if m:
            label = m.group(1).strip()
            # 汇总表的标签可能带括注（如「已知 fail-open（未消除）」），按前缀归到口径键
            hit = [zh for zh in KEYS if label.startswith(zh)]
            table[hit[0] if hit else label] = int(m.group(2))
    if table_total is None or not table:
        print("LEDGER-CHECK FAIL | 汇总表没解析出来（| 总条数 | N | / | 判定＝X | N |）")
        return 1
    # 加总校验行的存在性（自证一行，缺了说明表格被手工删过）
    if not any(SUMCHECK.match(ln) for ln in lines):
        print("LEDGER-CHECK FAIL | 汇总表缺「加总校验」行")
        return 1

    # 3) 口径行
    m = LINE.search(text)
    if not m:
        old = re.search(r"`?LEDGER\s+total=(\d+)\s+misjudge=(\d+)\s+bydesign=(\d+)\s+pending=(\d+)", text)
        if old:
            print("LEDGER-CHECK FAIL | 口径行还是旧格式（缺 failopen=）："
                  "total=%s misjudge=%s bydesign=%s pending=%s" % old.groups())
        else:
            print("LEDGER-CHECK FAIL | 文末没找到 `LEDGER total=… misjudge=… bydesign=… pending=… failopen=…` 口径行")
        return 1
    # fixed= 为 2026-12-24 新增键（缺省 0 兼容旧行）；总条数仍=明细行数
    canon: dict = dict(zip(("total", "misjudge", "bydesign", "pending", "failopen"),
                           (int(m.group(i)) for i in range(1, 6))))
    canon["fixed"] = int(m.group(6) or 0)

    bad = []
    if table_total != n_rows:
        bad.append("汇总表总条数 %d ≠ 明细行数 %d" % (table_total, n_rows))
    if canon["total"] != n_rows:
        bad.append("口径行 total=%d ≠ 明细行数 %d" % (canon["total"], n_rows))
    for zh, key in KEYS.items():
        got, want = dist[zh], table.get(zh)
        if want is None:
            bad.append("汇总表缺「判定＝%s」一行" % zh)
        elif got != want:
            bad.append("汇总表「%s」=%d ≠ 明细 %d" % (zh, want, got))
        if canon[key] != got:
            bad.append("口径行 %s=%d ≠ 明细 %d" % (key, canon[key], got))
    unknown = sorted(set(table) - set(KEYS))
    if unknown:
        bad.append("汇总表出现口径外的判定：%s" % unknown)

    if bad:
        for b in bad:
            print("LEDGER-CHECK FAIL | " + b)
        return 1

    print("LEDGER-CHECK OK | total=%d " % n_rows
          + " ".join("%s=%d" % (KEYS[zh], dist[zh]) for zh in KEYS))
    return 0


if __name__ == "__main__":
    sys.exit(main())
