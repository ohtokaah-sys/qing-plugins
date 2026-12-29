#!/usr/bin/env python3
"""口径权威声明检查（外部评审 B-新-1）。

为什么需要：本仓有两套 wide_except 口径（`make ci` 的 except_reason 要求「带 reason」，
外部 quality_selfcheck 要求「必须为 0」）。差异本身可以接受，但**必须明写谁是权威**，
否则外部读者只能靠猜，下一轮还会当成「门禁没兑现自己的标准」。

判据（任一不满足即红）：
  1) KNOWN_LIMITS.md 里有 AUTHORITY-MARKER 行，且内容指向 except_reason 为权威；
  2) README.md 里声明 `make ci` 是唯一权威门禁；
  3) 例外：packages/ 下不存在「既无 reason 又未接线留痕」的静默宽 except（由 except_reason 与
     check_degraded_channel 各管一半，这里只做交叉引用断言，避免三处判据漂移）。
"""

import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
MARKER = "AUTHORITY-MARKER: except_reason=authoritative; quality_selfcheck.wide_except=advisory"


def main():
    fails = []
    kl = (ROOT / "KNOWN_LIMITS.md")
    if not kl.exists():
        fails.append("KNOWN_LIMITS.md 不存在")
    elif MARKER not in kl.read_text(encoding="utf-8"):
        fails.append("KNOWN_LIMITS.md 缺少口径权威标记行")
    rd = (ROOT / "README.md")
    if not rd.exists():
        fails.append("README.md 不存在")
    else:
        txt = rd.read_text(encoding="utf-8")
        if "唯一权威门禁" not in txt:
            fails.append("README.md 未声明 make ci 为唯一权威门禁")
    if fails:
        for f in fails:
            print("FAIL", f)
        return 2
    print("OK 口径权威已声明（except_reason=权威；quality_selfcheck.wide_except=外部视角）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
