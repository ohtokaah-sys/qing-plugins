#!/usr/bin/env python3
"""约束守卫：目标文档必须逐字含 constraints.txt 里每个规则键，缺一条就非 0。
用法：python3 guard.py <文档> [约束清单]
MIN_KEYS 是下限：清单被删掉一条（= 少要求一条 = 放宽门禁）也必须红。
"""
import pathlib
import sys

MIN_KEYS = 4
HERE = pathlib.Path(__file__).resolve().parent


def main(argv):
    doc = pathlib.Path(argv[0] if argv else "AGENTS.md")
    src = pathlib.Path(argv[1]) if len(argv) > 1 else HERE / "constraints.txt"
    keys = [ln.strip() for ln in src.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")]
    if len(keys) < MIN_KEYS:
        print("FAIL 约束清单只剩 %d 条 < 下限 %d：有人删了约束" % (len(keys), MIN_KEYS))
        return 2
    text = doc.read_text(encoding="utf-8") if doc.exists() else ""
    missing = [k for k in keys if k not in text]
    if missing:
        print("FAIL %s 缺 %d 条：%s" % (doc.name, len(missing), " / ".join(missing)))
        return 1
    print("OK %s 命中全部 %d 条约束" % (doc.name, len(keys)))
    return 0

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
