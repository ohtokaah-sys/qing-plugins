#!/usr/bin/env python3
"""t12fix_manifest_selftest.py — T12-3 夹具：_source_map 只计 git 跟踪文件（未跟踪 .bak 不进摘要）。"""
import os
import subprocess
import sys
import tempfile

from . import manifest as MF


def _g(d, *a):
    return subprocess.run(["git", "-C", d] + list(a), capture_output=True, text=True, check=True).stdout.strip()


def main():
    d = tempfile.mkdtemp(prefix="t12fix-mf-")
    _g(d, "init", "-q", "-b", "main")
    os.makedirs(os.path.join(d, "tools"), exist_ok=True)
    os.makedirs(os.path.join(d, "examples"), exist_ok=True)
    open(os.path.join(d, "tools/a.py"), "w").write("a=1\n")
    open(os.path.join(d, "examples/expect.json"), "w").write("{}\n")
    _g(d, "add", "tools/a.py", "examples/expect.json")
    _g(d, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "seed")
    m0 = MF._source_map(d)
    open(os.path.join(d, "examples/expect.json.bak.20261229_180701"), "w").write("{}\n")
    open(os.path.join(d, "tools/a.py.bak.20261229_180701"), "w").write("bak\n")
    open(os.path.join(d, "tools/untracked.py"), "w").write("x=1\n")
    m1 = MF._source_map(d)
    cases = [
        ("tracked_files_included", "tools/a.py" in m0 and "examples/expect.json" in m0),
        ("untracked_bak_excluded", m1 == m0),
        ("untracked_py_excluded", "tools/untracked.py" not in m1),
    ]
    failed = [c for c in cases if not c[1]]
    for n, ok in cases:
        print(("PASS " if ok else "FAIL ") + n)
    print("T12FIX_MANIFEST_SELFTEST total=%d pass=%d fail=%d" % (len(cases), len(cases) - len(failed), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
