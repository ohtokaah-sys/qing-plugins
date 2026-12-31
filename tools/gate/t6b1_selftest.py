"""t6b1_selftest — T6b1：deployment_literals check 夹具。

用例：
1. 仓内 core clean → pass rc0（fields=[]）
2. 临时根：core 注入 profile 已列字面（org 名，chr 拼串避免本夹具被扫）→ fail rc1 并报 文件:行
3. 临时根：注入到扫描器自身（deployment_literals.py，非 selftest）→ 也命中（扫描器不豁免自己）
4. 临时根：profile 表缺失 → unverified rc2（fail-closed）
5. 临时根：profile 坏 JSON → unverified rc2
6. profile 文件自身含字面不报（豁免）
"""
import json
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
if REPO not in sys.path:
    sys.path.append(REPO)

from tools.gate.checks import deployment_literals as DL  # noqa: E402

_ORG = "".join(chr(c) for c in [111, 104, 116, 111, 107, 97, 97, 104, 45, 115, 121, 115])


def _mini_root(tmp, name):
    root = os.path.join(tmp, name)
    os.makedirs(root, exist_ok=True)
    shutil.copytree(os.path.join(REPO, "profile"), os.path.join(root, "profile"))
    shutil.copytree(os.path.join(REPO, "tools", "gate"), os.path.join(root, "tools", "gate"),
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    return root


def main():
    results = []

    def rec(name, ok, detail=""):
        results.append((name, bool(ok), detail))
        print("%s %s %s" % ("PASS" if ok else "FAIL", name, str(detail)[:160]))

    r = DL.run(REPO)
    rec("repo_core_clean_pass", r["status"] == "pass" and r["rc"] == 0 and r["fields"] == [], r)

    tmp = tempfile.mkdtemp(prefix="t6b1_")
    root = _mini_root(tmp, "core_inj")
    leak = os.path.join(root, "tools", "gate", "_t6b1_leak.py")
    open(leak, "w").write('X = "%s"\n' % _ORG)
    r = DL.run(root)
    rec("injected_literal_fail", r["status"] == "fail" and r["rc"] == 1 and "_t6b1_leak.py" in r["detail"], r)
    os.unlink(leak)
    rec("removed_literal_pass", DL.run(root)["status"] == "pass", "")

    scanner = os.path.join(root, "tools", "gate", "checks", "deployment_literals.py")
    orig = open(scanner).read()
    open(scanner, "w").write(orig + "\n# %s\n" % _ORG)
    r = DL.run(root)
    rec("scanner_self_not_exempt", r["status"] == "fail" and "deployment_literals.py" in r["detail"], r)
    open(scanner, "w").write(orig)

    _rel = DL._profile_rel(root)
    prof = os.path.join(root, _rel) if _rel else os.path.join(root, "profile", "qing", "deployment_literals.json")
    porig = open(prof).read()
    os.unlink(prof)
    r = DL.run(root)
    rec("missing_profile_unverified", r["status"] == "unverified" and r["rc"] == 2, r)
    open(prof, "w").write("{bad json")
    r = DL.run(root)
    rec("bad_profile_unverified", r["status"] == "unverified" and r["rc"] == 2, r)
    open(prof, "w").write(porig)

    rec("profile_file_exempt", DL.run(root)["status"] == "pass", "")

    npass = sum(1 for _n, ok, _d in results if ok)
    print("T6B1_SELFTEST total=%d pass=%d fail=%d" % (len(results), npass, len(results) - npass))
    return 0 if npass == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
