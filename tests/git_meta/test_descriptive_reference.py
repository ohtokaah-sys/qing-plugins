#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""git-meta-message 的「描述性引用」判定用例（真实临时 git 仓，零第三方依赖）。

判据（tools/evidence.py:classify_message_hit）要能区分两件事：
  - 描述性引用（已修复）：提交信息提到受保护串，但该提交的 diff **删掉了**它；
  - 真泄漏：提到了但没删 / 只加不删 / 新增行里含该串 —— 必须照旧判红。

用例：
  positive-descriptive  提交信息提到 X，diff 删除 X ⇒ 绿，且 records 里能看到这条被列为描述性引用；
  negative-no-delete    提交信息提到 X，diff 没删 X（只是新增别的文件）⇒ 红；
  negative-only-add     提交信息提到 X，diff 把 X 加进新文件（只加不删）⇒ 红。

命门：反例必须能抓住「命中即放过」的放宽。用 `--mutant` 把判定强制成「命中即放过」后，
反例应当 FAILED（进程非 0）——这正是要贴的变异自证 RC。

隐私：本文件与临时夹具里的受保护串一律取自 tools/privacy_scan.py 的合成常量
（PROBE_PATH / PROBE_HOST），不含任何真实主机名/家目录，因此本文件自身是 privacy_scan-clean 的。

用法：
    python3 tests/git_meta/test_descriptive_reference.py            # 全部用例期望通过 → rc=0
    python3 tests/git_meta/test_descriptive_reference.py --mutant   # 变异：反例应 FAILED → rc=1
"""
import importlib.util
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("_evidence", ROOT / "tools" / "evidence.py")
ev = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ev)
PS = ev.privacy_scan

X = PS.PROBE_HOST  # 合成受保护串（主机名形态），短且可精确匹配，不写真实主机名
_TMPDIRS = []


def _git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args],
                          capture_output=True, text=True)


def _init():
    d = tempfile.mkdtemp(prefix="git-meta-", dir=ev.SCRATCH if ev.SCRATCH.exists() else None)
    _TMPDIRS.append(d)
    _git(d, "init", "-q")
    _git(d, "config", "user.email", "fixture@example.com")
    _git(d, "config", "user.name", "fixture")
    return Path(d)


def _commit(repo, msg, files):
    for name, content in files.items():
        (repo / name).write_text(content, encoding="utf-8")
    _git(repo, "add", "-A")
    p = _git(repo, "commit", "-qm", msg)
    assert p.returncode == 0, "git commit 失败: %s" % p.stderr


def _cleanup():
    for d in _TMPDIRS:
        shutil.rmtree(d, ignore_errors=True)


def _split_literal(text):
    """把受保护串拆成两段字面量相加（'\"A\" + \"B\"'），逼扫描器走「拆串还原」。"""
    half = len(text) // 2
    return '"%s" + "%s"' % (text[:half], text[half:])


def _run_case(name, repo, expect_ok):
    ok, detail, recs = ev.evaluate_message_history(repo)
    if expect_ok:
        # 正例：必须绿，且逐条依据里能看到 X 被判为描述性引用（不能静默归零）
        seen = any(r["descriptive"] and r["core"] == X for r in recs)
        if ok and seen:
            print("PASS %s: ok=True，records 列出描述性引用（core=%s，%s）" %
                  (name, X, next(r["why"] for r in recs if r["core"] == X)))
            return True
        print("FAILED %s: 期望 绿+列出描述性引用，实得 ok=%s seen=%s | %s"
              % (name, ok, seen, detail[:200]))
        return False
    # 反例：必须红（真泄漏），且 records 里有非描述性命中
    if (not ok) and any(not r["descriptive"] for r in recs):
        print("PASS %s: ok=False，判为真泄漏（%s）" %
              (name, next(r["why"] for r in recs if not r["descriptive"])))
        return True
    print("FAILED %s: 期望 红(真泄漏)，实得 ok=%s | %s" % (name, ok, detail[:200]))
    return False


def main(argv):
    mutant = "--mutant" in argv
    try:
        if mutant:
            # 变异：把判定放宽成「命中即放过」。反例若仍然红，说明用例没守住这个口子。
            ev.classify_message_hit = lambda removed, added, core: (True, "MUTANT 命中即放过")
            print("MODE=mutant（判定强制为「命中即放过」，反例应 FAILED）")
        else:
            print("MODE=normal")

        split = _split_literal(X)

        # 正例：commit1 写入拆串字面量；commit2 删除它，并在信息里提到它。
        dpos = _init()
        _commit(dpos, "init fixture", {"conf.py": "TOKEN = %s\n" % split})
        _commit(dpos, 'fix: remove legacy %s literal' % split, {"conf.py": "clean = 1\n"})

        # 反例 A：信息提到 X，但该提交只是新增别的文件（没删 X）。
        dneg1 = _init()
        _commit(dneg1, "init fixture", {"a.txt": "x\n"})
        _commit(dneg1, 'refactor: mention %s only' % split, {"b.txt": "y\n"})

        # 反例 B：信息提到 X，且 diff 把 X 加进新文件（只加不删）。
        dneg2 = _init()
        _commit(dneg2, "init fixture", {"a.txt": "x\n"})
        _commit(dneg2, 'add leaked %s' % split, {"leak.txt": "TOKEN = %s\n" % split})

        results = [
            _run_case("positive-descriptive", dpos, expect_ok=True),
            _run_case("negative-no-delete", dneg1, expect_ok=False),
            _run_case("negative-only-add", dneg2, expect_ok=False),
        ]
    finally:
        _cleanup()

    if all(results):
        print("SUMMARY test_descriptive_reference pass=%d fail=0 of %d" %
              (len(results), len(results)))
        return 0
    print("SUMMARY test_descriptive_reference pass=%d fail=%d of %d"
          % (sum(results), len(results) - sum(results), len(results)))
    return 1


if __name__ == "__main__":
    import pathlib as _pl
    _d = _pl.Path(__file__).resolve().parent
    while not (_d / "tools" / "gate" / "step_result.py").exists() and _d != _d.parent:
        _d = _d.parent
    _tp = str(_d / "tools")
    if _tp not in sys.path:
        sys.path.append(_tp)
    from gate.step_result import emit_step_from_rc
    sys.exit(emit_step_from_rc("git_meta", main(sys.argv[1:]), total=1))
