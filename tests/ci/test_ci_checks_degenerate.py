#!/usr/bin/env python3
"""退化态夹具：ci_checks 的「删一项检查 / 只跑一半 / 空清单」和 golden 的「全 SKIP / 空清单 / 少一个清单」。

为什么必须有这组用例：MIN_CHECKS 这类下限只有在「真的有人删了检查项」时才会被检验。
评审指出的原判据错误是下限 13 < 实际 14 项，第 14 项（kl01_counterproof）删掉仍全绿——
也就是说「下限」当时没有任何用例证明它有效。这里把四种退化态做成可执行红灯，随 `make ci` 跑。

每条都在临时副本里改坏再跑，绝不改当前工作树。
"""
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
TMP = os.environ.get("TMPDIR") or tempfile.gettempdir()
IGNORE = shutil.ignore_patterns(".git", "__pycache__", "*.pyc", ".venv")

passed, failed = [], []


def fresh_copy():
    """复制一份工作树（不含 .git / 字节码），返回副本根目录。"""
    base = pathlib.Path(tempfile.mkdtemp(prefix="qp-degenerate-", dir=TMP))
    dst = base / "qp"
    shutil.copytree(ROOT, dst, ignore=IGNORE)
    return dst


def mutate(path, old, new):
    src = path.read_text(encoding="utf-8")
    if old not in src:
        raise AssertionError(f"夹具失效：{path.name} 里找不到 {old!r}")
    path.write_text(src.replace(old, new, 1), encoding="utf-8")


def run(script, cwd, env_extra=None):
    env = dict(os.environ)
    env.pop("GOLDEN_FORCE_SKIP", None)
    env.update(env_extra or {})
    p = subprocess.run([sys.executable, script], cwd=str(cwd),
                       capture_output=True, text=True, env=env)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def case(name, fn):
    try:
        detail = fn()
        passed.append(name)
        print(f"PASS degenerate {name} | {detail}")
    except AssertionError as e:
        failed.append(name)
        print(f"FAIL degenerate {name} | {e}")


# ① 删掉一项检查（原判据失效的那个形态：删第 14 项仍全绿）
def delete_one_check():
    dst = fresh_copy()
    p = dst / "tools" / "ci_checks.py"
    mutate(p, '    ("kl01_counterproof", lambda: _run("tools/kl01_wide_except_diff.py")),\n', "")
    rc, out = run("tools/ci_checks.py", dst)
    assert rc != 0, f"删掉 kl01_counterproof 后 rc=0 —— 下限没覆盖第 14 项"
    assert "check-registry" in out, f"rc={rc} 但输出没有 check-registry 标记：{out[-200:]}"
    return f"rc={rc} 且报 check-registry（{_first(out)}）"


# ② 只跑一半：循环被截断，注册表没变
def run_half():
    dst = fresh_copy()
    p = dst / "tools" / "ci_checks.py"
    mutate(p, "    for name, fn in CHECKS:", "    for name, fn in CHECKS[:4]:")
    rc, out = run("tools/ci_checks.py", dst)
    assert rc != 0, "只跑 4 项仍 rc=0 —— 运行时截断没人管"
    assert "check-runs" in out, f"rc={rc} 但输出没有 check-runs 标记：{out[-200:]}"
    return f"rc={rc} 且报 check-runs（{_first(out, 'FAIL check-runs')}）"


# ③ 空清单：注册表被清空
def empty_registry():
    dst = fresh_copy()
    p = dst / "tools" / "ci_checks.py"
    mutate(p, "\n\ndef main():", "\n\nCHECKS = []\n\n\ndef main():")
    rc, out = run("tools/ci_checks.py", dst)
    assert rc != 0, "空注册表仍 rc=0 —— 空转当通过"
    assert "check-registry" in out, f"rc={rc} 但输出没有 check-registry 标记：{out[-200:]}"
    return f"rc={rc}（{_first(out)}）"


# ④ 全 SKIP：golden 每个包都 SKIP，一条用例都没真跑
def golden_all_skip():
    dst = fresh_copy()
    rc, out = run("tools/run_golden_all.py", dst, {"GOLDEN_FORCE_SKIP": "1"})
    assert rc != 0, "全 SKIP 时 golden rc=0 —— 没跑也算绿"
    assert "SUMMARY" in out, f"rc={rc} 但输出无 SUMMARY：{out[-200:]}"
    return f"rc={rc}（{_first(out, 'SUMMARY')}）"


# ⑤ 空清单：一个 manifest 都没有
def golden_empty_manifests():
    dst = fresh_copy()
    n = 0
    for m in (dst / "tools" / "golden").glob("*/manifest.json"):
        m.unlink()
        n += 1
    assert n > 0, "夹具失效：一个 manifest 都没找到"
    rc, out = run("tools/run_golden_all.py", dst)
    assert rc != 0, f"删掉全部 {n} 个 manifest 后 rc=0"
    return f"删 {n} 个 manifest ⇒ rc={rc}（{_first(out, 'SUMMARY')}）"


# ⑥ 清单少一个（包在、manifest 不在）
def golden_one_manifest_missing():
    dst = fresh_copy()
    victim = dst / "tools" / "golden" / "claim-verify-gate" / "manifest.json"
    assert victim.exists(), "夹具失效：找不到 claim-verify-gate/manifest.json"
    victim.unlink()
    rc, out = run("tools/run_golden_all.py", dst)
    assert rc != 0, "少一个包清单后 rc=0 —— 包整包消失无人管"
    return f"rc={rc}（{_first(out, 'SUMMARY')}）"


def _first(out, key=None):
    for line in (out or "").splitlines():
        if line.startswith("FAIL ") or (key and key in line):
            return line.strip()[:160]
    return (out or "").strip().splitlines()[-1][:160] if out.strip() else ""


case("删一项检查", delete_one_check)
case("只跑一半", run_half)
case("ci_checks 空清单", empty_registry)
case("golden 全 SKIP", golden_all_skip)
case("golden 空清单", golden_empty_manifests)
case("golden 少一个清单", golden_one_manifest_missing)

print(f"SUMMARY degenerate pass={len(passed)} fail={len(failed)} of {len(passed) + len(failed)} cases")
sys.exit(1 if failed else 0)
