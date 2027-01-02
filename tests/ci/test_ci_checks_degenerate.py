#!/usr/bin/env python3
"""退化态夹具：ci_checks 的「删一项检查 / 只跑一半 / 空清单 / 判定被掏空」和 golden 的「全 SKIP / 空清单 / 少一个清单」。

为什么必须有这组用例：MIN_CHECKS 这类下限只有在「真的有人删了检查项」时才会被检验。
评审指出的原判据错误是下限 13 < 实际 14 项，第 14 项（kl01_counterproof）删掉仍全绿——
也就是说「下限」当时没有任何用例证明它有效。这里把这些退化态做成可执行红灯，随 `make ci` 跑。

第二轮外部评审又指出第二类退化：把检查函数里的断言整段换成 `return ""`（判定被掏空）后，
ci_checks 仍 14/14、ci_entry 仍 22/22 —— 前九例打的全是「注册表 / 清单 / 入口契约」，
没有一条打「检查函数到底判没判」。⑩-⑫ 三条补的就是这一层：破坏守护对象（种密 / 抹声明 /
删口径权威标记）必须**指名**变红；它们只加测试，检查项的判据一个字不动。

每条都在临时副本里改坏再跑，绝不改当前工作树。
"""
import json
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


def run(script, cwd, env_extra=None, args=(), interp=None):
    env = dict(os.environ)
    env.pop("GOLDEN_FORCE_SKIP", None)
    env.update(env_extra or {})
    argv = list(interp or [sys.executable]) + [str(script)] + list(args)
    p = subprocess.run(argv, cwd=str(cwd),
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
    return f"rc={rc} 且报 check-runs（{_named(out, 'FAIL check-runs')}）"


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


def _named(out, prefix):
    """取以 prefix 开头的那一行。副本没有 .git，repo_hygiene 必定先红，
    _first 会把它当「第一条 FAIL」报出来 —— 点名必须点被检的那一条。"""
    for line in (out or "").splitlines():
        if line.startswith(prefix):
            return line.strip()[:200]
    return ""


# ⑦ ci_entry：子检查器吐大写 "PASS" ⇒ 必须非 0 + 明报「非法 status」
#    （迭代9 契约：status 只有小写三态；集合外的值不许原样进 JSON，否则下游按 status 计数会静默吞掉）
def ci_entry_illegal_status():
    dst = fresh_copy()
    (dst / "tools" / "ci_checks.py").write_text(
        "import json\n"
        "print(json.dumps({'checks': [{'name': 'fake', 'status': 'PASS'}], 'rc': 0}))\n"
        "raise SystemExit(0)\n", encoding="utf-8")
    rc, out = run("tools/ci_entry.py", dst, args=["--json", "--only", "ci_checks"])
    assert rc != 0, "大写 PASS 被当绿灯放过去了（rc=0）—— 集合外 status 必须让进程非 0"
    assert "非法 status" in out, f"rc={rc} 但没明报「非法 status」：{out[-200:]}"
    return f"rc={rc} 且 stderr 含「非法 status」"


# ⑧ ci_entry --only：未选步骤记 skip、JSON 带 partial=true、rc 仍为 0
#    变异（把 skip 记成 pass / 丢掉 partial）在这一条当场红
def ci_entry_partial_skip():
    dst = fresh_copy()
    rc, out = run("tools/ci_entry.py", dst, args=["--json", "--only", "privacy_scan"])
    try:
        data = json.loads(out)
    except ValueError:
        raise AssertionError(f"stdout 不是单个 JSON 对象：{out[:200]!r}")
    assert data.get("partial") is True, "部分执行没带 partial=true"
    statuses = {c.get("status") for c in data["checks"]}
    assert statuses <= {"pass", "fail", "skip", "unverified"}, f"出现集合外 status：{sorted(statuses - {'pass','fail','skip','unverified'})}"
    n_skip = sum(1 for c in data["checks"] if c["status"] == "skip")
    n_unv = sum(1 for c in data["checks"] if c["status"] == "unverified")
    # 迭代14-B4：anchor 未授信/自锚时 --only 也会记 anchor-unverified → 未选步骤全 skip。
    # 迭代16-B4：privacy_scan 人名维度 off 时「被选中的那一步」自己就是 unverified（不再是 pass）——
    # 口径改为 skip = total - unverified - (pass|fail)。
    n_pf = sum(1 for c in data["checks"] if c["status"] in ("pass", "fail"))
    assert n_skip == len(data["checks"]) - n_unv - n_pf, \
        f"未选步骤没全记 skip：skip={n_skip} unverified={n_unv} passfail={n_pf} total={len(data['checks'])}"
    if n_unv:
        # 迭代16-B4：privacy_scan 人名维度 off ⇒ 顶层 rc2 unverified（不再折成 pass），unverified 可来自 privacy_scan
        names = {c.get("name") for c in data["checks"] if c.get("status") == "unverified"}
        assert names <= {"anchor", "privacy_scan"}, \
            f"unverified 必须来自 anchor 或 privacy_scan：{sorted(names)}"
        assert rc == 2, f"unverified 存在时顶层必须 rc=2；rc={rc}"
    else:
        assert rc == 0, f"只有 skip 不该非 0；rc={rc}"
    return f"partial=true skip={n_skip} unverified={n_unv} rc={rc}（{data['summary']}）"


# ⑨ quickstart 的「校验未通过」分支必须有锁：副本里把 if bad: 改成 if False:，check.sh 必须非 0
#    （06 用例专钉这条：来源齐、批次新，但 checks 两项没过 ⇒ BLOCK；删掉分支就会误判 PASS）
def quickstart_branch_locked():
    dst = fresh_copy()
    mutate(dst / "quickstart" / "run.py", "    if bad:", "    if False:")
    rc, out = run(dst / "quickstart" / "check.sh", dst / "quickstart", interp=["bash"])
    assert rc != 0, "关掉 if bad: 分支后 check.sh 仍 rc=0 —— 校验失败分支没有用例锁"
    assert "校验未通过" in out or "expected=BLOCK" in out, f"rc={rc} 但红的原因不是 06 用例：{out[-200:]}"
    return f"rc={rc}（{_first(out, 'SUMMARY pass=')}）"


# ⑩-⑫ 判定绑定：破坏「守护对象」后，对应检查必须**指名**变红。
#   外部评审复核实测（2026-12-18）：把 repo_clean 的三条 assert 整段换成 `return ""`，
#   ci_checks 仍 14/14、ci_entry 仍 22/22、本文件九例仍 9/9 —— 因为上面九例打的全是
#   「注册表 / 清单 / 入口契约」，没有一条打过「检查函数到底判没判」。三条照 golden 那例的
#   模板补：夹具只加测试，ci_checks 的判据一个字不动。
def _plant_secret(dst):
    """在副本里落一行密钥形态串（分片拼，避免本文件自己成为明文凭据）。"""
    (dst / "PLANTED_PROBE.py").write_text(
        'API = "%s"\n' % ("s" + "k" + "-" + "A" * 24), encoding="utf-8")


def repo_clean_bites():
    dst = fresh_copy()
    _, clean_out = run("tools/ci_checks.py", dst)
    assert "PASS repo_clean" in clean_out, f"干净副本里 repo_clean 没 PASS：{_first(clean_out, 'repo_clean')}"
    _plant_secret(dst)
    rc, out = run("tools/ci_checks.py", dst)
    assert rc != 0, "种了密钥仍 rc=0 —— 隐私判定没接到退出码"
    assert "FAIL repo_clean" in out, \
        f"种了密钥却没指名 FAIL repo_clean（断言可能被掏空）：{_first(out, 'repo_clean')}"
    return f"干净⇒PASS / 种密⇒rc={rc} FAIL repo_clean（{_named(out, 'FAIL repo_clean')}）"


def declarations_bite():
    dst = fresh_copy()
    rd = dst / "README.md"
    txt = rd.read_text(encoding="utf-8")
    assert "脱敏公开版" in txt, "夹具失效：README 里找不到脱敏声明"
    # 只能抹词、不能只删「脱敏声明」那一行：声明词在 README 里出现 3 处（标题/声明段/快速开始），
    # 删单行后词仍在场，declarations 照样 PASS —— 那测的就不是这条判据了。
    rd.write_text(txt.replace("脱敏公开版", "公开版"), encoding="utf-8")
    rc, out = run("tools/ci_checks.py", dst)
    assert rc != 0, "抹掉脱敏声明后 rc=0 —— 声明判定没接到退出码"
    assert "FAIL declarations" in out, \
        f"抹掉脱敏声明却没指名 FAIL declarations（断言可能被掏空）：{_first(out, 'declarations')}"
    return f"抹声明⇒rc={rc} FAIL declarations（{_named(out, 'FAIL declarations')}）"


def except_policy_bites():
    dst = fresh_copy()
    kl = dst / "KNOWN_LIMITS.md"
    lines = kl.read_text(encoding="utf-8").splitlines(True)
    keep = [l for l in lines if "AUTHORITY-MARKER:" not in l]
    assert len(keep) < len(lines), "夹具失效：KNOWN_LIMITS.md 里找不到口径权威标记行"
    kl.write_text("".join(keep), encoding="utf-8")
    rc, out = run("tools/ci_checks.py", dst)
    assert rc != 0, "删掉口径权威标记行后 rc=0 —— 宽 except 的锚没接上"
    assert "FAIL except_policy" in out, \
        f"删掉权威标记却没指名 FAIL except_policy（断言可能被掏空）：{_first(out, 'except_policy')}"
    # 副本没有 .git，repo_hygiene 必定先红；点名必须点被检的那一条，不能取「第一条 FAIL」
    named = next((l.strip()[:200] for l in out.splitlines() if l.startswith("FAIL except_policy")), "")
    return f"删权威标记⇒rc={rc} FAIL except_policy（{named}）"


case("删一项检查", delete_one_check)
case("只跑一半", run_half)
case("ci_checks 空清单", empty_registry)
case("golden 全 SKIP", golden_all_skip)
case("golden 空清单", golden_empty_manifests)
case("golden 少一个清单", golden_one_manifest_missing)
case("ci_entry 非法 status", ci_entry_illegal_status)
case("ci_entry --only skip/partial", ci_entry_partial_skip)
case("quickstart 校验分支有锁", quickstart_branch_locked)
case("repo_clean 种密必红", repo_clean_bites)
case("declarations 删声明必红", declarations_bite)
case("except_policy 删权威标记必红", except_policy_bites)

print(f"SUMMARY degenerate pass={len(passed)} fail={len(failed)} of {len(passed) + len(failed)} cases")
_TOOLS = str(ROOT / "tools")
if _TOOLS not in sys.path:
    sys.path.append(_TOOLS)
from gate.step_result import emit_step_from_rc  # noqa: E402
sys.exit(emit_step_from_rc("degenerate", 1 if failed else 0, total=len(passed) + len(failed)))
