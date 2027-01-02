#!/usr/bin/env python3
"""入口契约夹具：ci_entry.py 的 `--list` / `--help` / `--only` / `--json` 四条对外承诺。

为什么必须有用例：这四条承诺原先只写在 docstring 里，没人验过。
 - `--list` 一度是「步名 + 说明」混排，机读方只能靠正则切；现在契约是「一行一个裸名」。
 - `--help` 才是人读说明的去处（步→命令），--list 不再兼任。
 - `--only` 必须吃得下 `--list` 的每一个名字。
 - `--json` 成功路径 stderr 必须是 0 字节（错误才走 stderr）。
 - `status` 出口必须过白名单：变异把 _plain 的 "pass" 改成 "PASS"，原先照样 rc=0 且
   非法值原样进 JSON —— 这里把那次变异固化成红灯（改坏 ⇒ rc=2、stderr 点名、不出 JSON）。

只在临时副本里改坏代码，绝不碰当前工作树。
"""
import contextlib
import importlib.util
import io
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
ENTRY = ROOT / "tools" / "ci_entry.py"
TMP = os.environ.get("TMPDIR") or tempfile.gettempdir()
LEGAL = {"pass", "fail", "skip", "unverified"}
RE_BARE = re.compile(r"^[a-z0-9_-]+$")
IGNORE = shutil.ignore_patterns(".git", "__pycache__", "*.pyc", ".venv")

passed, failed = [], []


def run(entry, cwd, args=()):
    return subprocess.run([sys.executable, str(entry)] + list(args),
                          cwd=str(cwd), capture_output=True, text=True)


def case(name, fn):
    try:
        detail = fn()
        passed.append(name)
        print("PASS  %s | %s" % (name, detail))
    except AssertionError as exc:
        failed.append(name)
        print("FAIL  %s | %s" % (name, exc))
    except Exception as exc:  # 夹具自身炸了也算红，不静默
        failed.append(name)
        print("FAIL  %s | 夹具异常 %s: %s" % (name, type(exc).__name__, exc))


def list_names():
    p = run(ENTRY, ROOT, ["--list"])
    assert p.returncode == 0, "--list rc=%d stderr=%r" % (p.returncode, p.stderr[:200])
    return p.stdout


def t_list_bare():
    out = list_names()
    lines = out.splitlines()
    assert lines, "--list 一行都没输出"
    bad = [ln for ln in lines if not RE_BARE.match(ln)]
    assert not bad, "--list 有非裸名行：%r" % bad[:5]
    assert len(lines) >= 8, "--list 只有 %d 个步名（默认链就 8 步）" % len(lines)
    assert len(set(lines)) == len(lines), "--list 有重名：%r" % lines
    return "%d 个裸名，0 行装饰" % len(lines)


def t_help_maps_steps():
    names = list_names().splitlines()
    p = run(ENTRY, ROOT, ["--help"])
    assert p.returncode == 0, "--help rc=%d" % p.returncode
    missing = [n for n in names if n not in p.stdout]
    assert not missing, "--help 少了步名：%r" % missing
    assert "--only $(python3 tools/ci_entry.py --list)" in p.stdout, \
        "--help 没写「--only 直接吃 --list」的用法示例"
    assert "demo/_mutant.py" in p.stdout, "--help 没给步→命令（demo 的两条命令）"
    return "--help 覆盖 %d/%d 步名 + --only 用法" % (len(names), len(names))


def t_only_accepts_all():
    names = list_names().splitlines()
    # 未知步名的报错会把「可选」全集打出来：拿它和 --list 比对，等价于逐个试过 --only。
    p = run(ENTRY, ROOT, ["--only", "__no_such_step__"])
    assert p.returncode == 2, "未知步名应 rc=2，实际 %d" % p.returncode
    m = re.search(r"可选：(.+)$", p.stderr.strip(), re.M)
    assert m, "未知步名的 stderr 没有「可选：」清单：%r" % p.stderr[:200]
    accepted = [x.strip() for x in m.group(1).split(",") if x.strip()]
    assert accepted == names, "--only 接受集与 --list 不一致：%r vs %r" % (accepted, names)
    return "--only 接受集 == --list（%d 个）" % len(accepted)


def t_json_clean_stderr():
    p = run(ENTRY, ROOT, ["--only", "adopt_smoke", "--json"])
    assert p.returncode in (0, 1), "--json rc=%d（只允许 0/1）stderr=%r" % (p.returncode, p.stderr[:200])
    assert p.stderr == "", "--json 成功路径 stderr 必须 0 字节，实际 %d 字节：%r" % (
        len(p.stderr.encode()), p.stderr[:200])
    data = json.loads(p.stdout)
    assert data.get("partial") is True, "--only 跑出来的 JSON 应带 partial=true"
    statuses = [c["status"] for c in data["checks"]]
    assert set(statuses) <= LEGAL, "JSON 里有非法 status：%r" % (set(statuses) - LEGAL)
    assert data["summary"]["total"] == len(data["checks"]), "summary.total 与 checks 条数不一致"
    for k in ("pass", "fail", "skip", "unverified"):
        assert data["summary"][k] == statuses.count(k), "summary.%s 计数不一致" % k
    assert data["rc"] == p.returncode, "JSON 里的 rc 与进程 rc 不一致"
    return "rc=%d，%d 条，stderr 0 字节" % (p.returncode, len(statuses))


def t_illegal_status_rejected():
    base = pathlib.Path(tempfile.mkdtemp(prefix="qp-entry-", dir=TMP))
    work = base / "qp"
    shutil.copytree(ROOT, work, ignore=IGNORE)
    entry = work / "tools" / "ci_entry.py"
    src = entry.read_text(encoding="utf-8")
    old = '"pass", "detail"'
    assert old in src, "夹具失效：_plain 的 pass 字面量改过，需同步本用例"
    entry.write_text(src.replace(old, '"PASS", "detail"', 1), encoding="utf-8")
    p = run(entry, work, ["--only", "adopt_smoke", "--json"])
    try:
        assert p.returncode == 2, "非法 status 应 rc=2，实际 %d" % p.returncode
        assert "非法 status" in p.stderr, "stderr 没点名「非法 status」：%r" % p.stderr[:200]
        assert p.stdout.strip() == "", "非法 status 时不许输出 JSON，实际 %r" % p.stdout[:200]
    finally:
        shutil.rmtree(base, ignore_errors=True)
    return "变异 PASS ⇒ rc=2 + stderr 点名 + stdout 空"


def _load_entry():
    sp = importlib.util.spec_from_file_location("ci_entry_r16b3", str(ENTRY))
    m = importlib.util.module_from_spec(sp)
    sp.loader.exec_module(m)
    return m


def t_outer_step_timeout_unverified_group_killed():
    """迭代16-B3：外层步级超时 ⇒ unverified rc=2（不折绿）+ 独立进程组整组回收（含孙进程）。"""
    m = _load_entry()
    marker = "r16b3_slow_%d" % os.getpid()
    slow = ("import subprocess, time; "
            "subprocess.Popen(['sh', '-c', 'sleep 60 # %s']); time.sleep(60)" % marker)
    m.STEPS = (("slow1", ["-c", slow], False),)
    m.EXTRA_STEPS = ()
    m.ALL_STEPS = m.STEPS
    m._step_timeout = lambda _n: 1
    buf = io.StringIO()
    t0 = time.time()
    with contextlib.redirect_stdout(buf):
        rc = m.main(["--json"])
    el = time.time() - t0
    data = json.loads(buf.getvalue().strip().splitlines()[-1])
    chk = data["checks"][0]
    assert rc == 2 and data["rc"] == 2, "超时应 rc=2，实际 rc=%s data.rc=%s" % (rc, data["rc"])
    assert chk["status"] == "unverified", "超时 status=%r 应为 unverified（不假绿/不折 pass）" % chk["status"]
    assert "超时" in chk["detail"], "detail 没写超时：%r" % chk["detail"]
    assert el < 15, "步级超时没生效，跑了 %.1fs" % el
    left = "?"
    for _ in range(25):
        pg = subprocess.run(["pgrep", "-f", marker], capture_output=True, text=True)
        left = pg.stdout.strip()
        if not left:
            break
        time.sleep(0.2)
    assert not left, "超时后仍有孙进程残留：%r" % left
    return "rc=2 unverified elapsed=%.1fs 无残留" % el


def t_outer_spawn_error_is_fail():
    """迭代16-B3：子进程起不来（spawn_error）⇒ fail rc=1，不许静默/假绿。"""
    m = _load_entry()
    m.STEPS = (("bad1", ["-c", "pass"], False),)
    m.EXTRA_STEPS = ()
    m.ALL_STEPS = m.STEPS
    m.PY = str(ROOT / "tools" / "no-such-python-r16b3")
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = m.main(["--json"])
    data = json.loads(buf.getvalue().strip().splitlines()[-1])
    chk = data["checks"][0]
    assert rc == 1, "spawn_error 应 rc=1，实际 %d" % rc
    assert chk["status"] == "fail" and "起不来" in chk["detail"], "detail=%r" % chk["detail"]
    return "spawn_error ⇒ fail rc=1"


def t_profile_consumers_derived_from_declarations():
    """迭代17-B6：PROFILE_* 从消费者自声明 + 源码接线派生（非手抄、非恒等）；gate_selftests 不算消费方。"""
    m = _load_entry()
    want = {"ci_checks", "privacy_scan", "meta_r3", "name_hygiene", "declarations",
            "attack_surface", "manifest_check", "trustroot_gate", "portability_literals"}
    assert set(m.PROFILE_DEPENDENT) == want, "派生 dependent 变样：%r" % (m.PROFILE_DEPENDENT,)
    assert set(m.PROFILE_AWARE) == want, "派生 aware 变样：%r" % (m.PROFILE_AWARE,)
    assert "gate_selftests" not in m.PROFILE_DEPENDENT, \
        "gate_selftests 仍被当消费方（runner 清 ambient override，它不是 --profile 消费者）"
    assert "gate_selftests" not in m.PROFILE_AWARE
    missing = [p for p in m.PROFILE_CONSUMPTION_POINTS.values()
               if not os.path.exists(os.path.join(str(m.ROOT), p))]
    assert not missing, "消费点文件不在仓：%r" % missing
    return "派生 %d 项，gate_selftests 已移出" % len(m.PROFILE_DEPENDENT)


def t_profile_unconsumed_branch_reachable():
    """迭代17-B6：差值非空时 profile-unconsumed 分支可达（B10 语义，monkeypatch 级可达性）。"""
    m = _load_entry()
    assert not any(m._profile_unconsumed(n) for n in m.PROFILE_DEPENDENT), "当前应有 0 个 unconsumed"
    assert set(m.PROFILE_DEPENDENT) == set(m.PROFILE_AWARE)
    old = m.PROFILE_AWARE
    m.PROFILE_AWARE = tuple(n for n in old if n != "privacy_scan")
    try:
        assert m._profile_unconsumed("privacy_scan") is True, "摘掉 wiring 后 helper 应报 unconsumed"
        assert m._profile_unconsumed("ci_checks") is False
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = m.main(["--only", "privacy_scan", "--profile", "profile/qing", "--json"])
        data = json.loads(buf.getvalue().strip().splitlines()[-1])
        names = {c["name"]: c["status"] for c in data["checks"]}
        assert names.get("privacy_scan.profile-unconsumed") == "unverified", "profile-unconsumed 记录缺失：%r" % names
        assert rc == 2, "有 unconsumed 时顶层应 rc=2，实际 %d" % rc
    finally:
        m.PROFILE_AWARE = old
    return "差值分支 main 级可达（rc=2）"


def t_profile_wiring_removal_turns_red():
    """迭代17-B6 主链级可证伪：临时副本里摘掉 privacy_scan 的 override 接线调用 ⇒ 派生 aware 掉一项
    ⇒ 真跑 ci_entry --profile 出现 privacy_scan.profile-unconsumed unverified。"""
    base = pathlib.Path(tempfile.mkdtemp(prefix="qp-prof-", dir=TMP))
    work = base / "qp"
    shutil.copytree(ROOT, work, ignore=IGNORE)
    try:
        ps = work / "tools" / "privacy_scan.py"
        src = ps.read_text(encoding="utf-8")
        call = "d = policy_override_obj(p, base)"
        assert call in src, "夹具失效：privacy_scan 接线调用改过，需同步本用例"
        ps.write_text(src.replace(call, "d = None", 1), encoding="utf-8")
        sp = importlib.util.spec_from_file_location("ci_entry_r17b6_mut", str(work / "tools" / "ci_entry.py"))
        mm = importlib.util.module_from_spec(sp)
        sp.loader.exec_module(mm)
        assert "privacy_scan" in mm.PROFILE_DEPENDENT, "声明派生的 dependent 应仍有 privacy_scan"
        assert "privacy_scan" not in mm.PROFILE_AWARE, "摘掉接线调用后 aware 不该含 privacy_scan"
        assert mm._profile_unconsumed("privacy_scan") is True
        p = run(work / "tools" / "ci_entry.py", work,
                ["--only", "privacy_scan", "--profile", "profile/qing", "--json"])
        data = json.loads(p.stdout)
        names = {c["name"]: c["status"] for c in data["checks"]}
        assert names.get("privacy_scan.profile-unconsumed") == "unverified", \
            "profile-unconsumed 记录缺失：%r" % list(names)[:12]
        assert p.returncode == 2, "有 unconsumed 时顶层应 rc=2，实际 %d" % p.returncode
        return "摘接线 ⇒ aware 掉出 + 主链 profile-unconsumed 记录 + rc=2"
    finally:
        shutil.rmtree(base, ignore_errors=True)


def t_runner_strips_ambient_override():
    """迭代16-B3：gate_selftests runner 默认给 selftest 子进程清 GATE_POLICY_OVERRIDE，opt-in 才保留。"""
    sp = importlib.util.spec_from_file_location("rgs_r16b3", str(ROOT / "tools" / "run_gate_selftests.py"))
    m = importlib.util.module_from_spec(sp)
    sp.loader.exec_module(m)
    old = os.environ.get("GATE_POLICY_OVERRIDE")
    os.environ["GATE_POLICY_OVERRIDE"] = "/tmp/fake-override-r16b3.json"
    try:
        env = m._child_env("t13b3_yaml_only_selftest")
        assert "GATE_POLICY_OVERRIDE" not in env, "默认应清掉 ambient override"
        old_opt = m.PROFILE_OVERRIDE_OPT_IN
        m.PROFILE_OVERRIDE_OPT_IN = ("opt_in_mod",)
        try:
            env2 = m._child_env("opt_in_mod")
            assert env2.get("GATE_POLICY_OVERRIDE") == "/tmp/fake-override-r16b3.json", \
                "opt-in 模块应保留 override"
        finally:
            m.PROFILE_OVERRIDE_OPT_IN = old_opt
    finally:
        if old is None:
            os.environ.pop("GATE_POLICY_OVERRIDE", None)
        else:
            os.environ["GATE_POLICY_OVERRIDE"] = old
    return "默认清 / opt-in 保留"


case("list_bare_names", t_list_bare)
case("help_maps_steps", t_help_maps_steps)
case("only_accepts_all", t_only_accepts_all)
case("json_clean_stderr", t_json_clean_stderr)
case("illegal_status_rejected", t_illegal_status_rejected)
case("outer_step_timeout_unverified_group_killed", t_outer_step_timeout_unverified_group_killed)
case("outer_spawn_error_is_fail", t_outer_spawn_error_is_fail)
case("profile_consumers_derived_from_declarations", t_profile_consumers_derived_from_declarations)
case("profile_unconsumed_branch_reachable", t_profile_unconsumed_branch_reachable)
case("profile_wiring_removal_turns_red", t_profile_wiring_removal_turns_red)
case("runner_strips_ambient_override", t_runner_strips_ambient_override)

print("SUMMARY pass=%d fail=%d total=%d" % (len(passed), len(failed), len(passed) + len(failed)))
_TOOLS = str(ROOT / "tools")
if _TOOLS not in sys.path:
    sys.path.append(_TOOLS)
from gate.step_result import emit_step_from_rc  # noqa: E402
sys.exit(emit_step_from_rc("degenerate", 1 if failed else 0, total=len(passed) + len(failed)))
