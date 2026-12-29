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
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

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


case("list_bare_names", t_list_bare)
case("help_maps_steps", t_help_maps_steps)
case("only_accepts_all", t_only_accepts_all)
case("json_clean_stderr", t_json_clean_stderr)
case("illegal_status_rejected", t_illegal_status_rejected)

print("SUMMARY pass=%d fail=%d total=%d" % (len(passed), len(failed), len(passed) + len(failed)))
sys.exit(1 if failed else 0)
