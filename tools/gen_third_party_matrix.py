#!/usr/bin/env python3
"""gen_third_party_matrix.py — R16-B6：可复现「第三方最小仓」门禁自检矩阵。

背景：B13 披露的第三方矩阵（51 selftests: 15 pass / 0 fail / 36 unverified）是手工在
/tmp/r15b13/acme_tp 载体上跑出来的，配方只写在报告里，仓内无脚本、无 make 目标。
本脚本把配方固化：从当前仓库代码（--source，默认本仓根）生成一个最小第三方仓，
再在其上运行 python3 -B tools/run_gate_selftests.py --timeout N，打印并校验计数。

生成内容（与 B13 配方一致）：
  tools/、packages/            整份复制（跳过 __pycache__/*.pyc/.pytest_cache）
  _gate_loader.py             复制
  gate-policy.json            源 policy 改写：profile=acme、repo.slug=acme/service、
                               contract 四个字段清空（去掉 ci_packages 等本仓契约）
  profile/acme/policy_overlay.json   源 overlay 的 identity/scope；allowed_emails 换成
                              bot@<profile>.example，scope.name_aliases 清空（→ name-key 自检 unverified）
  profile/acme/deployment_literals.json  源 profile 的字面表原样复制。注意：字面表包含
                              部署 owner 字面（t6b1 注入用例需要它作为「命中字面」），所以
                              该文件带源 profile 的 profile 字段——这是 B13 实测配方的一部分，
                              不是笔误；不复制它 t6b1 类自检会 fixture-missing。
  git init + 单 commit（固定 bot 身份，不继承源仓历史）
  release-gate.policy.yaml    故意不提供（最小第三方仓没有该文件；依赖它的 selftest
                              按 fixture-missing 披露）。不要默认带上：该 YAML 是源仓
                              策略，带上等于把源仓口径冒充第三方口径。

用法：
  python3 tools/gen_third_party_matrix.py [--workdir DIR] [--clean] [--timeout N]
      [--profile acme] [--slug acme/service] [--only NAME...] [--no-run] [--allow-fail]
  make third-party-matrix            # 默认临时目录；--timeout 默认取自 timeouts.py 单源
  make third-party-matrix WORKDIR=/path/to/wd TIMEOUT=240   # 显式覆盖

默认预算（迭代17-B5 单源）：tools/gate/timeouts.py::THIRD_PARTY_MATRIX_TIMEOUT_S（300s，
覆盖实测 t2_selftest 慢模块 240s）。本脚本默认值与 Makefile 默认 TIMEOUT 均从该常量派生，
不得各自写字面量。

退出码：0 = 矩阵跑完且 fail=0 且 timeout=0（unverified 允许，按实测披露）；
        1 = 有 fail/timeout、runner rc/SUMMARY/模块行计数一致性校验失败、或 runner 未产出 SUMMARY；
        2 = 用法/夹具构建/策略 schema 校验失败。
备注（R16-S6 / 迭代17-B5）：runner 自身 rc=2 表示「无 fail 但有 unverified」——不算失败，本脚本仍返回 0；
        但 timeout>0 必须返回非 0（--allow-fail 也不豁免）；runner rc 与 SUMMARY 计数不一致
        （total≠pass+fail+unverified+timeout、rc 与 fail/timeout/unverified 不符、模块行计数≠SUMMARY）
        一律判一致性失败返回 1。SUMMARY 解析兼容旧格式与 R16-S2 起末尾追加 unverified_name_key /
        unverified_fixture_missing 字段的新格式（字段顺序不限，未知附加字段忽略）。
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
_TOOLS_DIR = Path(__file__).resolve().parent
if str(_TOOLS_DIR) not in sys.path:
    sys.path.append(str(_TOOLS_DIR))
from gate.timeouts import THIRD_PARTY_MATRIX_TIMEOUT_S  # noqa: E402  # reason: 预算单源（timeouts.py）

IGNORE = shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo", ".pytest_cache")
DEFAULT_PROFILE = "acme"
DEFAULT_SLUG = "acme/service"
# 迭代17-B5：默认超时来自 tools/gate/timeouts.py 单源（原字面量 45 → t2_selftest timeout）
DEFAULT_TIMEOUT = THIRD_PARTY_MATRIX_TIMEOUT_S

SUMMARY_RE = re.compile(r"^SUMMARY\s+selftests\s+(\S.*?)\s*$")
_KV_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)=(\S+)")
LINE_RE = re.compile(r"^(\S+)\s+(pass|fail|timeout|unverified\([^)]*\))\s+rc=(\S+)\s*(.*)$")
SUMMARY_REQUIRED = ("total", "pass", "fail", "unverified", "timeout", "elapsed", "key")
# R16-S2 起 runner 在 SUMMARY 末尾追加分类计数；旧格式没有这两个字段 → 回退按模块行统计
UNVERIFIED_LABELS = {
    "unverified_name_key": "unverified(name-key)",
    "unverified_fixture_missing": "unverified(fixture-missing)",
}


def _parse_summary(line):
    """解析 SUMMARY 行（兼容旧格式与末尾追加 unverified_* 字段的新格式）。"""
    m = SUMMARY_RE.match(line)
    if not m:
        return None
    kv = dict(_KV_RE.findall(m.group(1)))
    if any(k not in kv for k in SUMMARY_REQUIRED):
        return None
    try:
        summary = {
            "total": int(kv["total"]), "pass": int(kv["pass"]),
            "fail": int(kv["fail"]), "unverified": int(kv["unverified"]),
            "timeout": int(kv["timeout"]), "elapsed": float(kv["elapsed"].rstrip("s")),
            "key": kv["key"],
        }
        for field in UNVERIFIED_LABELS:
            if field in kv:
                summary[field] = int(kv[field])
    except ValueError:
        return None
    return summary


def _resolve_breakdown(summary, line_breakdown):
    """SUMMARY 自带分类计数优先；旧格式无该字段时回退按模块行统计。

    返回 (展示用 breakdown, 告警行 or None)。"""
    structured = {label: summary[field] for field, label in UNVERIFIED_LABELS.items()
                  if field in summary}
    if not structured:
        return line_breakdown, None
    if line_breakdown and structured != line_breakdown:
        return structured, "UNVERIFIED_BREAKDOWN_MISMATCH summary=%s lines=%s" % (
            " ".join("%s=%d" % kv for kv in sorted(structured.items())),
            " ".join("%s=%d" % kv for kv in sorted(line_breakdown.items())))
    return structured, None


def _consistency_errors(summary, runner_rc, line_counts):
    """迭代17-B5：校验 runner rc / SUMMARY 计数 / 模块行计数三者一致。

    runner rc 契约（tools/run_gate_selftests.py）：1 = 有 fail 或 timeout；
    2 = 无 fail 但 unverified>0；0 = 全 pass。返回错误清单（空 = 一致）。
    """
    errs = []
    for k in ("total", "pass", "fail", "unverified", "timeout"):
        if summary[k] < 0:
            errs.append("negative SUMMARY field %s=%s" % (k, summary[k]))
    add = summary["pass"] + summary["fail"] + summary["unverified"] + summary["timeout"]
    if summary["total"] != add:
        errs.append("SUMMARY total=%d != pass+fail+unverified+timeout=%d"
                    % (summary["total"], add))
    expected_rc = 1 if (summary["fail"] > 0 or summary["timeout"] > 0) else (
        2 if summary["unverified"] > 0 else 0)
    if runner_rc != expected_rc:
        errs.append("runner rc=%s inconsistent with SUMMARY (fail=%d timeout=%d unverified=%d"
                    " → expected rc=%d)" % (runner_rc, summary["fail"], summary["timeout"],
                                           summary["unverified"], expected_rc))
    line_total = sum(line_counts.values())
    if line_total != summary["total"]:
        errs.append("module lines=%d != SUMMARY total=%d" % (line_total, summary["total"]))
    for k in ("pass", "fail", "unverified", "timeout"):
        if line_counts.get(k, 0) != summary[k]:
            errs.append("module lines %s=%d != SUMMARY %s=%d"
                        % (k, line_counts.get(k, 0), k, summary[k]))
    return errs


def _exit_code_for(summary, consistency_errors, allow_fail=False):
    """迭代17-B5 退出码契约：一致性错误=1；timeout>0 恒为 1（--allow-fail 也不豁免）；
    fail>0=1（--allow-fail 调试豁免）；无 fail/timeout（含 unverified-only / runner rc=2）=0。"""
    if consistency_errors:
        return 1
    if summary["timeout"] > 0:
        return 1
    if summary["fail"] > 0 and not allow_fail:
        return 1
    return 0


def _err(msg, rc=2):
    print("ERROR: %s" % msg, file=sys.stderr)
    sys.exit(rc)


def _resolve_workdir(raw, source, clean):
    if raw:
        target = Path(raw).expanduser().resolve()
        if target == Path("/") or target == source.resolve():
            _err("拒绝使用 %s 作为工作目录" % target)
        if target.exists():
            if not clean:
                if target.is_file():
                    _err("工作目录 %s 已存在且是文件（--clean 可删）" % target)
                if any(target.iterdir()):
                    _err("工作目录 %s 非空；加 --clean 清空后重建，或换目录" % target)
            else:
                if target.is_dir():
                    shutil.rmtree(target)
                else:
                    target.unlink()
        target.mkdir(parents=True, exist_ok=True)
        return target
    return Path(tempfile.mkdtemp(prefix="third_party_matrix_"))


def _validate_policy(target):
    """用生成仓自身的 tools.gate.policy.load_file 校验 schema + overlay。"""
    code = (
        "import sys; sys.path.insert(0, '.'); "
        "from tools.gate import policy; "
        "p = policy.load_file('gate-policy.json'); "
        "print('POLICY_VALID version=%s profile=%s' % (p.get('version'), p.get('profile')))"
    )
    res = subprocess.run(
        [sys.executable, "-I", "-B", "-c", code],
        cwd=str(target), capture_output=True, text=True, timeout=120,
    )
    out = (res.stdout or "") + (res.stderr or "")
    if res.returncode != 0:
        _err("生成的 policy schema/overlay 校验失败 rc=%s\n%s" % (res.returncode, out.strip()))
    return out.strip().splitlines()[-1] if out.strip() else ""


def build_fixture(source, target, profile, slug):
    for d in ("tools", "packages"):
        src_d = source / d
        if not src_d.is_dir():
            _err("源仓缺 %s" % src_d)
        shutil.copytree(src_d, target / d, ignore=IGNORE)
    loader = source / "_gate_loader.py"
    if not loader.is_file():
        _err("源仓缺 _gate_loader.py")
    shutil.copy2(loader, target / "_gate_loader.py")

    raw = json.loads((source / "gate-policy.json").read_text(encoding="utf-8"))
    src_profile = raw.get("profile")
    if not src_profile:
        _err("源 gate-policy.json 无 profile 字段")
    overlay_src = source / "profile" / str(src_profile) / "policy_overlay.json"
    if not overlay_src.is_file():
        _err("源仓缺 %s" % overlay_src)
    src_overlay = json.loads(overlay_src.read_text(encoding="utf-8"))

    pol = json.loads(json.dumps(raw))  # deep copy
    pol["profile"] = profile
    repo = dict(pol.get("repo") or {})
    repo["slug"] = slug
    pol["repo"] = repo
    pol["contract"] = {
        "required_ci_jobs": [],
        "required_make_targets": [],
        "production_assets": [],
        "external_contexts": {},
    }
    # 与 B13 配方一致：identity/scope 走 profile overlay，不在 gate-policy.json 内联
    pol.pop("identity", None)
    pol.pop("scope", None)
    (target / "gate-policy.json").write_text(
        json.dumps(pol, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    ident = dict(src_overlay.get("identity") or {})
    ident["allowed_emails"] = ["bot@%s.example" % profile]
    ident.setdefault("allowed_email_domains", [])
    scope = dict(src_overlay.get("scope") or {})
    scope["name_aliases"] = []
    ov = {
        "profile": profile,
        "note": "R16-B6 生成的最小第三方载体：identity/scope 由 profile.py 合并；"
                "name_aliases 清空（name-key 相关自检按 unverified 披露）。",
        "identity": ident,
        "scope": scope,
    }
    prof_dir = target / "profile" / profile
    prof_dir.mkdir(parents=True, exist_ok=True)
    (prof_dir / "policy_overlay.json").write_text(
        json.dumps(ov, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    lit_src = source / "profile" / str(src_profile) / "deployment_literals.json"
    if not lit_src.is_file():
        _err("源仓缺 %s" % lit_src)
    shutil.copy2(lit_src, prof_dir / "deployment_literals.json")

    env = dict(os.environ)
    env.update({
        "GIT_AUTHOR_NAME": "acme-bot",
        "GIT_AUTHOR_EMAIL": "bot@%s.example" % profile,
        "GIT_COMMITTER_NAME": "acme-bot",
        "GIT_COMMITTER_EMAIL": "bot@%s.example" % profile,
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_SYSTEM": os.devnull,
    })
    for args in (["git", "init", "-q"],
                 ["git", "add", "-A"],
                 ["git", "commit", "-q", "-m", "third-party fixture (R16-B6)"]):
        res = subprocess.run(args, cwd=str(target), env=env,
                             capture_output=True, text=True, timeout=120)
        if res.returncode != 0:
            _err("git 步骤失败 %s rc=%s\n%s" % (args, res.returncode,
                                               (res.stdout + res.stderr).strip()))
    return src_profile


def run_runner(target, timeout, only):
    cmd = [sys.executable, "-B", "tools/run_gate_selftests.py", "--timeout", str(timeout)]
    if only:
        cmd += ["--only", *only]
    print("RUN: (cwd=%s) %s" % (target, " ".join(cmd)), flush=True)
    t0 = time.time()
    out_lines = []
    proc = subprocess.Popen(cmd, cwd=str(target), stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, bufsize=1)
    stream = proc.stdout
    assert stream is not None
    for line in stream:
        line = line.rstrip("\n")
        out_lines.append(line)
        print(line, flush=True)
    runner_rc = proc.wait()
    elapsed = time.time() - t0
    return runner_rc, elapsed, out_lines


def main(argv=None):
    ap = argparse.ArgumentParser(description="生成最小第三方仓并运行 gate selftests 矩阵")
    ap.add_argument("--source", default=str(REPO_ROOT), help="源仓库根（默认本仓）")
    ap.add_argument("--workdir", default=None, help="夹具工作目录（默认临时目录）")
    ap.add_argument("--clean", action="store_true", help="工作目录已存在时先清空")
    ap.add_argument("--profile", default=DEFAULT_PROFILE)
    ap.add_argument("--slug", default=DEFAULT_SLUG)
    ap.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT,
                    help="传给 run_gate_selftests.py 的单模块超时秒"
                         "（默认 %d，取自 tools/gate/timeouts.py 单源）" % DEFAULT_TIMEOUT)
    ap.add_argument("--only", nargs="*", default=None, help="只跑指定 selftest 模块")
    ap.add_argument("--no-run", action="store_true", help="只生成+校验夹具，不跑矩阵")
    ap.add_argument("--allow-fail", action="store_true",
                    help="调试用：有 fail 也返回 0（timeout>0、一致性校验失败仍返回 1）")
    args = ap.parse_args(argv)

    source = Path(args.source).expanduser().resolve()
    if not (source / "tools" / "run_gate_selftests.py").is_file():
        _err("源仓根不合法（缺 tools/run_gate_selftests.py）：%s" % source)
    if not re.match(r"^[a-z0-9][a-z0-9-]*$", args.profile):
        _err("profile 名不合法：%r" % args.profile)

    target = _resolve_workdir(args.workdir, source, args.clean)
    print("FIXTURE workdir=%s profile=%s slug=%s" % (target, args.profile, args.slug))

    src_profile = build_fixture(source, target, args.profile, args.slug)
    print("FIXTURE_BUILT source_profile=%s" % src_profile)
    print("POLICY_CHECK %s" % _validate_policy(target))

    if args.no_run:
        print("NO_RUN workdir=%s" % target)
        return 0

    runner_rc, elapsed, lines = run_runner(target, args.timeout, args.only)

    summary = None
    breakdown = {}
    fails = []
    line_counts = {"pass": 0, "fail": 0, "unverified": 0, "timeout": 0}
    for line in lines:
        parsed = _parse_summary(line)
        if parsed is not None:
            summary = parsed
        m2 = LINE_RE.match(line)
        if m2 and not line.startswith("RUN:") and not line.startswith("SUMMARY"):
            mod, st, rc, _rest = m2.groups()
            if st.startswith("unverified("):
                breakdown[st] = breakdown.get(st, 0) + 1
                line_counts["unverified"] += 1
            else:
                line_counts[st] = line_counts.get(st, 0) + 1
                if st in ("fail", "timeout"):
                    fails.append("%s [%s rc=%s]" % (mod, st, rc))

    if summary is None:
        print("RESULT FAIL no SUMMARY parsed (runner rc=%s elapsed=%.1fs)" % (runner_rc, elapsed),
              file=sys.stderr)
        return 1

    print("THIRD_PARTY_MATRIX_RESULT workdir=%s runner_rc=%s wall=%.1fs "
          "total=%d pass=%d fail=%d unverified=%d timeout=%d key=%s" % (
              target, runner_rc, elapsed, summary["total"], summary["pass"],
              summary["fail"], summary["unverified"], summary["timeout"], summary["key"]))
    breakdown, mismatch = _resolve_breakdown(summary, breakdown)
    if breakdown:
        print("UNVERIFIED_BREAKDOWN " + " ".join(
            "%s=%d" % (k, v) for k, v in sorted(breakdown.items())))
    if mismatch:
        print(mismatch)
    if fails:
        print("FAILED_MODULES " + "; ".join(fails))

    consistency = _consistency_errors(summary, runner_rc, line_counts)
    if mismatch:
        consistency.append(mismatch)
    for err in consistency:
        print("CONSISTENCY_ERROR: %s" % err, file=sys.stderr)
    rc = _exit_code_for(summary, consistency, allow_fail=args.allow_fail)
    if rc != 0:
        print("THIRD_PARTY_MATRIX_EXIT rc=%d consistency_errors=%d"
              % (rc, len(consistency)), file=sys.stderr)
    return rc


if __name__ == "__main__":
    sys.exit(main())
