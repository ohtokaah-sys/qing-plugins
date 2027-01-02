#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""一条命令验全部证据（仓内正式入口，仅标准库）。

外部评审说「未核实」的常见原因不是没测，而是**没有一条可复现的命令**。这个入口就是那条命令：
跑完所有门禁，并把「门禁本身会不会变成纸门」一起验掉。

判定项（19 条，清单见 `ITEM_TABLE`；MIN_ITEMS 由项表长度派生，少一条/多一条没登记都判 FAIL，
防止「只跑一半」也算绿）：

  ① 目标 RC —— `make ci` / `make test` / `make golden` / `make conformance`
     要求 RC=0 **且** 输出里有对应的 `SUMMARY` 行（跑空、跑半、命令被改名都在这里露馅）。
  ② 退化输入（临时副本里做，不动工作树）—— 全 SKIP / 空清单 / 清单被删，三者都必须非 0：
     `GOLDEN_FORCE_SKIP=1`（每包都算 SKIP）、清空 9 个包清单（空集合）、删掉单包清单（少一个）。
  ③ 隐私 —— 工作树 `tools/privacy_scan.py` 必须 0 命中且真扫过文件（扫描数 > 0）；
     前置要求工作树干净（`git status --porcelain` 非空 ⇒ 该项失败并写明原因：脏树上的
     「0 命中」不代表任何可发布状态）。人名维度默认不查，证据必须原样带出
     `person_rule=off` 与 `unverified`，不能把「没查」报告成「干净」；
     给了 `PRIVACY_TERMS` 私有清单则标「外部清单 n 条」。
     另做空树退化：只剩扫描器自己时必须被判失败（否则「扫了 0 个文件」会被当成干净）。
  ④ git 元数据 —— `git log --all` 的作者/提交者只允许一个身份；提交信息不得含本机路径、主机名、
     人名（路径/主机/IP/凭据走 privacy_scan 的通用规则，人名走同一个外置 terms 口径）。
     两项都带 A/B 对照：临时仓里植入外来身份 / 合成泄漏值，检查器必须判红（证明它不是空转）。
  ⑤ 基线一致性 —— `tools/gen_baseline.py --check`（比 pass/fail/skip + 用例级 cases + RC）；
     再在临时仓里篡改 skip 与 cases，两次都必须非 0，未篡改的对照必须为 0。

用法：
    python3 tools/evidence.py            # 人读：每项 `PASS/FAIL <名称> <证据一行>`
    python3 tools/evidence.py --json     # 末行追加机器可读 JSON（items + summary）
    make evidence                        # 同上，等价入口

退出码：0=全绿；1=任一 FAIL；2=项目数不足（保护「只跑一半」）。
"""
import argparse
import importlib.util
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _load_timeouts():
    """T13 B1：预算来自 tools/gate/timeouts.py 单源（spec 静态加载，不动态 import）。"""
    path = ROOT / "tools" / "gate" / "timeouts.py"
    spec = importlib.util.spec_from_file_location("evidence_timeouts", str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_TO = _load_timeouts()
PY = sys.executable or "python3"
# 迭代6-Q S1/AUD-09：SCRATCH 与 tests/golden/run_matrix.py::_sandbox_base() 共用同一选基逻辑
#   （旧写法 TMPDIR or gettempdir ⇒ CI 上 TMPDIR=/tmp ⇒ 临时树落在 /tmp 下，基线/豁免判定随环境漂移）。
_sb_spec = importlib.util.spec_from_file_location("_sandbox_base", ROOT / "tools" / "sandbox_base.py")
_sandbox_base = importlib.util.module_from_spec(_sb_spec)
_sb_spec.loader.exec_module(_sandbox_base)
_SB = _sandbox_base.sandbox_base()
if _SB is None:
    print("WARN 找不到非 /tmp 的沙箱父目录（/var/tmp 不可写？）：SCRATCH 退回 gettempdir，判定可能漂移",
          file=sys.stderr)
SCRATCH = Path(_SB or tempfile.gettempdir())
# 按文件路径加载扫描器（不走 sys.path：不给自己加同名模块劫持面）。
# 与扫描器共用同一套通用规则：规则只写一处，证据与门禁不会漂移。
_spec = importlib.util.spec_from_file_location("_privacy_scan", ROOT / "tools" / "privacy_scan.py")
privacy_scan = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(privacy_scan)

# 迭代8-R2a：白名单去自授权 —— 不得再读本机 `git config user.email` / 仓 HEAD 作者
# （被审对象可改写 = 让被判者自己写白名单）。只留静态可信集合；GitHub 合并提交的
# committer 另列；生效的 sha 例外只读 policy.identity.allowed_sha_exceptions（当前为空；旧静态常量仅遗留 fixture）。
# 迭代10-T4：身份白名单不再写在代码里（无 ANY-noreply 通配、无个人身份常量）；
# 全部来自 release-gate.policy.yaml 的 identity 段（见 identity_policy / identity_allowed）。
FIXTURE_IDENT_NAME = "GitHub"           # 仅 evidence 自身的退化对照夹具用（合成身份，不是授权名单）
FIXTURE_IDENT_MAIL = "noreply@github.com"

# 隐私检查不再在本文件里写死任何真实姓名/主机名/家目录：本文件自己也要过 privacy_scan，
# 而「拆码位拼串」只会把禁词搬进 .pyc（字符串常量会被常量折叠还原成原文）。现在一律复用
# privacy_scan 的通用规则，具体名走外置 terms 清单（PRIVACY_TERMS，不进仓）。
TERMS_ENV = privacy_scan.TERMS_ENV

# 判定项清单（地板从这里派生）：加/删一项就改这张表，MIN_ITEMS 自动跟着走 ——
# 不会再出现「实测 19 项 / 地板写 18」这种纸面数字（2026-12 实测就是 19 项，旧常量写了 18）。
ITEM_TABLE = (
    "makefile-targets",
    "make-ci",
    "make-test",
    "make-golden",
    "make-conformance",
    "degenerate-golden-allskip",
    "degenerate-golden-empty",
    "degenerate-golden-orphan",
    "privacy-worktree",
    "privacy-degenerate-empty",
    "git-meta-identity",
    "git-meta-message",
    "git-meta-degenerate-author",
    "git-meta-degenerate-message",
    "git-meta-degenerate-concat",
    "baseline-check",
    "baseline-degenerate-control",
    "baseline-degenerate-skip",
    "baseline-degenerate-cases",
)
MIN_ITEMS = len(ITEM_TABLE)
TARGETS = (
    ("make-ci", ["make", "ci"], "SUMMARY pass="),
    ("make-test", ["make", "test"], "SUMMARY cases"),
    ("make-golden", ["make", "golden"], "SUMMARY golden"),
    ("make-conformance", ["make", "conformance"], "SUMMARY conformance"),
)
MAKEFILE_TARGETS = ("ci", "test", "golden", "conformance", "evidence")

RESULTS = []


def record(name, ok, evidence, sec=None, unverified=False):
    status = "unverified" if unverified else ("pass" if ok else "fail")
    RESULTS.append({"name": name, "ok": status == "pass", "status": status,
                    "evidence": str(evidence)[:240],
                    "sec": round(sec, 2) if sec is not None else None})
    tag = {"pass": "PASS", "fail": "FAIL", "unverified": "UNVERIFIED"}[status]
    print(f"{tag} {name} | {str(evidence)[:200]}")


def run(cmd, cwd=None, env=None, timeout=None):
    """T13 B1：独立会话执行；超时 killpg 回收整个子进程组（不留孤儿）+ wait，再抛 TimeoutExpired。"""
    if timeout is None:
        timeout = _TO.EVIDENCE_CMD_TIMEOUT_S
    t0 = time.time()
    p = subprocess.Popen([str(c) for c in cmd], cwd=str(cwd or ROOT),
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env,
                         start_new_session=True)
    try:
        out, err = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(os.getpgid(p.pid), signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            try:
                p.kill()
            except OSError:
                pass
        try:
            out, err = p.communicate(timeout=10)
        except Exception:  # noqa: BLE001  # reason: 回收兜底，不掩盖 timeout
            out, err = "", ""
        p.stdout = out  # type: ignore[assignment]
        p.stderr = err  # type: ignore[assignment]
        raise subprocess.TimeoutExpired(cmd=[str(c) for c in cmd], timeout=timeout, output=out, stderr=err)
    p.stdout = out  # type: ignore[assignment]
    p.stderr = err  # type: ignore[assignment]
    return p, time.time() - t0


def pick(out, marker):
    for line in reversed((out or "").splitlines()):
        if marker in line:
            return line.strip()
    return ""


_tempdirs = []


def temp_tree(with_git=False):
    """工作树的临时副本（不含 .git）。需要 git 时在里面 init 一个独立仓，绝不碰主仓元数据。"""
    base = Path(tempfile.mkdtemp(prefix="evidence-", dir=str(SCRATCH)))
    dst = base / "repo"
    shutil.copytree(ROOT, dst, ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc"))
    _tempdirs.append(base)
    if with_git:
        run(["git", "init", "-q"], dst)
        run(["git", "add", "-A"], dst)
        run(["git", "-c", f"user.name={FIXTURE_IDENT_NAME}", "-c", f"user.email={FIXTURE_IDENT_MAIL}",
             "commit", "-qm", "evidence fixture"], dst)
    return dst


def cleanup():
    for base in _tempdirs:
        shutil.rmtree(base, ignore_errors=True)


# ---------------------------------------------------------------- ① 目标 RC
def check_makefile():
    text = (ROOT / "Makefile").read_text(encoding="utf-8") if (ROOT / "Makefile").exists() else ""
    missing = [t for t in MAKEFILE_TARGETS if not re.search(rf"^{re.escape(t)}\s*:", text, re.M)]
    record("makefile-targets", not missing,
           "5 个入口都在" if not missing else f"缺 target: {missing}")


_RE_CI_SUMMARY = re.compile(r"SUMMARY pass=(\d+) fail=(\d+) unverified=(\d+) skip=(\d+) of (\d+) checks")


def _ci_summary(out):
    """解析 ci_entry 末行 SUMMARY；缺摘要返回 None（调用方 fail-closed）。"""
    ms = _RE_CI_SUMMARY.findall(out or "")
    if not ms:
        return None
    p, f, u, s, t = (int(x) for x in ms[-1])
    return {"pass": p, "fail": f, "unverified": u, "skip": s, "total": t}


_SHA40 = re.compile(r"^[0-9a-f]{40}$")


def _report_anchor():
    """迭代15-B2：evidence 报告的锚字段（与 ci_contract._env_anchor 同口径）。
    GATE_ANCHOR_SHA > event pull_request.base.sha > event.before(非全0)；无则哨兵（契约侧 fail-closed）。"""
    sha = (os.environ.get("GATE_ANCHOR_SHA") or "").strip().lower()
    if _SHA40.match(sha):
        return sha
    ev = (os.environ.get("GITHUB_EVENT_PATH") or "").strip()
    if ev and os.path.isfile(ev):
        try:
            with open(ev, encoding="utf-8") as f:
                data = json.load(f) or {}
        except Exception:  # noqa: BLE001  # reason: event 坏 → 哨兵（契约侧 fail-closed）
            return "no-event-anchor"
        base = (((data.get("pull_request") or {}).get("base") or {}).get("sha"))
        if isinstance(base, str) and _SHA40.match(base.strip().lower()):
            return base.strip().lower()
        before = data.get("before")
        if isinstance(before, str):
            b = before.strip().lower()
            if _SHA40.match(b) and b != "0" * 40:
                return b
    return "no-env-anchor"


def _report_head():
    """迭代15-B2：本仓 HEAD sha（锚/head 绑定用）；无 git/失败 → 非 40hex 哨兵。"""
    try:
        p = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"],
                           capture_output=True, text=True, timeout=30)
    except Exception:  # noqa: BLE001  # reason: 无 git → 哨兵（契约侧按非 40hex 拒）
        return "unknown-head"
    if p.returncode != 0:
        return "unknown-head"
    return p.stdout.strip().lower()


def _privacy_marker_ok(s):
    # 迭代17-R17-B2（eval7 F16-02）：跳过/不可解码未扫的文件（skipped>0 / SKIPPED 行）不得按
    # HUMAN_NAMES_OFF 放行；必须显式 skipped=0（缺该字段 = 无法证明扫全 → fail-closed）。
    if re.search(r"\bSKIPPED\b", s) or re.search(r"\bskipped\s*[=:]\s*[1-9]\d*\b", s):
        return False
    if not re.search(r"\bskipped=0\b", s):
        return False
    hno = ("human_names=off" in s or "HUMAN_NAMES_OFF" in s)
    clean = hno and "TOTAL 0" in s and re.search(r"\bSCANNED [1-9]\d*", s) \
        and "person_rule=off" in s and not re.search(
            r"(COVERAGE_MISMATCH|EMPTY_COVERAGE|ROOT_NOT_FOUND|ROOT_NOT_DIR|ROOT_UNREADABLE|\bERROR\b)", s)
    codes = re.findall(r"UNVERIFIED\(([A-Za-z0-9][A-Za-z0-9_-]*)\)", s)
    return clean and all(c in ("HUMAN_NAMES_OFF", "name-key") for c in codes)


def _ci_unverified_marker(out):
    """迭代16-S2：从 make ci 全文按「实际 unverified 原因」归纳机读标记，禁止仅凭 key=unset 判 name-key。
    有步骤头（真实 ci_entry 输出）时只扫各步骤自身输出区，不把测试 CASE 文本/合成摘要当真实原因；
    无步骤头的合成输出（单测）走逐行原因识别；fixture-missing/未知原因 → 不给声明式标记（contract 必红）。"""
    out = out or ""
    has_headers = bool(re.search(r"(?m)^== \[\d+/\d+\] ", out))
    reasons, found, cur = set(), False, ""
    sum_re = re.compile(
        r"^SUMMARY selftests total=(\d+) pass=(\d+) fail=0 unverified=([1-9]\d*) timeout=0 elapsed=[\d.]+s key=unset"
        r" unverified_name_key=(\d+) unverified_fixture_missing=(\d+)\b")
    fx_re = re.compile(r"^(?:\S+\s+unverified\(fixture-missing\)\s+rc=|UNVERIFIED\(fixture-missing\))")
    nk_re = re.compile(r"^\S+\s+unverified\(name-key\)\s+rc=")
    for raw in out.splitlines():
        s = raw.strip()
        if not s:
            continue
        if has_headers:
            hdr = re.match(r"^== \[\d+/\d+\] ([a-z0-9_]+):", s)
            if hdr:
                cur = hdr.group(1)
                continue
        is_priv = (cur == "privacy_scan") if has_headers else (
            s.startswith("UNVERIFIED privacy_scan") or s.startswith("PRIVACY-HUMAN-NAMES")
            or (s.startswith("UNVERIFIED ") and ("HUMAN_NAMES_OFF" in s or "human_names=off" in s)))
        is_name = (cur in ("name_hygiene", "declarations")) if has_headers else (
            "UNVERIFIED(name-key)" in s and not is_priv)
        is_gate = (cur == "gate_selftests") if has_headers else (
            s.startswith("SUMMARY selftests ") or bool(re.match(r"^\S+\s+unverified\(", s))
            or s.startswith("UNVERIFIED(fixture-missing)") or s.startswith("UNVERIFIED(name-key)"))
        if s.startswith("anchor: UNVERIFIED") or s.startswith("UNVERIFIED anchor"):
            reasons.add("other"); found = True; continue
        # 迭代17-R17-B2：privacy 输出里出现 SKIPPED 行 = 有文件没扫，整体只认 make-ci-unverified（contract 必红）
        if re.match(r"^SKIPPED(/|\b)", s):
            reasons.add("other"); found = True; continue
        if has_headers and s.startswith("UNVERIFIED ") and not (is_priv or is_name or is_gate):
            reasons.add("other"); found = True; continue
        if is_priv and (s.startswith("UNVERIFIED ") or s.startswith("PRIVACY-HUMAN-NAMES") or "HUMAN_NAMES_OFF" in s):
            found = True
            reasons.add("HUMAN_NAMES_OFF" if _privacy_marker_ok(s) else "other")
            continue
        if is_name and "UNVERIFIED(name-key)" in s:
            reasons.add("name-key"); found = True; continue
        if is_gate:
            if fx_re.match(s):
                reasons.add("fixture-missing"); found = True; continue
            if nk_re.match(s):
                reasons.add("name-key"); found = True; continue
            m = sum_re.match(s)
            if m:
                found = True
                total, passed, unv, nk, fm = (int(x) for x in m.groups())
                reasons.add("name-key" if (fm == 0 and nk == unv and total == passed + unv) else "selftests-other")
                continue
            if "UNVERIFIED(name-key)" in s:
                reasons.add("name-key"); found = True
    if not found:
        return None
    if reasons <= {"name-key", "HUMAN_NAMES_OFF"}:
        ms = []
        if "name-key" in reasons:
            ms.append("UNVERIFIED(name-key)")
        if "HUMAN_NAMES_OFF" in reasons:
            ms.append("UNVERIFIED(HUMAN_NAMES_OFF)")
        return " ".join(ms)
    return "UNVERIFIED(make-ci-unverified)"


def _target_verdict(name, marker, p, line, sec):
    """→ (ok, evidence, unverified)。make-ci rc=2/fail=0/unverified>0：按实测原因分派声明式标记。"""
    if p.returncode == 0 and line:
        return True, f"rc=0 {sec:.1f}s | {line}", False
    if name == "make-ci" and p.returncode == 2:
        s = _ci_summary(p.stdout)
        if s and s["fail"] == 0 and s["unverified"] > 0:
            # 迭代16-S2：不再看 key=unset 猜 name-key；只按输出里的结构化 reason 归纳
            reason = _ci_unverified_marker(p.stdout) or "UNVERIFIED(make-ci-unverified)"
            ev = (f"{reason}：rc=2 {sec:.1f}s fail=0 unverified={s['unverified']} "
                  f"(声明式 unverified 凭据见 reason) | {line}")
            return False, ev, True
    why = "rc=0" if p.returncode == 0 else f"rc={p.returncode}"
    if not line:
        why += f" 且输出无 `{marker}` 行（跑空/跑半/改了输出格式）"
    tail = line or pick(p.stderr, "SUMMARY")
    return False, f"{why} {sec:.1f}s | {tail}", False


def check_targets():
    for name, cmd, marker in TARGETS:
        budget = _TO.evidence_cmd_timeout_s(name)   # R15-B6：按目标名取 timeouts.py 单源预算（make-ci 1800s）
        try:
            p, sec = run(cmd, timeout=budget)
        except subprocess.TimeoutExpired:
            record(name, False, "超时 %ss" % budget)
            continue
        line = pick(p.stdout, marker)
        ok, ev, unv = _target_verdict(name, marker, p, line, sec)
        record(name, ok, ev, sec, unverified=unv)


# ---------------------------------------------------- ② 退化输入（临时副本）
def probe_golden(kind, desc):
    dst = temp_tree()
    env = dict(os.environ)
    if kind == "allskip":
        env["GOLDEN_FORCE_SKIP"] = "1"
    elif kind == "empty":
        for m in (dst / "tools" / "golden").glob("*/manifest.json"):
            m.unlink()
    elif kind == "orphan":
        victim = dst / "tools" / "golden" / "claim-verify-gate" / "manifest.json"
        if victim.exists():
            victim.unlink()
        else:
            record(f"degenerate-golden-{kind}", False, "夹具失效：找不到 claim-verify-gate/manifest.json")
            return
    p, sec = run([PY, "tools/run_golden_all.py"], dst, env=env)
    ok = p.returncode != 0
    record(f"degenerate-golden-{kind}", ok,
           f"{desc} ⇒ rc={p.returncode}（必须非 0）{sec:.1f}s | {pick(p.stdout, 'SUMMARY') or pick(p.stderr, '退化')}",
           sec)


def check_golden_degenerate():
    probe_golden("allskip", "全 SKIP")
    probe_golden("empty", "清单清空")
    probe_golden("orphan", "清单少一个")


# ---------------------------------------------------------------- ③ 隐私
RE_SCANNED = re.compile(r"^SCANNED (\d+)", re.M)
RE_TOTAL = re.compile(r"^TOTAL (\d+)", re.M)


def _privacy_skipped_problem(out):
    """迭代17-R17-B2（eval7 F16-02）：有未扫文件 → 返回原因；否则 ''。

    审计实测：含 /home/<secret> 的 NUL 二进制被 privacy_scan 记 SKIPPED/BINARY（scanned < tracked），
    TOTAL=0 却以 UNVERIFIED(HUMAN_NAMES_OFF) 被当 human-only 接收。非 JSON 输出不打印 skipped=
    字段，故以「无 SKIPPED 行 + SCANNED==tracked」证明扫全；JSON 带 skipped=N 时必须为 0。
    """
    if re.search(r"(?m)^\s*SKIPPED\b", out) or re.search(r"\bSKIPPED/", out):
        return "存在 SKIPPED 行（二进制/不可解码文件未扫）"
    if re.search(r"\bskipped\s*[=:]\s*[1-9]\d*\b", out):
        return "skipped>0（有文件未扫）"
    mt = re.search(r"\btracked=(\d+)\b", out)
    ms = re.search(r"^SCANNED (\d+)", out, re.M)
    if mt and ms and int(ms.group(1)) < int(mt.group(1)):
        return f"SCANNED {ms.group(1)} < tracked {mt.group(1)}（有文件未扫）"
    return ""


def evaluate_privacy(rc, out, declared_reason=None):
    """返回 (status, evidence)，status ∈ pass|fail|unverified（迭代16-S2）。
    rc=2 无人名 terms 只有在调用方显式传入声明理由 'HUMAN_NAMES_OFF' 且输出带该结构化理由时记
    unverified（非 fail）；其它 rc=2（空集合/覆盖不符/根错）与任何 SECRET/PATH 命中仍 fail。
    迭代17-R17-B2：任何 skipped>0 / SKIPPED 行 / SCANNED<tracked（有未扫文件）一律 fail。"""
    out = out or ""
    ms, mt = RE_SCANNED.search(out), RE_TOTAL.search(out)
    if not ms or not mt:
        return "fail", f"输出缺 SCANNED/TOTAL 行（rc={rc}）"
    scanned, total = int(ms.group(1)), int(mt.group(1))
    skipped_problem = _privacy_skipped_problem(out)
    if skipped_problem:
        return "fail", f"{skipped_problem}：TOTAL={total} SCANNED={scanned}（未扫内容不得按 unverified 接收）"
    line = next((ln for ln in out.splitlines() if ln.startswith("SCANNED ")), "")
    mark = " ".join(p for p in line.split()
                    if p.startswith(("person_rule=", "human_names=", "tracked=", "skipped=")))
    if "skipped=" not in mark:
        mark += " skipped=0"  # 迭代17-R17-B2：已在 _privacy_skipped_problem 证明无跳过
    if rc == 2 and total == 0 and scanned > 0:
        # 只认 HUMAN_NAMES_OFF：其它 unverified 原因 / 非人名维度 / 命中 一律 fail
        bad_codes = re.findall(
            r"(COVERAGE_MISMATCH|EMPTY_COVERAGE|ROOT_NOT_FOUND|ROOT_NOT_DIR|ROOT_UNREADABLE|SKIPPED_FILES|\bERROR\b)", out)
        dims_line = next((ln for ln in out.splitlines() if ln.startswith("UNVERIFIED_DIMENSIONS")), "")
        dims_bad = bool(dims_line) and [
            w for w in dims_line.split()[1:] if w not in ("unverified", "status")
        ] != ["human_names"]
        if bad_codes or dims_bad:
            return "fail", f"rc=2 unverified 原因不是 HUMAN_NAMES_OFF: {out[:160]}"
        if declared_reason != "HUMAN_NAMES_OFF":
            return "fail", (f"rc=2 unverified 但未声明 HUMAN_NAMES_OFF 凭据（不接受任意 unverified）"
                            f"TOTAL=0 SCANNED={scanned}")
        if "human_names=off" not in mark or "person_rule=off" not in mark:
            return "fail", f"rc=2 人名凭据与输出不符: {mark[:120] or line[:120]}"
        if "reason_code=HUMAN_NAMES_OFF" not in out and "human_names=off" not in out:
            return "fail", f"rc=2 缺 HUMAN_NAMES_OFF 结构化理由: {out[:160]}"
        human = next((ln for ln in out.splitlines() if ln.startswith("PRIVACY-HUMAN-NAMES:")), "")
        ok, why = _human_name_verdict(mark, human)
        if not ok:
            return "fail", why
        return "unverified", (f"UNVERIFIED(HUMAN_NAMES_OFF) rc=2 TOTAL=0 SCANNED={scanned} {mark}")
    if rc != 0 or total != 0:
        first = next((ln for ln in out.splitlines() if "\t" in ln), "")
        return "fail", f"rc={rc} TOTAL={total} SCANNED={scanned} 首条={first[:120]}"
    if scanned == 0:
        return "fail", "SCANNED=0 —— 一个文件都没扫，TOTAL 0 不算干净（空集合退化）"
    # 空转标记必须原样带出来：person_rule=off 说明人名维度根本没查。吞掉这个字段，
    # 读证据的人就会把「通用维度 0 命中」误读成「全部都查过且干净」。
    if "person_rule=" not in mark or "human_names=" not in mark:
        return "fail", f"SCANNED 行缺 person_rule/human_names 标记（空转标记被吞）: {line[:120]}"
    human = next((ln for ln in out.splitlines() if ln.startswith("PRIVACY-HUMAN-NAMES:")), "")
    ok, why = _human_name_verdict(mark, human)
    if not ok:
        return "fail", why
    return "pass", f"rc=0 TOTAL=0 SCANNED={scanned} {mark}"


def _human_name_verdict(mark, human):
    """人名维度必须与实际开关一致：关着要报 unverified，开着要报 checked。

    空转标记被吞 = 把「没查」说成「干净」，属假绿，单列成函数以免 evaluate_privacy 越写越复杂。
    """
    if "person_rule=off" in mark and "unverified" not in human:
        return False, f"人名维度关着却没报 unverified（把没查说成干净）: {human[:120] or '缺该行'}"
    if "person_rule=on" in mark and "PRIVACY-HUMAN-NAMES: checked" not in human:
        return False, f"人名维度开着却没报 checked: {human[:120] or '缺该行'}"
    return True, ""


def worktree_dirty(root):
    """工作树必须干净：脏树上扫出来的「0 命中」不代表任何可发布状态。"""
    p, _ = run(["git", "status", "--porcelain"], root)
    if p.returncode != 0:
        return "非 git 仓（git status 失败），无法确认工作树干净"
    lines = [ln for ln in p.stdout.splitlines() if ln.strip()]
    if not lines:
        return None
    head = "；".join(lines[:3])
    return (f"工作树不干净：{len(lines)} 条未提交改动（{head}"
            f"{' …' if len(lines) > 3 else ''}）")


def check_privacy():
    terms = (os.environ.get(TERMS_ENV) or "").strip() or None
    cmd = [PY, "tools/privacy_scan.py"] + (["--terms", terms] if terms else [])
    p, sec = run(cmd)
    st, ev = evaluate_privacy(p.returncode, p.stdout, "HUMAN_NAMES_OFF")
    dirty = worktree_dirty(ROOT)
    if dirty:
        st, ev = "fail", f"{dirty} ⇒ 扫描结果不可作为发布判定 | {ev}"
    record("privacy-worktree", st == "pass", ev, sec, unverified=(st == "unverified"))

    # 空集合退化：扫一个空目录（扫描器放在 ROOT，不在被扫树内）⇒ SCANNED=0，判定必须红。
    # 迭代14 B2 自扫描后，旧写法「只放扫描器自己」会 SCANNED=1（扫描器自身），不再是空集合退化。
    base = Path(tempfile.mkdtemp(prefix="evidence-empty-", dir=str(SCRATCH)))
    _tempdirs.append(base)
    p2, sec2 = run([PY, "tools/privacy_scan.py", "--root", str(base)], ROOT)
    st2, ev2 = evaluate_privacy(p2.returncode, p2.stdout, "HUMAN_NAMES_OFF")
    ok2 = st2 == "pass"
    record("privacy-degenerate-empty", not ok2,
           f"空树 rc={p2.returncode} {ev2[:40]} ⇒ 判定={'红(对)' if not ok2 else '绿(纸门!)'}",
           sec2)


# ------------------------------------------------------------ ④ git 元数据
def git_log(root, fmt):
    p, _ = run(["git", "log", "--all", f"--format={fmt}"], root)
    return p.returncode, p.stdout


# 旧静态历史例外（迭代6-Q S5）仅保留为遗留夹具；生效来源是 policy.identity.allowed_sha_exceptions（当前为空）。
# 历史里 1 笔 GitHub merge commit 的作者是个人邮箱——不重写历史（已公开的 sha 不能变），
# 所以按 hash 精确放行；任何**新**个人邮箱提交（哪怕同一邮箱）都会被判红。
_ID_POLICY_CACHE = {}


def _rgp_mod():
    """延迟加载同目录 release_gate_policy.py（严格 schema 校验），不靠 sys.path。"""
    import importlib.util as _iu
    _n = "_rgp_identity_mod"
    mod = sys.modules.get(_n)
    if mod is None:
        _sp = _iu.spec_from_file_location(
            _n, os.path.join(os.path.dirname(os.path.abspath(__file__)), "release_gate_policy.py"))
        if _sp is None or _sp.loader is None:
            raise RuntimeError("release_gate_policy.py unavailable")
        mod = _iu.module_from_spec(_sp)
        sys.modules[_n] = mod
        _sp.loader.exec_module(mod)
    return mod


def identity_policy(root=None):
    """读 <root>/release-gate.policy.yaml 的 identity 段 → (cfg|None, err)。

    无 policy / 无 PyYAML / schema 非法 → (None, err)：调用方一律 UNVERIFIED(rc=2)，
    绝不回退到代码常量或「任意 noreply」通配（迭代10-T4）。
    """
    r = str(root or ROOT)
    p = os.path.join(r, "release-gate.policy.yaml")
    mtime = os.path.getmtime(p) if os.path.isfile(p) else 0.0
    hit = _ID_POLICY_CACHE.get(p)
    if hit and hit[0] == mtime:
        return hit[1], hit[2]
    cfg, err = None, ""
    try:
        mod = _rgp_mod()
        chk = mod.check_file(p, repo_root=r)
        if chk.get("rc") != 0:
            err = "%s:%s" % (chk.get("code"), "; ".join(chk.get("errors") or [])[:160])
        else:
            data, _code, _msg = mod._load_yaml(p)
            ident = (data or {}).get("identity")
            if isinstance(ident, dict):
                cfg = ident
            else:
                err = "POLICY-NO-IDENTITY"
    except Exception as exc:  # noqa: BLE001 - 缺 PyYAML/加载失败 → UNVERIFIED
        err = "identity-policy-error:%r" % (exc,)
    _ID_POLICY_CACHE[p] = (mtime, cfg, err)
    return cfg, err


def _sha_exception_ok(cfg, sha):
    """历史例外：sha ∈ policy.identity.allowed_sha_exceptions 且 expires（YYYY-MM-DD）未过期。"""
    s = (sha or "").strip().lower()
    if not s or not isinstance(cfg, dict):
        return False
    for it in cfg.get("allowed_sha_exceptions") or []:
        if not isinstance(it, dict):
            continue
        if str(it.get("sha") or "").strip().lower() != s:
            continue
        exp = str(it.get("expires") or "").strip()
        if not exp or not re.match(r"^\d{4}-\d{2}-\d{2}$", exp):
            return False
        import datetime as _dt
        try:
            return _dt.date.today() <= _dt.date(*(int(x) for x in exp.split("-")))
        except ValueError:
            return False
    return False


def sha_exception_allowed(sha, root=None):
    """公开给 pr_gate_checks 的同一条例外判定（读 policy）。"""
    cfg, _err = identity_policy(root)
    return _sha_exception_ok(cfg, sha)


def _normalize_ident(ident):
    """→ (ident 原样 lowercase, email lowercase)。"""
    s = (ident or "").strip()
    if "<" in s and ">" in s:
        mail = s[s.rfind("<") + 1:s.rfind(">")].strip().lower()
    else:
        mail = s.lower()
    return s.lower(), mail

# 只精确排除 GitHub 合成 PR 临时命名空间（迭代7-Q）；真实 heads/tags（含 feature/pull/real、
# pull/evil）一律照扫 —— 旧子串 `"/pull/" not in ref` 会把这些真实 ref 一起跳过（假绿）。
# 迭代7-R2：输入信任边界表 + 前置条件（数据源 tools/schemas/refs_guard.json，与 pr_gate_checks 共用）。
INPUT_BOUNDARY = {
    "trusted": ["tools/schemas/refs_guard.json", "policy.identity.allowed_sha_exceptions（当前为空；旧静态常量仅遗留 fixture）",
                "tools/gen_baseline.py 输出（固定路径）"],
    "untrusted": ["env（PRIVACY_TERMS / GOLDEN_FORCE_SKIP 只影响外部清单与退化对照，不进判定式）",
                  "git 命令输出（for-each-ref/log/ls-files）", "工作树文件内容", "临时仓夹具"],
    "derived": ["_SYNTHETIC_PR_REF（由 schema 编译）", "is_shallow(ROOT)（git rev-parse 输出）"],
}
PRECONDITIONS = ("git_worktree", "refs_readable", "full_history")


def _load_refs_guard() -> tuple[dict, "re.Pattern[str]"]:
    p = Path(__file__).resolve().parent / "schemas" / "refs_guard.json"
    spec = json.loads(p.read_text(encoding="utf-8"))
    pats = list(spec.get("synthetic_pr_ref_regex") or [])
    if not pats:
        raise ValueError("refs_guard.json: synthetic_pr_ref_regex 为空（fail-closed）")
    return spec, re.compile("(?:" + "|".join("(?:%s)" % x for x in pats) + ")")


_REFS_GUARD, _SYNTHETIC_PR_REF = _load_refs_guard()


def _git_worktree_ok(root) -> bool:
    p, _ = run(["git", "rev-parse", "--is-inside-work-tree"], root)
    return p.returncode == 0 and p.stdout.strip() == "true"


def _load_verdict():
    """迭代9-R2a：状态契约单一出口（tools/verdict.py）；按文件路径加载，不依赖 sys.path。"""
    import importlib.util as _iu
    _n = "_rgp_verdict_evidence"
    if _n in sys.modules:
        return sys.modules[_n]
    _sp = _iu.spec_from_file_location(_n, os.path.join(os.path.dirname(os.path.abspath(__file__)), "verdict.py"))
    if _sp is None or _sp.loader is None:
        raise ImportError("verdict.py 缺失：状态契约单一出口找不到")
    _m = _iu.module_from_spec(_sp)
    sys.modules[_n] = _m
    _sp.loader.exec_module(_m)
    return _m


_V = _load_verdict()


def _is_synthetic_pr_ref(ref: str) -> bool:
    return bool(_SYNTHETIC_PR_REF.match(ref or ""))


def _detached_head_sha(root) -> str:
    """迭代9-R2a：detached HEAD 不在 for-each-ref 里 —— 单独取 HEAD sha 加入扫描（符号引用时返回 ""）。"""
    sym, _ = run(["git", "symbolic-ref", "-q", "HEAD"], root)
    if sym.returncode == 0:
        return ""
    hd, _ = run(["git", "rev-parse", "--verify", "HEAD"], root)
    return hd.stdout.strip() if hd.returncode == 0 else ""


def git_identity_log(root):
    """身份检查口径（2026-12-26，迭代6-Q S5）：**覆盖 merge 提交（不再 --no-merges）**。

    旧口径 `--no-merges` 的理由是「PR 事件下 actions/checkout 会带 GitHub 合成的
    refs/pull/N/merge，作者是 PR 账号显示名，不该按代码作者判红」——但同一刀切掉的是**全部**
    merge 提交的实际作者身份：历史里 aab117d 的作者是个人邮箱，这条检查一直 PASS（假干净）。
    现在口径：看全部提交（含 merge）；邮箱只认 noreply（`*@users.noreply.github.com`
    与 GitHub 合并 committer `noreply@github.com`）；生效的 sha 例外只读 policy.identity.allowed_sha_exceptions（当前为空）。
    覆盖范围：真实分支 / tag / remotes 与真实 merge 提交（含历史 aab117d）。
    排除 GitHub 为 PR 测试生成的**临时** merge：CI 里是 actions/checkout 建的
    `refs/remotes/pull/N/merge`（本地可能被 fetch 成 `refs/pull/N/merge` 或
    `refs/remotes/origin/pull/N/merge`，或 detached HEAD）。git ref glob 的 `*` **不跨 `/`**
    （实测 `refs/pull/*` 匹配不到 `refs/pull/21/merge`），所以不用 `--exclude` glob，直接
    `for-each-ref` 枚举 heads/tags/remotes 并**只精确排除**合成 PR 命名空间
    （`refs/pull/*` 与 `refs/remotes/[remote/]pull/*`），再逐个 ref 喂给 git log。
    真实分支/tag 即使含 `/pull/`（`feature/pull/real`、`pull/evil`）也必须照扫（迭代7-Q）。
    迭代8-R2a：浅克隆先扫可见范围（**看见红就是红** → 违规 rc=1 FAIL，不再被洗成未核实）；
    可见范围 0 违规才叠 UNVERIFIED：返回 rc=2 + 哨兵 `SHALLOW`，evaluate_identity 输出 `UNVERIFIED/PARTIAL`。
    那笔 commit 的作者是 PR 账号的个人邮箱（非 noreply）、不在真实历史，
    纳入它会把每张 PR 的 evidence 打红。
    """
    wt, _ = run(["git", "rev-parse", "--is-inside-work-tree"], root)
    if wt.returncode != 0 or wt.stdout.strip() != "true":
        return _V.UNVERIFIED, "UNVERIFIED(no-git-worktree)"
    _cfg, _perr = identity_policy(root)
    if _cfg is None:
        return _V.UNVERIFIED, "UNVERIFIED(identity-policy)：%s" % _perr
    shallow = is_shallow(root)
    rp, _ = run(["git", "for-each-ref", "--format=%(refname)",
                 "refs/heads", "refs/tags", "refs/remotes"], root)
    if rp.returncode != 0:
        return _V.UNVERIFIED, "UNVERIFIED(refs-unreadable)"
    refout = rp.stdout
    keep = [x.strip() for x in (refout or "").splitlines()
            if x.strip() and not _is_synthetic_pr_ref(x.strip())]
    dsha = _detached_head_sha(root)          # 迭代9-R2a：detached HEAD 也扫（浅克隆 detached 挂 gmail → FAIL）
    if dsha and dsha not in keep:
        keep.append(dsha)
    if not keep:
        return _V.UNVERIFIED, "UNVERIFIED(empty-repo)"
    p, _ = run(["git", "log", "--format=%H|%an <%ae>|%cn <%ce>"] + keep, root)
    if p.returncode != 0:
        return _V.UNVERIFIED, "UNVERIFIED(git-log-failed)"
    rows = [ln for ln in (p.stdout or "").splitlines() if ln.strip()]
    if not rows:
        return _V.UNVERIFIED, "UNVERIFIED(empty-repo)"
    # 迭代8-R2a 洗红：先扫可见范围 —— 看见红就是红（浅克隆里的违规仍 rc=1），
    # 只有扫完 0 违规且历史不全，才叠 UNVERIFIED/PARTIAL（rc=2）。
    if not evaluate_identity(_V.FAIL, p.stdout, root)[0]:
        return _V.FAIL, p.stdout
    if shallow:
        return _V.UNVERIFIED, "SHALLOW\n" + p.stdout
    return _V.PASS, p.stdout


def identity_allowed(ident: str, sha: str = "", root=None) -> bool:
    """身份单一谓词（迭代10-T4）：唯一来源 = <root>/release-gate.policy.yaml 的 identity 段。

    允许：① sha ∈ identity.allowed_sha_exceptions 且未过期 ② ident ∈ allowed_bot_idents（精确）
    ③ 邮箱 ∈ allowed_emails（精确） ④ 邮箱域 ∈ allowed_email_domains（显式配置的域，不是 noreply 通配）。
    policy 缺失/schema 非法 → False（调用方另判 UNVERIFIED rc=2）。不读 git config / HEAD 作者。
    """
    cfg, _err = identity_policy(root)
    if cfg is None:
        return False
    if sha and _sha_exception_ok(cfg, sha):
        return True
    s = (ident or "").strip()
    if not s:
        return False
    low, mail = _normalize_ident(s)
    bots = {str(b).strip().lower() for b in (cfg.get("allowed_bot_idents") or [])}
    if low in bots:
        return True
    emails = {str(e).strip().lower() for e in (cfg.get("allowed_emails") or [])}
    if mail in emails:
        return True
    for dom in cfg.get("allowed_email_domains") or []:
        d = str(dom).strip().lower().lstrip("@")
        if d and mail.endswith("@" + d):
            return True
    return False


def evaluate_identity(rc, out, root=None):
    s = (out or "").strip()
    if s.startswith("UNVERIFIED"):
        return False, f"UNVERIFIED：身份无法判定（{s}）；补齐前提后重跑"
    cfg, perr = identity_policy(root)
    if cfg is None:
        return False, f"UNVERIFIED(identity-policy)：{perr}（需要 release-gate.policy.yaml 的 identity 段）"
    shallow = False
    if s.startswith("SHALLOW"):
        shallow = True
        s = s.split("\n", 1)[1] if "\n" in s else ""
    rows = [ln for ln in s.splitlines() if ln.strip()]
    if not rows:
        return False, f"UNVERIFIED(empty-repo/rc={rc})：0 条提交 —— 空历史不可信"
    bad = []
    hits = 0
    for r in rows:
        parts = [x.strip() for x in r.split("|")]
        sha = parts[0] if parts else ""
        idents = parts[1:3]
        if sha and _sha_exception_ok(cfg, sha):
            hits += 1
            continue
        if len(idents) < 2 or not all(identity_allowed(x, sha, root) for x in idents):
            bad.append(r)
    if bad:
        tally = {}
        for r in bad:
            sha_b = r.split("|")[0].strip()
            for part in r.split("|")[1:]:
                part = part.strip()
                if not identity_allowed(part, sha_b, root):
                    tally[part] = tally.get(part, 0) + 1
        top = ", ".join(f"{k}×{v}" for k, v in sorted(tally.items(), key=lambda kv: -kv[1])[:3])
        return False, f"FAIL {len(bad)}/{len(rows)} 行身份不符；非 policy 允许身份：{top}"
    if shallow:
        return False, ("UNVERIFIED/PARTIAL：浅克隆（--is-shallow-repository=true）只含当前边界；"
                       f"已扫描可见提交 {len(rows)} 行 0 违规（可见不绿、历史不全）；请 git fetch --unshallow 后重跑")
    n_exc = len(cfg.get("allowed_sha_exceptions") or [])
    return True, (f"{len(rows)} 行身份均合规（含 merge；身份来自 release-gate.policy.yaml，"
                  f"例外 hash 实测命中 {hits} 笔 / policy 登记 {n_exc} 笔）")


def person_rule():
    """人名维度：私有清单走 PRIVACY_TERMS（不落仓），没给就明说 unverified。"""
    terms = (os.environ.get(TERMS_ENV) or "").strip() or None
    rx, n, err, _src = privacy_scan.resolve_person(terms)
    return rx, n, err


RESTORE_PREFIX = "拆串还原："  # 与 privacy_scan.line_hits 的还原命中前缀一致


def _core(tok):
    """去掉「拆串还原：」前缀，取还原后的受保护串本体。"""
    return tok[len(RESTORE_PREFIX):] if tok.startswith(RESTORE_PREFIX) else tok


def _covered(core, tokens):
    """core 能否由 tokens 里若干片段首尾拼接覆盖（大小写不敏感）。

    一条提交信息可能把两个相邻受保护串拼进同一次还原（如家目录段 + 主机段被连成一段），
    而 diff 是逐行删除、还原出来的是两个独立片段；用「拼接覆盖」判定才能对得上，
    又不至于把「只在新增行出现」当成已删。
    """
    if not core:
        return False
    cl = core.lower()
    toks = sorted({t.lower() for t in tokens if t}, key=len, reverse=True)
    if not toks:
        return False
    memo = {}

    def go(i):
        if i == len(cl):
            return True
        if i in memo:
            return memo[i]
        memo[i] = False  # 无空串时不会成环；留一份防重复计算
        for t in toks:
            if cl.startswith(t, i) and go(i + len(t)):
                memo[i] = True
                return True
        return False

    return go(0)


def git_commits(root):
    """全部提交的 SHA 列表（--all，与身份检查同一口径）。"""
    rc, out = git_log(root, "%H")
    return rc, [s for s in (out or "").splitlines() if s.strip()]


def git_commit_message(root, sha):
    """单个提交的完整信息（%B）。"""
    p, _ = run(["git", "log", "-1", "--format=%B", sha], root)
    return p.returncode, p.stdout


def git_commit_diff(root, sha):
    """单个提交的 diff 纯文本（不含提交信息头）。"""
    p, _ = run(["git", "show", "--format=", "--no-color", sha], root)
    return p.returncode, p.stdout


def _diff_token_sets(root, sha, person_rx=None):
    """该提交 diff 的「删除行」「新增行」各自还原出的受保护串本体集合。"""
    rc, out = git_commit_diff(root, sha)
    if rc != 0:
        return None, None
    removed, added = set(), set()
    for ln in out.splitlines():
        if ln.startswith(("+++", "---")):
            continue
        if ln.startswith("+"):
            bucket, body = added, ln[1:]
        elif ln.startswith("-"):
            bucket, body = removed, ln[1:]
        else:
            continue
        for _cat, tok in privacy_scan.line_hits(body, person_rx):
            bucket.add(_core(tok))
    return removed, added


def classify_message_hit(removed, added, core):
    """判定一条提交信息命中是「描述性引用（已修复）」还是真泄漏。

    描述性引用 = 该受保护串在本提交 diff 里被删除（删除行还原后能拼出 core），
    且没有被新增行重新加回（净删除）。其余（引用了没删 / 只加不删 / 新增行含串 / 拿不到 diff）
    一律按泄漏判红——这是判据收紧的唯一口子，不能变成「命中即放过」。
    返回 (is_descriptive, 依据)。
    """
    if removed is None:
        return False, "拿不到该提交 diff，无法确认已删除"
    if _covered(core, removed):
        if _covered(core, added):
            return False, "diff 删除后又新增同名串（净未删）"
        return True, "该提交的 diff 删除它"
    return False, "diff 未删除该串（引用/新增，非修复）"


def evaluate_message_history(root):
    """逐提交跑 git-meta-message：命中逐条按 diff 判定描述性引用 vs 真泄漏。

    返回 (ok, evidence, records)。records 逐条含 sha/cat/core/descriptive/why/hit，
    由调用方原样打印——不因 record() 的 200 字截断把逐条依据吞掉，也不静默归零。
    """
    rc, shas = git_commits(root)
    if rc != 0:
        return False, f"git log 失败 rc={rc}", []
    if not shas:
        return False, "0 条提交 —— 不可信", []
    rx, n_terms, err = person_rule()
    if err:
        return False, f"人名清单不可用：{err}", []
    records, leaks = [], []
    n_joins = n_lines = 0
    for sha in shas:
        rc_m, msg = git_commit_message(root, sha)
        if rc_m != 0:
            return False, f"读提交 {sha[:10]} 信息失败 rc={rc_m}", records
        hits = []
        for ln in msg.splitlines():
            if not ln.strip():
                continue
            n_lines += 1
            n_joins += len(privacy_scan.concat_joins(ln))
            hits.extend(privacy_scan.line_hits(ln, rx))
        if not hits:
            continue
        removed, added = _diff_token_sets(root, sha, rx)
        for cat, tok in hits:
            core = _core(tok)
            desc, why = classify_message_hit(removed, added, core)
            rec = {"sha": sha, "cat": cat, "core": core,
                   "descriptive": desc, "why": why, "hit": tok}
            records.append(rec)
            if not desc:
                leaks.append(rec)
    if leaks:
        head = "; ".join(f"{r['sha'][:10]} {r['cat']}:{r['core']}" for r in leaks[:3])
        return False, f"提交信息 {len(leaks)} 条真泄漏（非描述性引用）：{head}", records
    tail = "（已跑拆串还原 %d 组；运行时拼接不在本项覆盖范围）" % n_joins
    person_state = ("人名维度 unverified（公开版不内置姓名，需私有 terms）"
                    if rx is None else f"人名维度外部清单 {n_terms} 条 0 命中")
    if records:
        # 有命中但全部能解释成「描述性引用」：逐条列出依据，既不静默成 0，也不打一句「白名单通过」。
        desc_lines = "; ".join(
            f"{r['sha'][:10]} {r['cat']}:{r['core']}（{r['why']}）" for r in records)
        return True, (f"{len(shas)} 提交/{n_lines} 行：{len(records)} 条命中均为描述性引用（已修复），"
                      f"0 条真泄漏{tail}；{person_state} | {desc_lines}"), records
    return True, (f"{len(shas)} 提交/{n_lines} 行提交信息：通用维度 0 命中{tail}；{person_state}"), records


def evaluate_message(rc, out):
    if rc != 0:
        return False, f"git log 失败 rc={rc}"
    text = out or ""
    if not text.strip():
        return False, "0 条提交信息 —— 不可信"
    rx, n_terms, err = person_rule()
    if err:
        return False, f"人名清单不可用：{err}"
    hits = []
    n_joins = 0
    for ln in text.splitlines():
        if ln.strip():
            n_joins += len(privacy_scan.concat_joins(ln))
            hits.extend(f"{cat}:{tok}" for cat, tok in privacy_scan.line_hits(ln, rx))
    if hits:
        return False, (f"提交信息命中 {len(hits)} 条隐私规则"
                       f"（{', '.join(sorted(set(hits))[:3])}）")
    n_lines = len(text.splitlines())
    tail = (f"（已跑拆串还原 {n_joins} 组；运行时拼接不在本项覆盖范围）")
    if rx is None:
        return True, (f"{n_lines} 行提交信息：通用维度（路径/主机/IP/凭据）0 命中{tail}；"
                      f"人名维度 unverified（公开版不内置姓名，需私有 terms）")
    return True, (f"{n_lines} 行提交信息：通用维度 0 命中{tail}；"
                  f"人名维度外部清单 {n_terms} 条 0 命中")


def is_shallow(root):
    """浅克隆检测（迭代7-Q）：`git rev-parse --is-shallow-repository` == true。"""
    p, _ = run(["git", "rev-parse", "--is-shallow-repository"], root)
    return p.returncode == 0 and p.stdout.strip() == "true"


def check_git():
    if not _git_worktree_ok(ROOT):
        record("git-meta-precondition", False,
               "UNVERIFIED(no-git-worktree)：ROOT 不是 git 工作树（或空目录），git 元数据证据无法判定")
        return
    rc, out = git_identity_log(ROOT)
    ok, ev = evaluate_identity(rc, out, ROOT)
    record("git-meta-identity", ok, ev)

    ok2, ev2, recs = evaluate_message_history(ROOT)
    for r in recs:  # 逐条列依据：不被 record() 的 200 字截断吞掉，也不静默归零
        kind = "DESCRIPTIVE-REF" if r["descriptive"] else "LEAK"
        print(f"{kind} {r['sha'][:10]} {r['cat']}:{r['core']} | 依据：{r['why']}")
    record("git-meta-message", ok2, ev2)

    # A/B 对照走同一条生产逻辑：植入的泄漏是**空提交**（无删除行），
    # 一旦有人把判定改成「命中即放过」，这里的「植入后」会由红变绿 ⇒ 本项判红。
    dst = temp_tree(with_git=True)
    _drc, _dout = git_identity_log(dst)
    clean_ok = evaluate_identity(_drc, _dout, dst)[0] \
        and evaluate_message_history(dst)[0]
    run(["git", "-c", "user.name=outsider", "-c", "user.email=outsider@example.com",
         "commit", "--allow-empty", "-qm",
         f"fixture {privacy_scan.PROBE_PATH} {privacy_scan.PROBE_HOST}"], dst)
    _drc2, _dout2 = git_identity_log(dst)
    id_red = not evaluate_identity(_drc2, _dout2, dst)[0]
    msg_red = not evaluate_message_history(dst)[0]
    record("git-meta-degenerate-author", clean_ok and id_red,
           f"植入前={'绿' if clean_ok else '红(对照无效)'} 植入后={'红(对)' if id_red else '绿(纸门!)'}")
    record("git-meta-degenerate-message", clean_ok and msg_red,
           f"植入前={'绿' if clean_ok else '红(对照无效)'} 植入后={'红(对)' if msg_red else '绿(纸门!)'}")

    # 拆串形态：提交信息把受保护串拆成两段字面量相加，逐行正则判不中，必须靠「拆串还原」；
    # 仍是空提交（无删除）⇒ 必须红。改成「命中即放过」时这条会变绿。
    dst2 = temp_tree(with_git=True)
    half = len(privacy_scan.PROBE_PATH) // 2
    concat_msg = '"%s" + "%s"' % (privacy_scan.PROBE_PATH[:half], privacy_scan.PROBE_PATH[half:])
    run(["git", "-c", "user.name=outsider", "-c", "user.email=outsider@example.com",
         "commit", "--allow-empty", "-qm", f"fixture {concat_msg}"], dst2)
    concat_red = not evaluate_message_history(dst2)[0]
    record("git-meta-degenerate-concat", concat_red,
           f"拆串提交信息={'红(对)' if concat_red else '绿(纸门!还原失效)'}")


# ---------------------------------------------------------------- ⑤ 基线
def check_baseline():
    p, sec = run([PY, "tools/gen_baseline.py", "--check"])
    record("baseline-check", p.returncode == 0,
           f"rc={p.returncode} {sec:.1f}s | {pick(p.stdout, '漂移') or pick(p.stdout, 'OK 「本机') or pick(p.stdout, '缺')}",
           sec)

    dst = temp_tree(with_git=True)
    tb = dst / "docs" / "TEST_BASELINE.md"
    orig = tb.read_text(encoding="utf-8")

    def chk():
        q, s = run([PY, "tools/gen_baseline.py", "--check"], dst)
        return q.returncode, s, (pick(q.stdout, "漂移") or pick(q.stdout, "缺列") or pick(q.stdout, "OK 「本机"))

    rc0, s0, ev0 = chk()
    record("baseline-degenerate-control", rc0 == 0,
           f"未篡改副本 rc={rc0}（对照必须 0，否则 A/B 无效）{s0:.1f}s | {ev0}", s0)

    if not re.search(r"skip=\d+`", orig):
        record("baseline-degenerate-skip", False, "夹具失效：基线表里找不到 skip= 单元格")
        record("baseline-degenerate-cases", False, "夹具失效：基线表里找不到 skip= 单元格")
        return

    try:
        tb.write_text(re.sub(r"skip=\d+`", "skip=99`", orig), encoding="utf-8")
        rc1, s1, ev1 = chk()
        record("baseline-degenerate-skip", rc1 != 0,
               f"skip→99 ⇒ rc={rc1}（必须非 0）{s1:.1f}s | {ev1}", s1)

        tb.write_text(re.sub(r"(of )\d+`", r"\g<1>999`", orig), encoding="utf-8")
        rc2, s2, ev2 = chk()
        record("baseline-degenerate-cases", rc2 != 0,
               f"cases 分母→999 ⇒ rc={rc2}（必须非 0）{s2:.1f}s | {ev2}", s2)
    finally:
        tb.write_text(orig, encoding="utf-8")


def main():
    ap = argparse.ArgumentParser(description="一条命令验全部证据")
    ap.add_argument("--json", action="store_true", help="末行输出机器可读 JSON")
    args = ap.parse_args()

    t0 = time.time()
    steps = (check_makefile, check_targets, check_golden_degenerate, check_privacy,
             check_git, check_baseline)
    try:
        for step in steps:
            try:
                step()
            # 单个 check 崩溃时只把该项记 FAIL（record 后继续跑后续项），不能让整轮中断；
            # 这里抓 Exception 是为了把任意未预期异常转成该项的 FAIL 证据，异常文本进 record 的 detail。
            # reason: 单项崩溃=该项 FAIL（fail-closed），不是掩盖错误；整轮中断会让后续 check 漏跑成假绿
            except Exception as exc:                     # 单项炸掉 = 这项 FAIL，不许整体跳过装绿
                record(f"{step.__name__}-crash", False, f"{type(exc).__name__}: {exc}")
    finally:
        cleanup()

    npass = sum(1 for r in RESULTS if r.get("status") == "pass")
    nunver = sum(1 for r in RESULTS if r.get("status") == "unverified")
    nfail = len(RESULTS) - npass - nunver
    got = {r["name"] for r in RESULTS}
    missing = [n for n in ITEM_TABLE if n not in got]
    extra = sorted(n for n in got if n not in ITEM_TABLE)
    short = len(RESULTS) < MIN_ITEMS or bool(missing) or bool(extra)
    print(f"SUMMARY evidence pass={npass} fail={nfail} unverified={nunver} "
          f"items={len(RESULTS)}/{MIN_ITEMS} {time.time() - t0:.1f}s")
    if short:
        print(f"FAIL item-count | 只跑了 {len(RESULTS)} 项 < {MIN_ITEMS} —— 按「只跑一半」判红")
    if missing:
        print(f"FAIL item-coverage | 项表里有但没跑：{missing}（项表=ITEM_TABLE，改名/漏跑都在这里露馅）")
    if extra:
        print(f"FAIL item-coverage | 跑了项表里没登记的：{extra}（新项必须同时登记进 ITEM_TABLE）")

    rc = 1 if (nfail or short) else (2 if nunver else 0)
    if args.json:
        unv_items = [r["name"] for r in RESULTS if r.get("status") == "unverified"]
        print(json.dumps({"summary": {"pass": npass, "fail": nfail, "unverified": nunver,
                                      "skip": sum(1 for r in RESULTS if r.get("status") == "skip"),
                                      "total": len(RESULTS),
                                      "items": len(RESULTS), "min_items": MIN_ITEMS,
                                      "ok": nfail == 0 and not short and nunver == 0,
                                      "unverified_items": unv_items},
                          "items": RESULTS, "rc": rc, "root": str(ROOT),
                          "anchor": _report_anchor(), "head": _report_head()}, ensure_ascii=False))
    return rc


if __name__ == "__main__":
    sys.exit(main())
