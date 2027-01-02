#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""T12-5：候选 CI 无 key 三态契约守卫（仅标准库）。

背景：`ci.yml` 在 pull_request 下 checkout 的是候选树，候选可改 Makefile/tools；
因此候选 job 不得注入 `GATE_NAME_ALIAS_KEY`。无 key 时 `ci_entry` / `evidence`
按 T12-3 三态契约返回 rc=2（fail=0, unverified>0）。本入口在候选 job 中执行对应
检查器并显式校验该契约：
  - rc=0 且 fail=0/unverified=0 → 通过；
  - 无 key 且 rc=2、fail=0、unverified>0，且未核实项全部属于声明的 keyed 项
    （ci: name_hygiene/declarations/gate_selftests；evidence: make-ci）→ 打印
    `CI-CONTRACT UNVERIFIED ...` 并让 required job 保持绿（不是把 UNVERIFIED 装成
    PASS；keyed 检查由基控制面 `gate.yml:gate-keyed` 承担）；
  - 其余（rc=1/fail>0/未声明 unverified/缺摘要/非法 status）→ rc=1，阻断。
有 key 时只接受 rc=0 且 0 unverified（keyed 路径必须全绿，不拿无 key 契约兜底）。

用法（工作流）：
  python3 tools/ci_entry.py             ← 由本入口调用 --json 等价链
  python3 tools/ci_contract.py ci
  python3 tools/ci_contract.py evidence
  python3 tools/ci_contract.py --local-dev {ci|evidence}   ← 显式本地开发路径
  （等价 GATE_ALLOW_NO_BASE_SNAPSHOT=1；CI 可信路径仍 fail-closed）
"""
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
from collections import Counter

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = sys.executable or "python3"
SNAPSHOT_REL = "tools/gate/expected_ci_snapshot.json"
SNAPSHOT_SCHEMA = "expected-ci-snapshot-2"
SNAPSHOT_SCHEMA_V1 = "expected-ci-snapshot-1"
DECLARED_CI_UNVERIFIED = ("name_hygiene", "declarations", "gate_selftests", "privacy_scan")
DECLARED_EVIDENCE_UNVERIFIED = ("make-ci", "privacy-worktree")
LEGAL = ("pass", "fail", "skip", "unverified")
OPTIONAL_CI_NAMES = ("anchor",)
# 迭代15-B14：base 快照权威 + 无锚不静默。
NO_BASE_SNAPSHOT_ENV = "GATE_ALLOW_NO_BASE_SNAPSHOT"
LOCAL_DEV_SKIP_NOTE = "base-anchor-absent(local-dev-skip)"
SNAPSHOT_WAIVER_KIND = "snapshot-change"
SNAPSHOT_WAIVER_ID_PREFIX = "R15-snapshot-"
LEDGER_REL = "approvals/ledger.jsonl"
_LOCAL_DEV = False  # CLI --local-dev：仅显式开关，等价 GATE_ALLOW_NO_BASE_SNAPSHOT=1
# 迭代17-B1（eval8 N-01）：CLI --ci-trusted：仅显式开关，等价 GATE_CI_TRUSTED=1（可信路径禁用本地豁免）
_CI_TRUSTED = False
_LAST_SNAPSHOT_NOTE = ""  # 迭代16-S4：_verified_snapshot 的 _sn 备注（如 local-dev-skip），输出必带
# 迭代15-B2（eval3 F3 / eval4 F-03 / eval7 N14-02）：声明式 UNVERIFIED 凭据。
# 白名单不再「只按名字放行」：明细必须带该步允许的机读 reason（name × reason），且报告必须携带
# anchor/head 并与本仓 HEAD/平台锚绑定（缺 reason、任意 reason、缺锚、伪造锚、错 head → 红）。
_RE_UNV_CODE = re.compile(r"UNVERIFIED\(([A-Za-z0-9][A-Za-z0-9_-]*)\)")
# 迭代16-S2：runner SUMMARY 末尾追加结构化分类计数；gate_selftests 只接受「精确 name-key + 计数自洽」，
# fixture-missing 不再被 no-key 吞并（required 路径一律拒）。
_RE_SELFTESTS_SUMMARY = re.compile(
    r"SUMMARY selftests total=(\d+) pass=(\d+) fail=0 unverified=([1-9]\d*) timeout=0 elapsed=[\d.]+s key=unset"
    r" unverified_name_key=(\d+) unverified_fixture_missing=(\d+)\b")
_PRIVACY_OTHER_UNV = re.compile(
    r"(COVERAGE_MISMATCH|EMPTY_COVERAGE|ROOT_NOT_FOUND|ROOT_NOT_DIR|ROOT_UNREADABLE|SKIPPED_FILES|\bERROR\b)")
_RE_PRIVACY_TOTAL0 = re.compile(r"\bTOTAL[= ]0\b")
_RE_PRIVACY_SCANNED = re.compile(r"\bSCANNED[= ]([1-9]\d*)")
_RE_UNVERIFIED_DIMS_LINE = re.compile(r"UNVERIFIED_DIMENSIONS([^\n]*)")
_SHA40 = re.compile(r"^[0-9a-f]{40}$")
# 迭代17-R17-B2（eval7 F16-02）：privacy 声明式 unverified 必须证明「一个文件都没跳过」。
# 审计实测：含 /home/<secret> 的 NUL 二进制被 privacy_scan 记 SKIPPED/BINARY，total=0 仍以
# UNVERIFIED(HUMAN_NAMES_OFF) 被当 human-only 接收 → 未扫内容不得按「仅人名维未验」放行。
_RE_PRIVACY_SKIPPED_LINE = re.compile(r"\bSKIPPED\b")
_RE_PRIVACY_SKIPPED_NONZERO = re.compile(r"\bskipped\s*[=:]\s*([1-9]\d*)\b")
_RE_PRIVACY_SKIPPED_ZERO = re.compile(r"\bskipped=0\b")


def _selftests_summary_ok(text):
    """精确 name-key：fail=0/timeout=0 已写死在正则里；另查 unverified=name-key 且 fixture_missing=0、总数自洽。"""
    ms = _RE_SELFTESTS_SUMMARY.findall(text or "")
    if not ms:
        return False
    total, passed, unv, nk, fm = (int(x) for x in ms[-1])
    return fm == 0 and nk == unv and nk > 0 and total == passed + unv


def _privacy_human_names_off_ok(text):
    """privacy_scan 的声明式 unverified 只认 HUMAN_NAMES_OFF（无 PRIVACY_TERMS 的人名维）。
    其它 unverified 原因（空集合/覆盖不符/根错/未验维度非 human_names/任何 SECRET/PATH 命中）一律不认。"""
    t = text or ""
    if "HUMAN_NAMES_OFF" not in t and "human_names=off" not in t:
        return False
    if _PRIVACY_OTHER_UNV.search(t):
        return False
    if not _RE_PRIVACY_TOTAL0.search(t) or not _RE_PRIVACY_SCANNED.search(t):
        return False
    if "person_rule=off" not in t:
        return False
    m = _RE_UNVERIFIED_DIMS_LINE.search(t)
    if m:
        dims = [w for w in m.group(1).split() if w not in ("unverified", "status")]
        if dims != ["human_names"]:
            return False
    # 迭代17-R17-B2：有跳过/不可解码未扫的文件（skipped>0 或 SKIPPED 行）→ 不认声明式 unverified。
    # 仅接受显式 skipped=0（无该字段无法证明扫描完整 → fail-closed）。
    if _RE_PRIVACY_SKIPPED_LINE.search(t) or _RE_PRIVACY_SKIPPED_NONZERO.search(t):
        return False
    if not _RE_PRIVACY_SKIPPED_ZERO.search(t):
        return False
    codes = _RE_UNV_CODE.findall(t)
    return all(c == "HUMAN_NAMES_OFF" for c in codes)


def _privacy_struct_ok(st):
    """迭代19-B6（eval8 N-04）：声明式 unverified 的结构化判据。
    不依赖 detail 文本格式（TOTAL/SCANNED/skipped=0 之类易碎串）；
    只认 privacy_scan --json 的 dimensions/coverage 结构化字段。负例口径与
    _privacy_human_names_off_ok 齐平：唯一 unverified 维度=human_names 且
    reason_code=HUMAN_NAMES_OFF；覆盖 checked、无跳过、非空、逐文件对账。"""
    if not isinstance(st, dict):
        return False
    dims = st.get("dimensions")
    cov = st.get("coverage")
    if not isinstance(dims, dict) or not isinstance(cov, dict):
        return False
    unv = [k for k, v in dims.items()
           if not isinstance(v, dict) or v.get("status") != "checked"]
    if unv != ["human_names"]:
        return False
    if (dims.get("human_names") or {}).get("reason_code") != "HUMAN_NAMES_OFF":
        return False
    if cov.get("status") != "checked" or cov.get("reason_code"):
        return False
    if cov.get("skipped_count") != 0:
        return False
    if cov.get("empty_set") is not False:
        return False
    scanned = cov.get("scanned_files")
    tracked = cov.get("tracked_files")
    accounted = cov.get("accounted_files")
    if not isinstance(scanned, int) or scanned <= 0:
        return False
    if not isinstance(tracked, int) or tracked <= 0 or accounted != tracked:
        return False
    return True


DECLARED_CI_REASON = {
    "name_hygiene": (("marker", "name-key"),),
    "declarations": (("marker", "name-key"),),
    "gate_selftests": (("selftests-summary-no-key", None),),
    "privacy_scan": (("privacy-human-names-off", None),),
}
DECLARED_EVIDENCE_REASON = {
    "make-ci": (("marker", "name-key"), ("marker", "HUMAN_NAMES_OFF")),
    "privacy-worktree": (("privacy-human-names-off", None),),
}


def _load_repo_tool(relname):
    """按文件路径载入仓库内工具模块（不污染 sys.path，取权威常量）。"""
    path = os.path.join(ROOT, "tools", relname + ".py")
    spec = importlib.util.spec_from_file_location("_ci_contract_" + relname.replace("/", "_"), path)
    if spec is None or spec.loader is None:
        raise ImportError("cannot load tools/%s.py" % relname)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _snapshot_payload_digest(doc):
    base = {"schema": doc.get("schema"), "ci_names": doc.get("ci_names"),
            "evidence_names": doc.get("evidence_names")}
    if doc.get("schema") == SNAPSHOT_SCHEMA:
        # 迭代15-B3/B6：执行语义绑定——每个 step 的规范化 argv + 执行文件摘要
        base["ci_plan"] = doc.get("ci_plan")
    return hashlib.sha256(_canon(base).encode("utf-8")).hexdigest()


def _sha256_file(root, rel):
    path = os.path.join(root, rel)
    try:
        with open(path, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()
    except Exception:  # noqa: BLE001  # reason: 缺失/不可读 → None（调用方 fail-closed）
        return None


def _normalize_cmd_table(cmd):
    """ci_entry.STEPS 命令表两种写法 → 规范化 [{argv, expect_rc}]。"""
    if isinstance(cmd, (list, tuple)) and cmd and all(
            isinstance(x, (list, tuple)) and len(x) == 2 and isinstance(x[1], int) for x in cmd):
        rows = [(list(a), int(rc)) for a, rc in cmd]
    else:
        rows = [(list(cmd), 0)]
    return [{"argv": [str(x) for x in a], "expect_rc": rc} for a, rc in rows]


def _step_plan_files(name, jsonable, commands):
    """执行语义相关文件：命令首个可执行路径（或 -m 模块文件）+ jsonable 的检查器。"""
    files = set()
    for c in commands:
        argv = c["argv"]
        if len(argv) >= 2 and argv[0] == "-m":
            mod = argv[1].replace(".", "/")
            files.add(mod + ".py")
            files.add(mod + "/__init__.py")
        elif argv and not argv[0].startswith("-"):
            files.add(argv[0])
    if jsonable:
        files.add("tools/%s.py" % name)
    return sorted(files)


def _build_step_plan(steps, root):
    """从 STEPS 构建规范化执行计划（含每个执行文件在 root 下的 sha256）。"""
    plan = []
    for step in steps:
        name = str(step[0])
        cmd = step[1]
        jsonable = bool(step[2]) if len(step) > 2 else False
        commands = _normalize_cmd_table(cmd)
        files = {}
        for rel in _step_plan_files(name, jsonable, commands):
            files[rel] = _sha256_file(root, rel)
        plan.append({"name": name, "jsonable": jsonable, "commands": commands,
                     "files": files})
    return plan


def candidate_plan_problem(entry, snap, root=None):
    """校验候选 ci_entry.STEPS 的名字→argv/执行文件摘要与快照 ci_plan 一致。"""
    root = root or ROOT
    steps = getattr(entry, "STEPS", None)
    if not isinstance(steps, (list, tuple)) or not steps:
        return "候选 ci_entry.STEPS 缺失/为空（fail-closed）"
    want = snap.get("ci_plan")
    if not isinstance(want, list) or not want:
        return "快照缺 ci_plan 执行计划（fail-closed）"
    try:
        got = _build_step_plan(steps, root)
    except Exception as exc:  # noqa: BLE001  # reason: 候选 STEPS 结构畸形 → fail-closed
        return "候选 ci_entry.STEPS 不可解析（fail-closed）：%r" % (exc,)
    problems = []
    for w in want:
        g = next((x for x in got if x.get("name") == w.get("name")), None)
        if g is None:
            problems.append("缺步骤 %s" % w.get("name"))
        elif _canon(g) != _canon(w):
            if _canon(g.get("commands")) != _canon(w.get("commands")) or g.get("jsonable") != w.get("jsonable"):
                problems.append("步骤 %s 的命令/argv 与快照执行计划不符" % w.get("name"))
            else:
                bad = [k for k, v in (w.get("files") or {}).items()
                       if (g.get("files") or {}).get(k) != v]
                problems.append("步骤 %s 的执行文件摘要不符：%r" % (w.get("name"), bad[:4]))
    if _canon(got) != _canon(want) and not problems:
        problems.append("执行计划多出/顺序不符：got=%d want=%d" % (len(got), len(want)))
    return "；".join(problems[:6])


def load_snapshot(root=None):
    """迭代14-B6（2-F-01）：读控制面快照 → (doc, digest)。fail-closed。

    期望名只能来自 base 控制面快照 tools/gate/expected_ci_snapshot.json，
    不得从候选自己的 ci_entry.STEPS 现读（候选掏空 STEPS 即自证闭合）。
    缺失 / 坏 JSON / schema 不符 / 空 / 含非法项 / 自摘要不符 → 抛 RuntimeError。
    """
    root = root or ROOT
    path = os.path.join(root, SNAPSHOT_REL)
    try:
        with open(path, encoding="utf-8") as f:
            doc = json.load(f)
    except Exception as exc:  # noqa: BLE001  # reason: 快照缺失/不可读 → fail-closed
        raise RuntimeError("期望快照不可读（fail-closed）：%s: %r" % (SNAPSHOT_REL, exc))
    if not isinstance(doc, dict) or doc.get("schema") != SNAPSHOT_SCHEMA:
        raise RuntimeError("期望快照 schema 非法（fail-closed）：%r" % (
            doc.get("schema") if isinstance(doc, dict) else type(doc).__name__,))
    for key in ("ci_names", "evidence_names"):
        names = doc.get(key)
        if not isinstance(names, list) or not names:
            raise RuntimeError("期望快照 %s 为空/缺失（fail-closed）" % key)
        if any(not isinstance(n, str) or not n.strip() for n in names):
            raise RuntimeError("期望快照 %s 含非法项（fail-closed）" % key)
    plan = doc.get("ci_plan")
    if not isinstance(plan, list) or not plan:
        raise RuntimeError("期望快照缺 ci_plan 执行计划（fail-closed）")
    if any(not isinstance(s, dict) or not isinstance(s.get("commands"), list)
           or not isinstance(s.get("files"), dict) for s in plan):
        raise RuntimeError("期望快照 ci_plan 结构非法（fail-closed）")
    digest = _snapshot_payload_digest(doc)
    if doc.get("sha256") != digest:
        raise RuntimeError("期望快照自摘要不符（候选自改快照被拒）：disk=%r calc=%s"
                           % (doc.get("sha256"), digest[:16]))
    return doc, digest


def _base_anchor():
    """base 锚来源：GATE_ANCHOR_SHA；GITHUB_EVENT_PATH 的 pull_request.base.sha（PR）或 before（push）。"""
    sha = (os.environ.get("GATE_ANCHOR_SHA") or "").strip()
    if sha:
        return sha, "GATE_ANCHOR_SHA"
    ev = (os.environ.get("GITHUB_EVENT_PATH") or "").strip()
    if ev and os.path.isfile(ev):
        try:
            with open(ev, encoding="utf-8") as f:
                doc = json.load(f)
            sha = (((doc or {}).get("pull_request") or {}).get("base") or {}).get("sha")
            if isinstance(sha, str) and sha.strip():
                return sha.strip(), "GITHUB_EVENT_PATH.pull_request.base.sha"
            # 迭代15-B14：push 事件锚 = before（推前 commit），与 PR base 同义。
            for holder in (doc or {}, (doc or {}).get("push") or {}):
                before = holder.get("before") if isinstance(holder, dict) else None
                if isinstance(before, str) and re.match(r"^[0-9a-fA-F]{40}$", before.strip()) \
                        and set(before.strip()) != {"0"}:
                    return before.strip(), "GITHUB_EVENT_PATH.before"
        except Exception:  # noqa: BLE001  # reason: event 文件损坏 → 视为无 base 锚（本地运行路径）
            return "", ""
    return "", ""


def _ci_trusted():
    """迭代17-B1（eval8 N-01）：CI 可信路径——仅 CLI --ci-trusted 或 GATE_CI_TRUSTED 精确 '1'
    （与 tools/ci_entry.py::_ci_trusted_explicit 同口径；GITHUB_ACTIONS/事件名不推断信任）。"""
    return _CI_TRUSTED or os.environ.get("GATE_CI_TRUSTED") == "1"


def _no_base_allowed():
    """仅显式开关允许无 base 锚跳过快照来源校验（本地开发/单测夹具）。

    迭代17-B1（eval8 N-01）：CI 可信路径下本地豁免一律不可用（fail-closed，仍走 base 快照权威）。
    """
    if _ci_trusted():
        return False
    return _LOCAL_DEV or (os.environ.get(NO_BASE_SNAPSHOT_ENV) or "").strip() == "1"


def _base_policy(root, bsha):
    """读 base commit 的 gate-policy（JSON；退化时解析 YAML 的 governance 流式 JSON）。"""
    txt = _git_out(root, "show", "%s:gate-policy.json" % bsha)
    if txt is not None:
        try:
            obj = json.loads(txt)
            if isinstance(obj, dict):
                return obj
        except Exception:  # noqa: BLE001  # reason: 坏 JSON → fail-closed 由调用方处理
            return None
    txt = _git_out(root, "show", "%s:release-gate.policy.yaml" % bsha)
    if txt is not None:
        m = re.search(r"^governance:\s*(\{.*\})\s*$", txt, re.M)
        if m:
            try:
                gov = json.loads(m.group(1))
                if isinstance(gov, dict):
                    return {"governance": gov}
            except Exception:  # noqa: BLE001  # reason: YAML 不可解析 → 无 owners → fail-closed
                return None
    return None


def _base_ledger_path(pol):
    for holder in (pol or {}, (pol or {}).get("governance") or {}, (pol or {}).get("anchor") or {}):
        if not isinstance(holder, dict):
            continue
        lp = holder.get("ledger_path")
        if isinstance(lp, str) and lp.strip():
            return lp.strip()
    return LEDGER_REL


def _base_snapshot_waiver(root, bsha, cand_digest):
    """迭代15-B14 / 迭代16-B1：合法快照更新仅由 **base commit** 的 ledger 批准（候选自批无效）。

    条目须 kind=snapshot-change、owner ∈ base governance.owners、未过期（expires ≥ 今天）、
    带 reason，且 **精确绑定目标快照 digest**：`target_digest` == 候选快照
    `_snapshot_payload_digest`（64-hex）。无 target_digest 的旧 blanket 条目（如
    R15-snapshot-b14）/ digest 不符一律无效——避免一张批准放行任意快照。
    返回 (problem, approval_id)。
    """
    pol = _base_policy(root, bsha)
    owners = None
    if isinstance(pol, dict):
        gov = pol.get("governance") or {}
        if isinstance(gov, dict):
            owners = gov.get("owners")
    if not isinstance(owners, list) or not owners:
        return "base 控制面 governance.owners 不可得 → 快照更新批准无法校验（fail-closed）", ""
    text = _git_out(root, "show", "%s:%s" % (bsha, _base_ledger_path(pol)))
    if text is None:
        return "base 账本无 snapshot-change 批准（base=%s 无 ledger）" % bsha[:12], ""
    import datetime
    today = datetime.date.today().isoformat()
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            e = json.loads(line)
        except Exception:  # noqa: BLE001  # reason: 坏行跳过，不阻断其它合法条目
            continue
        if not isinstance(e, dict):
            continue
        kind = e.get("kind")
        wid = str(e.get("id") or "")
        if kind != SNAPSHOT_WAIVER_KIND:
            # 迭代16-B1：不再凭 id 前缀认批准（旧 R15-snapshot-* 无 digest 绑定 → 无效）
            continue
        tgt = e.get("target_digest")
        if not cand_digest or not isinstance(tgt, str) or tgt.strip().lower() != cand_digest:
            # 迭代16-B1：批准必须精确绑定候选快照 digest（缺 target_digest / 不符 → 该条无效）
            continue
        owner = e.get("owner")
        expires = str(e.get("expires") or e.get("expiry") or "")[:10]
        reason = e.get("reason")
        if owner not in owners or not isinstance(reason, str) or not reason.strip():
            continue
        if not re.match(r"^\d{4}-\d{2}-\d{2}$", expires) or expires < today:
            continue
        return "", wid or "(snapshot-change)"
    return ("候选快照与 base 不一致，且 base 账本无有效 snapshot-change 批准"
            "（kind=snapshot-change/target_digest==候选快照 digest/owner∈owners/未过期/带 reason；"
            "候选自身 ledger 不能自批）"), ""


def _git_out(root, *args):
    try:
        p = subprocess.run(["git", "-C", root] + list(args), capture_output=True, text=True, timeout=30)
    except Exception:  # noqa: BLE001  # reason: 无 git / 超时 → 不可解析
        return None
    return p.stdout if p.returncode == 0 else None


def base_snapshot_problem(root=None, cand_digest=None):
    """base 侧校验：有 base 锚且 base 已有快照时，候选快照 digest 必须与 base 完全一致。

    迭代15-B14：
      无 base 锚 → 默认 fail-closed；仅显式 --local-dev / GATE_ALLOW_NO_BASE_SNAPSHOT=1
      跳过并标 local-dev-skip（不再静默接受候选自改快照）。
      迭代17-B1（eval8 N-01）：CI 可信路径（GATE_CI_TRUSTED=1 / --ci-trusted）下该豁免禁用（fail-closed）。
      有锚但 digest 不一致 → 仅当 **base commit** 的 ledger 有有效 snapshot-change 批准才放行；
      候选自身 ledger 不能自批。
    base 尚无快照（快照首次引入）→ ("", "base-snapshot-absent") 跳过；
    有锚但不可解析 / base 快照坏 → 返回 problem（fail-closed）。
    """
    root = root or ROOT
    sha, src = _base_anchor()
    if _no_base_allowed():
        # 显式本地开发豁免：跳过 base 快照权威校验并标注 local-dev-skip（默认不生效）。
        return "", LOCAL_DEV_SKIP_NOTE
    if not sha:
        if _ci_trusted():
            return ("无 base 锚（base-anchor-absent）→ CI 可信路径 fail-closed（本地豁免禁用）："
                    "CI 需 GATE_ANCHOR_SHA 或 GITHUB_EVENT_PATH(PR base / push before)"), ""
        return ("无 base 锚（base-anchor-absent）→ 候选快照来源不可校验（fail-closed）："
                "CI 需 GATE_ANCHOR_SHA 或 GITHUB_EVENT_PATH(PR base / push before)；"
                "本地开发请显式 --local-dev 或 %s=1" % NO_BASE_SNAPSHOT_ENV), ""
    # 迭代16-B1：锚安全校验（与 tools/gate/anchor.py 同一套不变量，拒绝自比自/非祖先/非法值）。
    # 之前这里直接 rev-parse 任意 ref（HEAD/短 sha/分支名都能过），GATE_ANCHOR_SHA=HEAD 可让
    # 候选快照与自己比 → 整体绕过 B14。现在：必须 40-hex commit 字面量、不等 HEAD、且是 HEAD 祖先。
    if not re.fullmatch(r"[0-9a-fA-F]{40}", sha or ""):
        return ("base 锚非法（%s=%r）→ 仅接受 40 位 commit sha 字面量，拒绝符号 ref/缩写/乱值"
                "（fail-closed）" % (src, sha[:48])), ""
    anchor = _load_repo_tool("gate/anchor")
    bsha = anchor.rev_parse(root, sha.lower())
    if not bsha:
        return "base 锚不可解析（%s=%s）→ 快照来源不可校验（fail-closed）" % (src, sha[:12]), ""
    head = anchor.rev_parse(root, "HEAD")
    if not head:
        return "候选 HEAD 不可解析 → base 锚无法校验（fail-closed）", ""
    if bsha == head:
        return ("base 锚等于 HEAD（自锚）→ 拒绝自比自（fail-closed）：%s=%s"
                % (src, bsha[:12])), ""
    if not anchor.is_ancestor(root, bsha, head):
        return ("base 锚不是 HEAD 祖先（%s=%s，HEAD=%s）→ 快照来源不可校验（fail-closed）"
                % (src, bsha[:12], head[:12])), ""
    text = _git_out(root, "show", "%s:%s" % (bsha, SNAPSHOT_REL))
    if text is None:
        return "", "base-snapshot-absent"
    try:
        bdoc = json.loads(text)
        if not isinstance(bdoc, dict) or bdoc.get("schema") not in (SNAPSHOT_SCHEMA, SNAPSHOT_SCHEMA_V1):
            return "base 快照 schema 非法（%s）" % bsha[:12], ""
        bdig = _snapshot_payload_digest(bdoc)
        if bdoc.get("sha256") != bdig:
            return "base 快照自摘要不符（%s）" % bsha[:12], ""
        if bdoc.get("schema") == SNAPSHOT_SCHEMA_V1:
            # 迭代15-B3/B6 最小兼容：base 仍是 v1（仅名字）→ 允许候选升级到 v2，
            # 但 names 必须与 base 完全一致。
            # 迭代17-R17-B2（eval7 F16-01）：names 一致只是必要条件。候选 v2 digest 必与 v1 base
            # digest 不同（schema/ci_plan 纳入 payload），此前此处直接 return 放行 = 未走
            # _base_snapshot_waiver，「真实 v1 祖先 + 空心 v2 计划」即可绕过 target_digest 授权。
            # 现要求：升级候选必须由 base ledger 精确绑定 target_digest 才放行（无/错 digest 拒）。
            try:
                cdoc, cdig = load_snapshot(root)
            except Exception as exc:  # noqa: BLE001  # reason: 候选快照坏 → fail-closed
                return "候选快照不可读（升级校验）：%r" % (exc,), ""
            if (cdoc.get("ci_names") != bdoc.get("ci_names")
                    or cdoc.get("evidence_names") != bdoc.get("evidence_names")):
                return "候选快照升级 v1→v2 时 names 与 base 不一致（%s）" % bsha[:12], ""
            if cand_digest and cand_digest != cdig:
                return ("候选快照 digest 参数与磁盘快照不一致（升级校验 fail-closed）：disk=%s arg=%s"
                        % (cdig[:12], cand_digest[:12])), ""
            if cdig != bdig:
                wproblem, wid = _base_snapshot_waiver(root, bsha, cdig)
                if wproblem:
                    return ("v1→v2 升级候选快照未获 base ledger 精确 target_digest 批准被拒：base=%s cand=%s；%s"
                            % (bdig[:12], cdig[:12], wproblem)), ""
                return "", "base=%s(v1-upgrade-compat:snapshot-change-approved:%s)" % (bsha[:12], wid)
            return "", "base=%s(v1-upgrade-compat)" % bsha[:12]
    except Exception as exc:  # noqa: BLE001  # reason: base 快照坏 → fail-closed
        return "base 快照不可解析（%s）：%r" % (bsha[:12], exc), ""
    if cand_digest and bdig != cand_digest:
        wproblem, wid = _base_snapshot_waiver(root, bsha, cand_digest)
        if wproblem:
            return ("候选快照与 base 不一致（候选自改控制面快照被拒）：base=%s cand=%s；%s"
                    % (bdig[:12], cand_digest[:12], wproblem)), ""
        return "", "base=%s(snapshot-change-approved:%s)" % (bsha[:12], wid)
    return "", "base=%s" % bsha[:12]


def _candidate_steps_problem_for_snapshot(snap):
    """候选 ci_entry.STEPS 执行计划 vs 快照 ci_plan 一致性（返回问题串或 ''）。

    迭代19-B6（eval8 N-05）：单看 _verified_snapshot() 不再只看「快照存在且与 base 相符」，
    还必须证明候选 STEPS 的 name/argv/执行文件摘要与快照 ci_plan 一致；否则返回问题串。"""
    try:
        import contextlib
        import io
        with contextlib.redirect_stdout(io.StringIO()):
            entry = _load_repo_tool("ci_entry")
    except BaseException as exc:  # noqa: BLE001  # reason: 候选 ci_entry 不可加载 → fail-closed
        return "候选 ci_entry 不可加载（fail-closed）：%r" % (exc,)
    return candidate_plan_problem(entry, snap)


def _verified_snapshot(verify_steps=True):
    """load_snapshot + base 侧 digest 校验 (+ 候选 STEPS/快照一致性) → (doc, digest, note)；任何问题抛 RuntimeError。

    verify_steps=True（默认，单看/evidence 路径）：还校验候选 ci_entry.STEPS 执行计划与快照 ci_plan 一致。
    validate_ci 走 verify_steps=False——它先做期望集合闭合再单独做 STEPS 计划校验（保留原报错顺序/文案）。"""
    doc, digest = load_snapshot()
    problem, note = base_snapshot_problem(cand_digest=digest)
    if problem:
        raise RuntimeError(problem)
    if verify_steps:
        plan_bad = _candidate_steps_problem_for_snapshot(doc)
        if plan_bad:
            raise RuntimeError("执行语义不闭合（STEPS argv/执行文件摘要与快照不符）：%s" % plan_bad)
    return doc, digest, note


def _derive_ci_names_from_entry(entry):
    names = []
    for step in entry.STEPS:
        name = step[0]
        jsonable = bool(step[2]) if len(step) > 2 else False
        if jsonable:
            mod = _load_repo_tool(name)
            checks = getattr(mod, "CHECKS", None)
            if checks:
                for c in checks:
                    names.append(c[0] if isinstance(c, (tuple, list)) else getattr(c, "name", str(c)))
                continue
        names.append(name)
    return names


def derive_snapshot():
    """base 侧维护入口：从当前控制面 ci_entry.STEPS / evidence.ITEM_TABLE 派生快照 payload。"""
    entry = _load_repo_tool("ci_entry")
    ev = _load_repo_tool("evidence")
    doc = {
        "schema": SNAPSHOT_SCHEMA,
        "ci_names": _derive_ci_names_from_entry(entry),
        "evidence_names": [str(n) for n in ev.ITEM_TABLE],
        "ci_plan": _build_step_plan(entry.STEPS, ROOT),
        "source": "base control-plane snapshot of ci_entry.STEPS(x jsonable CHECKS) + evidence.ITEM_TABLE",
        "regenerate": "python3 tools/ci_contract.py --print-snapshot > %s (base side only; candidate snapshot edits need base ledger snapshot-change approval bound to the candidate target_digest, otherwise fail-closed rc=2)" % SNAPSHOT_REL,
    }
    doc["sha256"] = _snapshot_payload_digest(doc)
    return doc


def expected_ci_names():
    """权威期望名多重集：只来自控制面快照（不再读候选 ci_entry.STEPS）。"""
    doc, _digest = load_snapshot()
    return tuple(doc["ci_names"])


def expected_evidence_names():
    """权威期望名：只来自控制面快照（不再读候选 evidence.ITEM_TABLE）。"""
    doc, _digest = load_snapshot()
    return tuple(doc["evidence_names"])


def _closure_problem(got_names, expected, optional=()):
    """闭合校验：期望多重集必须精确命中；optional 名字可缺可多（至多 1 次）。"""
    got = Counter(got_names)
    exp = Counter(expected)
    missing = []
    for name, count in exp.items():
        have = got.get(name, 0)
        if have < count:
            missing.extend([name] * (count - have))
    extra = []
    for name, count in got.items():
        if name in exp:
            if count > exp[name]:
                extra.extend([name] * (count - exp[name]))
        elif name in optional:
            limit = sum(1 for o in optional if o == name)
            if count > limit:
                extra.extend([name] * (count - limit))
        else:
            extra.extend([name] * count)
    if missing or extra:
        parts = []
        if missing:
            parts.append("缺少 %d 项 %r" % (len(missing), sorted(set(missing))[:8]))
        if extra:
            parts.append("多余/重复 %d 项 %r" % (len(extra), sorted(set(extra))[:8]))
        return "期望集合不闭合：" + "；".join(parts)
    return ""


def _last_json_line(text):
    """取输出里最后一个可解析 JSON 对象行（--json 模式 stdout 末尾）。"""
    for line in reversed((text or "").splitlines()):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if isinstance(obj, dict):
            return obj
    raise ValueError("输出中没有可解析的 JSON 对象行")


def _status_counts(checks):
    if any(not isinstance(c, dict) for c in checks):
        return None, "checks 含非对象条目"
    statuses = [c.get("status") for c in checks]
    illegal = [s for s in statuses if s not in LEGAL]
    if illegal:
        return None, "非法 status：%r" % (sorted(set(illegal)),)
    counts = {k: statuses.count(k) for k in LEGAL}
    return counts, ""


def _check_ci_envelope(doc, proc_rc):
    checks = doc.get("checks")
    summary = doc.get("summary")
    if not isinstance(checks, list) or not checks:
        return False, "ci 报告 checks 空/缺失"
    if not isinstance(summary, dict):
        return False, "ci 报告缺 summary"
    counts, why = _status_counts(checks)
    if counts is None:
        return False, why
    for k in LEGAL:
        if summary.get(k) != counts[k]:
            return False, "summary.%s=%r != checks 计数 %d" % (k, summary.get(k), counts[k])
    if summary.get("total") != len(checks):
        return False, "summary.total=%r != len(checks)=%d" % (summary.get("total"), len(checks))
    if doc.get("rc") != proc_rc:
        return False, "JSON rc=%r 与进程 rc=%d 不一致" % (doc.get("rc"), proc_rc)
    if doc.get("partial") is True:
        return False, "ci 报告 partial=true（必须跑全量默认链，不接受 --only 部分执行）"
    return True, ""


def _unverified_names(checks):
    return [c.get("name") for c in checks if isinstance(c, dict) and c.get("status") == "unverified"]


def _rc0_privacy_problem(items, field, name="privacy_scan"):
    """迭代19-R19-B2：rc=0 pass 路径的 privacy 明细也必须证明「一个文件都没跳过」。

    生产者（privacy_scan 迭代19）skipped>0 已改判 rc=2 unverified；这里是对旧输出/被改报告
    的第二道防御：detail（或 evidence 文本）含 SKIPPED/skipped>0 → 拒；缺显式 skipped=0 → 拒。
    """
    for it in items or ():
        if not isinstance(it, dict) or str(it.get("name")) != name:
            continue
        t = it.get(field)
        t = t if isinstance(t, str) else ""
        if _RE_PRIVACY_SKIPPED_LINE.search(t) or _RE_PRIVACY_SKIPPED_NONZERO.search(t):
            return "%s 明细含 SKIPPED/skipped>0：未扫内容不得按 rc=0 pass 接收：%r" % (name, t[:120])
        if not _RE_PRIVACY_SKIPPED_ZERO.search(t):
            return "%s 明细缺 skipped=0：无法证明扫全（fail-closed）：%r" % (name, t[:120])
        return ""
    return ""


def _declared_reason_problem(name, text, table, structured=None):
    """白名单项的 unverified 必须带该步允许的机读 reason（name × reason），否则返回 problem。

    迭代19-B6（eval8 N-04）：记录带结构化凭据（unverified_struct）时，privacy-human-names-off
    只按结构化字段判、不再回退 detail 文本（防「结构化不合格但文本看着像」借壳假绿）；
    无结构化凭据的旧报告/证据文本仍走文本判据（fail-closed 语义不变）。"""
    text = text if isinstance(text, str) else ""
    for kind, rule in table.get(name, ()):
        if kind == "marker" and rule in _RE_UNV_CODE.findall(text):
            return ""
        if kind == "selftests-summary-no-key" and _selftests_summary_ok(text):
            return ""
        if kind == "privacy-human-names-off":
            if structured is not None:
                if _privacy_struct_ok(structured):
                    return ""
                continue
            if _privacy_human_names_off_ok(text):
                return ""
    allowed = [r if k == "marker" else k for k, r in table.get(name, ())]
    return "unverified 明细缺/伪造允许的 reason（%s 允许集=%r）：%r" % (name, allowed, text[:120])


def _env_anchor():
    """平台锚（契约进程可见，不由候选报告自证）：GATE_ANCHOR_SHA > event PR base > event.before(非全0)。"""
    sha = (os.environ.get("GATE_ANCHOR_SHA") or "").strip().lower()
    if _SHA40.match(sha):
        return sha, "GATE_ANCHOR_SHA"
    ev = (os.environ.get("GITHUB_EVENT_PATH") or "").strip()
    if ev and os.path.isfile(ev):
        try:
            with open(ev, encoding="utf-8") as f:
                data = json.load(f) or {}
        except Exception:  # noqa: BLE001  # reason: event 坏 → 视为无平台锚（本地路径）
            return "", ""
        base = (((data.get("pull_request") or {}).get("base") or {}).get("sha"))
        if isinstance(base, str) and _SHA40.match(base.strip().lower()):
            return base.strip().lower(), "event.pull_request.base.sha"
        before = data.get("before")
        if isinstance(before, str):
            b = before.strip().lower()
            if _SHA40.match(b) and b != "0" * 40:
                return b, "event.before"
    return "", ""


def _binding_problem(doc):
    """声明式 unverified 的锚/head 绑定（fail-closed）。

    报告须带 40hex anchor+head；head == 本仓 HEAD；anchor 可解析、非自锚、为 HEAD 祖先；
    有平台锚时 anchor 必须等于平台锚。缺锚/伪造锚/错 head → 返回 problem。
    """
    if not isinstance(doc, dict):
        return "声明式 unverified 报告非对象"
    head = doc.get("head")
    anchor = doc.get("anchor")
    if not isinstance(head, str) or not _SHA40.match(head.strip().lower()):
        return "声明式 unverified 缺 head/非法 head（%r）" % (head,)
    if not isinstance(anchor, str) or not _SHA40.match(anchor.strip().lower()):
        return "声明式 unverified 缺锚/非法锚（%r）" % (anchor,)
    head, anchor = head.strip().lower(), anchor.strip().lower()
    env_sha, env_src = _env_anchor()
    if env_sha and anchor != env_sha:
        return "锚与平台 base 不一致（伪造锚？doc=%s env=%s/%s）" % (anchor[:12], env_sha[:12], env_src)
    real_head = (_git_out(ROOT, "rev-parse", "HEAD") or "").strip().lower()
    if not _SHA40.match(real_head):
        return "无法解析本仓 HEAD → 锚/head 绑定不可核（fail-closed）"
    if head != real_head:
        return "报告 head=%s 与本仓 HEAD=%s 不一致（错 head）" % (head[:12], real_head[:12])
    if anchor == head:
        return "锚 == head（自锚被拒）"
    if not (_git_out(ROOT, "rev-parse", "--verify", "--quiet", anchor + "^{commit}") or "").strip():
        return "锚不可解析（伪造锚：%s）" % anchor[:12]
    try:
        anc = subprocess.run(["git", "-C", ROOT, "merge-base", "--is-ancestor", anchor, head],
                             capture_output=True, text=True, timeout=30)
    except Exception:  # noqa: BLE001  # reason: 不可执行 → fail-closed
        return "锚祖先校验不可执行（fail-closed）"
    if anc.returncode != 0:
        return "锚不是 head 的祖先（%s ⊄ %s）" % (anchor[:12], head[:12])
    return ""


def validate_ci(doc, proc_rc, key_set):
    """校验 ci_entry --json 报告 → (ok, detail)。ok=该 job 可继续（含声明式 UNVERIFIED）。"""
    global _LAST_SNAPSHOT_NOTE
    _LAST_SNAPSHOT_NOTE = ""
    ok, why = _check_ci_envelope(doc, proc_rc)
    if not ok:
        return False, why
    try:
        snap, _sd, _sn = _verified_snapshot(verify_steps=False)
        _LAST_SNAPSHOT_NOTE = _sn or ""
        expected = tuple(snap["ci_names"])
    except Exception as exc:
        return False, "期望集合快照失效（fail-closed）：%r" % (exc,)
    if not expected:
        return False, "期望集合为空（fail-closed）"
    closure = _closure_problem([str(c.get("name")) for c in doc["checks"]], expected, OPTIONAL_CI_NAMES)
    if closure:
        return False, closure
    # 迭代15-B3/B6：保留名字不够——候选实际 STEPS 的 name→argv/执行文件摘要必须与快照一致
    try:
        import contextlib
        import io
        # 候选 ci_entry 顶层若 print/sys.exit(0) 不得短路校验器（fail-closed 到红）
        with contextlib.redirect_stdout(io.StringIO()):
            entry = _load_repo_tool("ci_entry")
        plan_bad = candidate_plan_problem(entry, snap)
    except BaseException as exc:  # noqa: BLE001  # reason: 候选 ci_entry 不可加载/顶层 exit → fail-closed
        return False, "候选 ci_entry 执行计划不可校验（fail-closed）：%r" % (exc,)
    if plan_bad:
        return False, "执行语义不闭合（STEPS argv/执行文件摘要与快照不符）：%s" % plan_bad
    s = doc["summary"]
    if s["fail"]:
        bad = [c.get("name") for c in doc["checks"] if c.get("status") == "fail"]
        return False, "存在真实 FAIL：%r" % (bad[:8],)
    if s.get("skip"):
        # 迭代14-B4（7-N01）：SKIP 不是 required 通过——报告里出现 SKIP 就不得判 OK。
        bad = [c.get("name") for c in doc["checks"] if c.get("status") == "skip"]
        return False, "存在 SKIP：%r（SKIP 不得算 required 通过）" % (bad[:8],)
    names = _unverified_names(doc["checks"])
    if proc_rc == 0:
        # 迭代19-R19-B2：rc=0 pass 路径也不得放过「有 skipped 未扫文件」的 privacy 明细。
        prob = _rc0_privacy_problem(doc["checks"], "detail")
        if prob:
            return False, prob
    if key_set:
        if proc_rc != 0 or s["unverified"]:
            return False, "key 已设置但仍有 unverified=%d rc=%d（keyed 路径必须全绿）" % (s["unverified"], proc_rc)
        return True, "KEYED-PASS rc=0"
    if proc_rc == 0:
        if s["unverified"]:
            return False, "rc=0 但 summary.unverified=%d（三态不一致）" % s["unverified"]
        return True, "PASS rc=0"
    if proc_rc != 2 or s["unverified"] <= 0:
        return False, "非无 key 契约：rc=%d unverified=%d fail=%d" % (proc_rc, s["unverified"], s["fail"])
    unknown = [n for n in names if n not in DECLARED_CI_UNVERIFIED]
    if unknown:
        return False, "未声明的 unverified 步骤：%r" % (unknown[:8],)
    by_name = {str(c.get("name")): c for c in doc["checks"] if isinstance(c, dict)}
    for n in names:
        prob = _declared_reason_problem(n, (by_name.get(n) or {}).get("detail"),
                                        DECLARED_CI_REASON,
                                        (by_name.get(n) or {}).get("unverified_struct"))
        if prob:
            return False, prob
    bind = _binding_problem(doc)
    if bind:
        return False, bind
    return True, "UNVERIFIED rc=2 fail=0 unverified=%d declared=%r anchor=%s head=%s" % (
        s["unverified"], names, str(doc.get("anchor"))[:12], str(doc.get("head"))[:12])


def _check_evidence_items(items):
    if not isinstance(items, list) or not items:
        return None, "evidence 报告 items 空/缺失"
    statuses = []
    for it in items:
        if not isinstance(it, dict):
            return None, "evidence item 非 dict"
        st = it.get("status")
        if st not in LEGAL:
            return None, "evidence item 非法 status：%r" % (st,)
        statuses.append((str(it.get("name")), st))
    counts = {k: sum(1 for _n, st in statuses if st == k) for k in LEGAL}
    return counts, statuses


def validate_evidence(doc, proc_rc, key_set):
    """校验 evidence.py --json 报告 → (ok, detail)。"""
    global _LAST_SNAPSHOT_NOTE
    _LAST_SNAPSHOT_NOTE = ""
    if doc.get("rc") != proc_rc:
        return False, "JSON rc=%r 与进程 rc=%d 不一致" % (doc.get("rc"), proc_rc)
    summary = doc.get("summary")
    items = doc.get("items")
    if not isinstance(summary, dict):
        return False, "evidence 报告缺 summary"
    counts, statuses = _check_evidence_items(items)
    if counts is None:
        return False, statuses
    try:
        snap, _sd, _sn = _verified_snapshot()
        _LAST_SNAPSHOT_NOTE = _sn or ""
        expected = tuple(snap["evidence_names"])
    except Exception as exc:
        return False, "期望集合快照失效（fail-closed）：%r" % (exc,)
    if not expected:
        return False, "期望集合为空（fail-closed）"
    closure = _closure_problem([n for n, _st in statuses], expected)
    if closure:
        return False, closure
    if summary.get("fail") != counts["fail"] or summary.get("pass") != counts["pass"]:
        return False, "summary 计数与 items 不一致"
    if summary.get("unverified") != counts["unverified"]:
        return False, "summary.unverified=%r != items 计数 %d" % (summary.get("unverified"), counts["unverified"])
    # 迭代14-B4（2-F-11）：summary 闭合口径——total/items/skip/min_items/ok 必须与 items 自洽。
    if summary.get("total") != len(items) or summary.get("items") != len(items):
        return False, ("summary total/items 与 items 长度不一致：total=%r items=%r len=%d"
                       % (summary.get("total"), summary.get("items"), len(items)))
    if summary.get("skip") != counts["skip"]:
        return False, "summary.skip=%r != items 计数 %d" % (summary.get("skip"), counts["skip"])
    if summary.get("min_items") != len(expected) or len(items) < len(expected):
        return False, ("summary.min_items=%r 与期望项数 %d 不一致（items=%d）"
                       % (summary.get("min_items"), len(expected), len(items)))
    expected_ok = (counts["fail"] == 0 and counts["unverified"] == 0 and counts["skip"] == 0)
    if summary.get("ok") is not expected_ok:
        return False, "summary.ok=%r 与实际状态不一致（应为 %r）" % (summary.get("ok"), expected_ok)
    if counts["fail"]:
        bad = [n for n, st in statuses if st == "fail"]
        return False, "存在真实 FAIL：%r" % (bad[:8],)
    if counts["skip"]:
        # 迭代14-B4（7-N01）：SKIP 不得算 required 通过。
        bad = [n for n, st in statuses if st == "skip"]
        return False, "存在 SKIP：%r（SKIP 不得算 required 通过）" % (bad[:8],)
    unv = [n for n, st in statuses if st == "unverified"]
    if proc_rc == 0:
        # 迭代19-R19-B2：evidence rc=0 pass 路径同防——privacy-worktree 明细必须证明 skipped=0。
        prob = _rc0_privacy_problem(items, "evidence", name="privacy-worktree")
        if prob:
            return False, prob
    if key_set:
        if proc_rc != 0 or unv:
            return False, "key 已设置但仍有 unverified=%r rc=%d" % (unv, proc_rc)
        return True, "KEYED-PASS rc=0"
    if proc_rc == 0:
        if unv:
            return False, "rc=0 但存在 unverified=%r" % (unv,)
        return True, "PASS rc=0"
    if proc_rc != 2 or not unv:
        return False, "非无 key 契约：rc=%d unverified=%r" % (proc_rc, unv)
    unknown = [n for n in unv if n not in DECLARED_EVIDENCE_UNVERIFIED]
    if unknown:
        return False, "未声明的 unverified 项：%r" % (unknown[:8],)
    by_name = {str(it.get("name")): it for it in items if isinstance(it, dict)}
    for n in unv:
        prob = _declared_reason_problem(n, (by_name.get(n) or {}).get("evidence"), DECLARED_EVIDENCE_REASON)
        if prob:
            return False, prob
    bind = _binding_problem(doc)
    if bind:
        return False, bind
    return True, "UNVERIFIED rc=2 fail=0 unverified=%r declared keyed anchor=%s head=%s" % (
        unv, str(doc.get("anchor"))[:12], str(doc.get("head"))[:12])


def _run_cmd(kind):
    if kind == "ci":
        return [PY, os.path.join(ROOT, "tools", "ci_entry.py"), "--json"]
    return [PY, os.path.join(ROOT, "tools", "evidence.py"), "--json"]


def main(argv=None):
    global _LOCAL_DEV, _CI_TRUSTED
    argv = list(sys.argv[1:] if argv is None else argv)
    # 迭代16-S4（eval8 N-04）：显式本地开发开关，等价 GATE_ALLOW_NO_BASE_SNAPSHOT=1；
    # 未带该 flag 时保持 env-only（默认 fail-closed，不影响 CI 可信路径）。
    # 迭代17-B1（eval8 N-01）：--ci-trusted 声明 CI 可信路径（等价 GATE_CI_TRUSTED=1），禁用本地豁免。
    local_dev = "--local-dev" in argv
    ci_trusted_flag = "--ci-trusted" in argv
    if local_dev or ci_trusted_flag:
        argv = [a for a in argv if a not in ("--local-dev", "--ci-trusted")]
    prev_local_dev = _LOCAL_DEV
    prev_ci_trusted = _CI_TRUSTED
    _LOCAL_DEV = local_dev
    _CI_TRUSTED = ci_trusted_flag
    try:
        if argv == ["--print-snapshot"]:
            print(json.dumps(derive_snapshot(), indent=1, sort_keys=True))
            return 0
        if len(argv) != 1 or argv[0] not in ("ci", "evidence"):
            print("usage: ci_contract.py [--local-dev] [--ci-trusted] {ci|evidence|--print-snapshot}",
                  file=sys.stderr)
            return 2
        return _run_kind(argv[0])
    finally:
        _LOCAL_DEV = prev_local_dev
        _CI_TRUSTED = prev_ci_trusted


def _run_env():
    """迭代17-B1（eval8 N-01）：子进程环境最小过滤——CI 可信路径下不把本地豁免开关传给子进程。"""
    env = dict(os.environ)
    if _ci_trusted():
        env.pop(NO_BASE_SNAPSHOT_ENV, None)
    return env


def _run_kind(kind):
    p = subprocess.run(_run_cmd(kind), cwd=ROOT, capture_output=True, text=True, env=_run_env())
    out = (p.stdout or "")
    if p.stderr:
        sys.stderr.write(p.stderr)
    if out:
        print(out.rstrip())
    try:
        doc = _last_json_line(out)
    except ValueError as exc:
        print("CI-CONTRACT FAIL %s: %s (rc=%d)" % (kind, exc, p.returncode))
        return 1
    key_set = bool((os.environ.get("GATE_NAME_ALIAS_KEY") or "").strip())
    if kind == "ci":
        ok, detail = validate_ci(doc, p.returncode, key_set)
    else:
        ok, detail = validate_evidence(doc, p.returncode, key_set)
    # 迭代16-S4（eval8 N-03）：_verified_snapshot 的备注（local-dev-skip 等）不得静默丢弃。
    if _LAST_SNAPSHOT_NOTE:
        detail = "%s [snapshot-note=%s]" % (detail, _LAST_SNAPSHOT_NOTE)
    if not ok:
        print("CI-CONTRACT FAIL %s: %s (proc_rc=%d)" % (kind, detail, p.returncode))
        return 1
    try:
        snap_dig = load_snapshot()[1][:12]
    except Exception:  # noqa: BLE001  # reason: 仅 OK 行附加展示，快照问题已在 validate_* fail-closed
        snap_dig = "unavailable"
    print("CI-CONTRACT OK %s: %s (proc_rc=%d key=%s snap=%s)" % (
        kind, detail, p.returncode, "set" if key_set else "unset", snap_dig))
    return 0


if __name__ == "__main__":
    sys.exit(main())
