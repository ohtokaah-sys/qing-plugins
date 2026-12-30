"""checks/data_subject.py — T5c1：对 --subject 只读数据面执行数据 check（不执行候选任何代码）。

设计：
- runner 用 `--subject <dir>` 指定候选数据快照目录（如 `git archive` 出来的只读树）；
- 本 check 的 run() 读子进程 env `GATE_SUBJECT`（由 runner 最小 env 注入）；
- 缺 subject / 非目录 → UNVERIFIED rc=2（不 skip=pass、不假绿）；
- 每个 data probe 用 **base/control 树里的 tools 脚本**（sys.path 只有 control_root，加 `-I -P -B`，cwd=control_root）
  对 subject 运行（--root <subject>），subject 永不上 sys.path、不 import 任何候选模块、不执行候选 Makefile/脚本；
- 子进程最小 env（PATH / PYTHONDONTWRITEBYTECODE / TMPDIR），**不含 token/代理/GATE_***；
- 目前接入（安全只读）：attack_surface_check（--check --root）、quality_checks（--root + --assert-debt + baseline/thresholds）。
  其余候选（name_hygiene/privacy_scan/declaration/ledger 依赖 git 或自扫排除）留 T5c2/T5c3（不硬接）。
"""
import os
import subprocess
import sys

from ..timeouts import PROBE_TIMEOUT_S   # T13 B1：探针预算单源（timeouts.py）

GATE_CONTRACT = {
    "id": "gate.data_subject",
    "consumes": ["subject(data): name/privacy/env/portability/quality"],
    "requires": [],
    "selftest": "tools.gate.t5c1_selftest:main",
    "alive_probe": "subject adds unregistered env read -> attack_surface probe fail",
    "blocking": True,
    "profile_required": False,
    "scope": "data",
    "execution": "subject",
}

_WRAP = ("import sys,importlib,inspect; sys.path.append(sys.argv[1]); "
         "m=importlib.import_module(sys.argv[2]); _av=sys.argv[3:]; "
         "sys.argv=['x']+_av; "
         "rc=(m.main() if len(inspect.signature(m.main).parameters)==0 else m.main(_av)); "
         "raise SystemExit(rc or 0)")


def _child_env():
    """最小 env：无 token、无代理；仅额外透传 GATE_NAME_ALIAS_KEY（HMAC 名称卫生密钥）；GATE_SUBJECT 走 argv。"""
    env = {"PATH": os.environ.get("PATH") or os.defpath, "PYTHONDONTWRITEBYTECODE": "1"}
    t = os.environ.get("TMPDIR")
    if t:
        env["TMPDIR"] = t
    env["GATE_NAME_ALIAS_KEY"] = os.environ.get("GATE_NAME_ALIAS_KEY", "")
    return env


def _probe(control_root, modname, argv, timeout_s=PROBE_TIMEOUT_S, cwd=None):
    flags = ["-I", "-P"] if sys.version_info >= (3, 11) else ["-I"]   # T7c1：3.10 无 -P（-I 已隔离 cwd）
    cmd = [sys.executable] + flags + ["-B", "-c", _WRAP, control_root, modname] + list(argv)
    try:
        p = subprocess.run(cmd, cwd=cwd or control_root, capture_output=True, text=True,
                           timeout=timeout_s, env=_child_env())
    except subprocess.TimeoutExpired:
        return 2, "timeout after %ss" % timeout_s
    except OSError as e:  # noqa: BLE001
        return 3, "spawn error: %r" % (e,)
    tail = ((p.stdout or "") + (p.stderr or "")).strip().splitlines()
    return p.returncode, (tail[-1][:180] if tail else "")


def _probes(judge, repo_root, control_head):
    base = os.path.join(judge, "tools")
    return [
        # T5c1d：显式 --anchor-sha=<control HEAD>（控制面可信锚，经 alternates 可达）→ 不再走 anchor_provider 网络
        # API/ls-remote（曾因网络抖动 30+90x2+30s 超过 120s 探针超时；不改扫描/棘轮语义，只给已解析锚）
        ("attack_surface", "tools.attack_surface_check",
         ["--check", "--root", judge, "--anchor-sha", control_head], None),
        ("quality", "tools.quality_checks",
         ["--root", judge, "--quiet", "--assert-debt",
          "--baseline", os.path.join(base, "quality_baseline.json"),
          "--thresholds", os.path.join(base, "quality_thresholds.json")], None),
        # git 型（judge 自带 git 仓 + alternates 只读可达 control 对象；cwd=judge 只读，代码仍 import control 树）
        ("name_hygiene", "tools.check_name_hygiene", [judge], judge),
        ("check_ledger", "tools.check_ledger", ["--doc", os.path.join(judge, "docs", "REVIEW_LEDGER.md")], None),
        ("privacy_scan", "tools.privacy_scan", ["--root", judge, "--json"], None),   # T5c5：judge 只读 --root，不扫控制自身
        # T5c6：declaration 在 judge 上只读跑（--root judge + 显式 --anchor-sha=control HEAD；不读候选 policy/不执行候选）
        ("declaration", "tools.check_declaration_consistency", ["--root", judge, "--anchor-sha", control_head], None),
        # T5c4：coverage 走 judge view + base/control policy（compute_anchored 读 base blob policy，不读候选 policy）
        ("coverage", "tools.gate.coverage",
         ["--repo", judge, "--base", control_head, "--target", head_of(judge), "--policy", "gate-policy.json"], None),
        # coverage 留 T5c1c：tools/gate/coverage.py 需 anchor 处有 policy（旧 anchor 223de89 无 gate-policy.json）→ rc2 ANCHOR_POLICY_MISSING，本轮不硬接
    ]


def head_of(repo):
    import subprocess as _sp
    r = _sp.run(["git", "-C", repo, "rev-parse", "HEAD"], capture_output=True, text=True, timeout=30)
    return (r.stdout or "").strip()


def run(repo_root="."):
    cid = GATE_CONTRACT["id"]
    subj = os.environ.get("GATE_SUBJECT")
    if not subj or not os.path.isdir(subj):
        return {"id": cid, "status": "unverified", "rc": 2,
                "detail": "subject missing (--subject <dir>; data checks fail-closed, no skip=pass)", "fields": []}
    subj = os.path.abspath(subj)
    control_root = os.path.abspath(repo_root)
    # T5c1b：raw 校验 + judge view（control overlay；校验失败 → UNVERIFIED，绝不执行候选代码）
    from tools.gate import subject as _subject
    cand_head = os.environ.get("GATE_SUBJECT_HEAD") or None   # T8-fix1 F03：候选 head（run.py 透传）
    try:
        judge = _subject.materialize(control_root, subj, head_sha=cand_head)
    except _subject.SubjectError as e:  # noqa: BLE001  # reason: 失败原因码必须原样回传 UNVERIFIED
        return {"id": cid, "status": "unverified", "rc": 2,
                "detail": "subject rejected: %s" % e.reason, "fields": []}
    ctrl_head = _subject._git(control_root, ["rev-parse", "HEAD"]).stdout.strip()
    fields, bad, unver = [], [], []
    for name, mod, argv, cwd in _probes(judge, control_root, ctrl_head):
        rc, tail = _probe(control_root, mod, argv, cwd=cwd)
        fields.append("%s:rc=%d %s" % (name, rc, tail))
        if rc == 1:
            bad.append("%s: %s" % (name, tail))
        elif rc == 0:
            pass
        elif name == "declaration" and not tail.startswith("UNVERIFIED"):
            bad.append("%s: %s" % (name, tail))   # T5c6：declaration 违规与不可验证同退出码 2，靠输出前缀区分
        else:
            unver.append("%s: rc=%d %s" % (name, rc, tail))
    if bad:
        return {"id": cid, "status": "fail", "rc": 1, "detail": "; ".join(bad)[:300], "fields": fields}
    if unver:
        return {"id": cid, "status": "unverified", "rc": 2, "detail": "; ".join(unver)[:300], "fields": fields}
    return {"id": cid, "status": "pass", "rc": 0,
            "detail": "subject judge-view data checks ok (%d probes, read-only, overlay-verified, no candidate exec)" % len(fields), "fields": fields}
