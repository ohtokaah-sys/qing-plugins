"""context.py — GateContext：锚定读取（policy / control 只从 anchor 快照读）+ control_diff 判定。

原则：
  - 候选树（HEAD/工作区）只当被审对象；policy、identity、control 代码一律从 anchor 快照读。
  - 候选树改了 control-plane（gate-policy.json 或 tools/gate/**）→ control_diff=true
    → 本次结论 UNVERIFIED(control-plane-change)（不生效；弱化分类/审批留 T2-fix）。
  - 本地 local-audit 永远 local_only，不算发布 PASS。
"""
import argparse
import hashlib
import json
import os
import sys

from . import anchor as anchor_mod
from . import profile as profile_mod
from . import policy as policy_mod
from .verdict import PASS, UNVERIFIED, ERROR

DEFAULT_POLICY = "gate-policy.json"
DEFAULT_GATE_DIR = "tools/gate"
SCHEMA_REL = "schema/policy-1.0.json"
# AUD-08：控制面范围（除 tools/gate/** 与 policy 外，这些文件任何变更都算 control-plane 变更）
# T4d-fix1：控制面 = tools/gate/** + 以下目录全部文件 + 以下单文件 + policy（缺失记 absent）
CONTROL_DIRS = (".github/workflows", "tools", "tests", "profile",
                "scripts", "quickstart", "demo", "examples")
CONTROL_EXTRA = ("Makefile", "GNUmakefile", "makefile",
                 "tools/quality_checks.py", "tools/threshold_audit.py",
                 "tools/quality_thresholds.json", "tools/quality_baseline.json",
                 "approvals/ledger.jsonl", "gate-manifest.json", "gate-manifest.lock.json", ".gitleaks.toml", "release-facts.json", "ADOPT.md",
                 "release-gate.policy.yaml", "docs/REVIEW_LEDGER.md",
                 "KNOWN_LIMITS.md", "KNOWN_LIMITS.en.md")   # T8-fix1 F05/F12 + T8b-fix3 声明生成块属控制面（manifest 已在控制面清单）；R16-s3 补 .en.md 消除中英控制面不对称


def _plane_digest(repo, sha, gate_dir, policy_path):
    """控制面全量摘要（tools/gate/** + CONTROL_DIRS/** + CONTROL_EXTRA + policy；缺失记 absent）。"""
    files = dict(anchor_mod.list_tree(repo, sha, gate_dir))
    for d in CONTROL_DIRS:
        try:
            tree = anchor_mod.list_tree(repo, sha, d)
        except Exception:  # noqa: BLE001  # reason: 目录不存在/读取失败 → 视为空（absent 语义）
            tree = {}
        for rel, ent in tree.items():
            files["@dir/%s/%s" % (d, rel)] = ent   # T12-2 A：键含目录名，避免跨 CONTROL_DIRS 同名相对路径互相覆盖（P1-2）
        if not tree:
            files["@dir/<absent>/" + d] = {"mode": "000000", "type": "absent", "oid": "", "data": None}
    try:
        all_tree = anchor_mod.list_tree(repo, sha, ".")
    except Exception:  # noqa: BLE001  # reason: 根目录列出失败 → 视为空（缺失不阻断，仍由 digest 比对兜底）
        all_tree = {}
    for rel, ent in (all_tree or {}).items():
        if "/" not in rel and rel.endswith(".py"):
            files["@rootpy/" + rel] = ent
    paths = list(CONTROL_EXTRA)
    if policy_path not in paths:
        paths.append(policy_path)
    for p in paths:
        b = anchor_mod.blob(repo, sha, p)
        if b is not None:
            files["@file/" + p] = {"mode": "100644", "type": "blob", "oid": "", "data": b}
        else:
            files["@file/" + p] = {"mode": "000000", "type": "absent", "oid": "", "data": None}
    return _tree_digest(files)


def _sha_bytes(b):
    return hashlib.sha256(b).hexdigest()


def _tree_digest(files):
    """与 selfcheck.tree_digest 同算法：tools/gate/** 全部文件（排除 __pycache__/*.pyc），
    按 relpath 排序，'relpath\\0mode\\0type\\0oid\\0sha256(blob)\\n' 串联取 sha256（含 git mode/type/oid）。"""
    h = hashlib.sha256()
    for rel in sorted(files):
        e = files[rel]
        norm = rel.replace("\\", "/")
        if norm.endswith(".pyc") or "/__pycache__/" in ("/" + norm):
            continue
        if isinstance(e, dict):
            mode, typ, oid, data = e.get("mode", ""), e.get("type", ""), e.get("oid", ""), e.get("data")
        else:  # 兼容裸 bytes（不应再出现）
            data, mode, typ, oid = e, "", "", ""
        sha = _sha_bytes(data) if data is not None else "NO-BLOB"
        h.update(("%s\0%s\0%s\0%s\0%s\n" % (norm, mode, typ, oid, sha)).encode("utf-8"))
    return h.hexdigest()


def _unsafe_entries(files):
    """非 blob / symlink(120000) / gitlink(160000) / 无 data 的条目 → 判错（不静默跳过）。"""
    bad = []
    for rel, e in sorted(files.items()):
        if not isinstance(e, dict):
            continue
        if e.get("type") != "blob" or e.get("mode") not in ("100644", "100755") or e.get("data") is None:
            bad.append("%s(mode=%s,type=%s)" % (rel, e.get("mode"), e.get("type")))
    return bad


class GateContext(object):
    __slots__ = ("repo_root", "subject_root", "mode", "target_sha", "anchor_sha",
                 "anchor_source", "policy_digest", "control_tree_digest",
                 "candidate_control_tree_digest", "control_diff", "base_policy",
                 "base_control_files", "errors", "error_rc", "local_only",
                 "policy_path", "gate_dir", "schema_digest",
                 "base_tree_oid", "head_tree_oid",
                 "base_control_plane_digest", "candidate_control_plane_digest")

    def __init__(self):
        self.repo_root = None
        self.subject_root = None
        self.mode = None
        self.target_sha = None
        self.anchor_sha = None
        self.anchor_source = None
        self.policy_digest = None
        self.control_tree_digest = None
        self.candidate_control_tree_digest = None
        self.control_diff = False
        self.base_policy = None
        self.base_control_files = {}
        self.errors = []
        self.error_rc = 0
        self.local_only = False
        self.policy_path = DEFAULT_POLICY
        self.gate_dir = DEFAULT_GATE_DIR
        self.schema_digest = None
        self.base_tree_oid = None
        self.head_tree_oid = None
        self.base_control_plane_digest = None
        self.candidate_control_plane_digest = None

    def to_dict(self):
        return {
            "repo_root": self.repo_root,
            "subject_root": self.subject_root,
            "mode": self.mode,
            "target_sha": self.target_sha,
            "anchor_sha": self.anchor_sha,
            "anchor_source": self.anchor_source,
            "policy_digest": self.policy_digest,
            "control_tree_digest": self.control_tree_digest,
            "candidate_control_tree_digest": self.candidate_control_tree_digest,
            "control_diff": self.control_diff,
            "local_only": self.local_only,
            "policy_path": self.policy_path,
            "gate_dir": self.gate_dir,
            "base_tree_oid": self.base_tree_oid,
            "head_tree_oid": self.head_tree_oid,
            "base_control_plane_digest": self.base_control_plane_digest,
            "candidate_control_plane_digest": self.candidate_control_plane_digest,
            "schema_digest": self.schema_digest,
            "errors": list(self.errors),
            "error_rc": self.error_rc,
        }


def _decode_policy_blob(blob, policy_path="gate-policy.json"):
    """policy 解析唯一入口：.yaml/.yml 走 yaml_mini，其它走 json.loads。"""
    text = blob.decode("utf-8")
    if str(policy_path).endswith((".yaml", ".yml")):
        from tools import yaml_mini
        return yaml_mini.load(text)
    return json.loads(text)


def _resolve_policy_path_at(repo_root, sha, policy_path):
    """yaml-only 仓：默认 gate-policy.json 缺失时回退 release-gate.policy.yaml（同目录）。"""
    if anchor_mod.blob(repo_root, sha, policy_path) is not None:
        return policy_path
    if os.path.basename(policy_path) == "gate-policy.json":
        alt = os.path.join(os.path.dirname(policy_path), "release-gate.policy.yaml") if os.path.dirname(policy_path) else "release-gate.policy.yaml"
        if anchor_mod.blob(repo_root, sha, alt) is not None:
            return alt
    return policy_path


def _load_policy_from_blobs(policy_blob, schema_blob, overlay_blob=None, policy_path="gate-policy.json"):
    """返回 (Policy|None, rc, errors)。rc: 0 ok / 2 校验失败 / 3 schema 损坏。
    T6b2a：overlay_blob（profile/<name>/policy_overlay.json）存在时合并 identity/scope（不存在→按自包含 policy 校验）。"""
    if policy_blob is None:
        return None, 2, ["ANCHOR_POLICY_MISSING: policy not found at anchor"]
    try:
        obj = _decode_policy_blob(policy_blob, policy_path)
    except Exception as e:  # reason: 防御性捕获（读/解析/子进程/外部调用失败转 error/UNVERIFIED，不崩）
        return None, 2, ["ANCHOR_POLICY_BAD_JSON: %s" % (e,)]
    if schema_blob is None:
        return None, 3, ["POLICY_SCHEMA_MISSING: %s not at anchor" % SCHEMA_REL]
    try:
        schema = json.loads(schema_blob.decode("utf-8"))
    except Exception as e:  # reason: 防御性捕获（读/解析/子进程/外部调用失败转 error/UNVERIFIED，不崩）
        return None, 3, ["POLICY_SCHEMA_BAD_JSON: %s" % (e,)]
    if overlay_blob is not None:
        try:
            from . import profile as profile_mod
            obj = profile_mod.merge_policy(obj, profile_mod.parse_overlay_bytes(overlay_blob))
        except Exception as e:  # noqa: BLE001  # reason: overlay 坏 → UNVERIFIED，不放行
            return None, 2, ["PROFILE_OVERLAY_INVALID: %s" % (getattr(e, "reason", str(e)),)]
    from . import compiled_policy as _cp
    obj = _cp.compile_policy(obj, merge_overlay=False).to_dict()   # T12-9：唯一编译入口规范化默认值
    from . import schema as schema_mod
    errs, _w = schema_mod.validate(schema, obj)
    if errs:
        return None, 2, ["ANCHOR_POLICY_INVALID: " + e for e in errs[:10]]
    ver = obj.get("version") if isinstance(obj, dict) else None
    if ver != policy_mod.SUPPORTED_VERSION:
        return None, 2, ["ANCHOR_POLICY_VERSION_UNSUPPORTED: %r (supported %r)"
                         % (ver, policy_mod.SUPPORTED_VERSION)]
    pol = policy_mod.Policy(obj, "<anchor>", _sha_bytes(policy_blob + b"\n" + (overlay_blob or b"")), _sha_bytes(schema_blob),   # T6b2c2：含 overlay
                            str(schema.get("$id", "policy")))
    return pol, 0, []


def _event_from_path(ctx, event, event_path):
    if event is not None or not event_path:
        return event
    try:
        with open(event_path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception as e:  # reason: 防御性捕获（event 文件不可读 → error_rc=2 返回）
        ctx.errors.append("ANCHOR_EVENT_UNREADABLE: %s" % (e,))
        ctx.error_rc = 2
        return None


def _load_base_policy(ctx, policy_path):
    """从锚快照读 policy/schema blob 并加载；失败写 ctx.errors/error_rc 返回 (None, None)。"""
    policy_blob = anchor_mod.blob(ctx.repo_root, ctx.anchor_sha, policy_path)
    sentry = ctx.base_control_files.get(SCHEMA_REL)
    schema_blob = (sentry.get("data") if isinstance(sentry, dict) else sentry) or anchor_mod.blob(
        ctx.repo_root, ctx.anchor_sha, ctx.gate_dir.rstrip("/") + "/" + SCHEMA_REL)
    _ov = None
    if policy_blob is not None:
        try:
            _nm = _decode_policy_blob(policy_blob, policy_path).get("profile")
            if isinstance(_nm, str) and _nm:
                _ov = anchor_mod.blob(ctx.repo_root, ctx.anchor_sha, profile_mod.overlay_rel(_nm))
        except Exception:  # noqa: BLE001  # reason: 坏 policy 由 _load_policy_from_blobs 报
            _ov = None
    pol, rc, errs = _load_policy_from_blobs(policy_blob, schema_blob, overlay_blob=_ov, policy_path=policy_path)
    if rc != 0:
        ctx.errors.extend(errs)
        ctx.error_rc = rc
        return None, None
    return policy_blob, pol


def _protected_ref_check(ctx, event, pol):
    """push-main：event.ref 必须在 protected_refs；→ bool 可继续。"""
    if ctx.mode != "push-main" or not isinstance(event, dict):
        return True
    _bef = str(event.get("before") or "").strip()
    if _bef and set(_bef) == {"0"}:
        # T8-fix2b F10：新分支 push（before=000...）无 base commit → 显式 UNVERIFIED，不 checkout 全 0
        ctx.errors.append("PUSH_BEFORE_ZERO: new-branch push (event.before=%s) has no base commit; fail-closed" % _bef[:12])
        ctx.error_rc = 2
        return False
    refs = (pol.raw.get("repo") or {}).get("protected_refs") or []
    ev_ref = event.get("ref")
    if ev_ref in refs:
        return True
    ctx.errors.append("ANCHOR_REF_NOT_PROTECTED: event.ref %r not in %r" % (ev_ref, refs))
    ctx.error_rc = 2
    return False


def _candidate_plane(ctx, policy_path, base_policy_blob):
    """候选树 control 摘要 + control_diff（候选只读，不用候选 policy）。"""
    head_sha = ctx.target_sha
    if not head_sha:
        return
    ctx.head_tree_oid = anchor_mod.tree_oid(ctx.repo_root, head_sha)
    cand_files = anchor_mod.list_tree(ctx.repo_root, head_sha, ctx.gate_dir)
    unsafe_c = _unsafe_entries(cand_files)
    if unsafe_c:
        ctx.errors.append("CONTROL_UNSAFE_ENTRY(candidate): " + ",".join(unsafe_c[:5]))
        ctx.error_rc = 2
        return
    ctx.candidate_control_tree_digest = _tree_digest(cand_files)
    ctx.candidate_control_plane_digest = _plane_digest(ctx.repo_root, head_sha, ctx.gate_dir, policy_path)
    cand_policy_blob = anchor_mod.blob(ctx.repo_root, head_sha, policy_path)
    ctx.control_diff = (ctx.candidate_control_plane_digest != ctx.base_control_plane_digest
                        or cand_policy_blob != base_policy_blob)


def _merge_overlay(obj, ov):
    """T12-4b：把 overlay JSON（identity/scope 等）顶层浅合并进 policy dict；坏 overlay 按无 overlay。"""
    if not ov:
        return obj
    try:
        o = json.loads(ov.decode("utf-8"))
    except Exception:  # noqa: BLE001  # reason: 坏 JSON → 无 overlay（缺 identity → tag 拒 fail-closed）
        return obj
    for k, v in (o or {}).items():
        if isinstance(v, dict) and isinstance(obj.get(k), dict):
            obj[k] = {**obj[k], **v}
        else:
            obj[k] = v
    return obj


def _peek_policy_raw(repo_root, head, policy_path):
    """release 锚需要 policy.anchor.{tag_prefix,bootstrap_tag}：读 target 提交里的 policy（不读工作区）。"""
    try:
        sha = anchor_mod.rev_parse(repo_root, head or "HEAD")
        _eff = _resolve_policy_path_at(repo_root, sha, policy_path)
        b = anchor_mod.blob(repo_root, sha, _eff)
        if b is None:
            return None
        obj = _decode_policy_blob(b, _eff)
        if not isinstance(obj, dict):
            return None
        nm = obj.get("profile") if isinstance(obj, dict) else None
        ov = anchor_mod.blob(repo_root, sha, profile_mod.overlay_rel(nm)) if isinstance(nm, str) and nm else None
        return _merge_overlay(obj, ov)
    except Exception:  # noqa: BLE001  # reason: 读不到/坏 JSON → None（anchor 走默认语义）
        return None



def base_allowed(repo_root, base_sha, local_dev=False):
    """T4d-fix5 P0-A：--base 绑锚。只允许 GATE_ANCHOR_SHA（event 锚）或显式 --local-dev 的 HEAD~1。"""
    import subprocess
    if not base_sha:
        return True, ""
    def _g(*a):
        return subprocess.run(["git", "-C", repo_root] + list(a), capture_output=True, text=True, timeout=30)
    r = _g("rev-parse", "--verify", base_sha.strip() + "^{commit}")
    if r.returncode != 0:
        return False, "base-not-allowed: unresolvable %s" % str(base_sha)[:12]
    full = r.stdout.strip()
    hd, par = _g("rev-parse", "HEAD"), _g("rev-parse", "HEAD~1")
    head, parent = hd.stdout.strip(), par.stdout.strip()
    anc = _g("merge-base", "--is-ancestor", full, "HEAD")
    if not full or full == head or anc.returncode != 0:
        return False, "base-not-allowed: not a strict ancestor"
    if full == (os.environ.get("GATE_ANCHOR_SHA") or "").strip():
        return True, "event-anchor"
    if local_dev and full == parent:
        return True, "local-dev(HEAD~1, self-asserted)"
    return False, "base-not-allowed: only GATE_ANCHOR_SHA (event) or --local-dev + HEAD~1; got %s" % full[:12]

def is_control_path(path):
    """T4d-fix4b P1-5：控制面路径判定唯一来源（approval / context 共用）。"""
    if not isinstance(path, str) or not path:
        return False
    if path == "gate-policy.json" or path in CONTROL_EXTRA:
        return True
    if "/" not in path and path.endswith(".py"):
        return True
    return any(path.startswith(d.rstrip("/") + "/") for d in CONTROL_DIRS)


def build_context(repo_root, *, mode, head=None, base=None, event=None, event_path=None,
                  ci_trusted=None, subject_root=None, policy_path=DEFAULT_POLICY,
                  gate_dir=DEFAULT_GATE_DIR):
    ctx = GateContext()
    ctx.repo_root = os.path.abspath(repo_root)
    ctx.subject_root = os.path.abspath(subject_root) if subject_root else None
    ctx.mode = mode
    ctx.policy_path = policy_path
    ctx.gate_dir = gate_dir.rstrip("/")

    event = _event_from_path(ctx, event, event_path)
    if ctx.error_rc:
        return ctx

    rel_policy = None
    rel_hp = None
    if mode == "release":
        # T4d P1-4 + T12-4c：先用 target policy 的 allowed_signing_keys 验签求锚（bootstrap），再切锚 policy 终判
        hp = rel_hp = _peek_policy_raw(ctx.repo_root, head or "HEAD", policy_path)
        pre = anchor_mod.resolve_anchor(ctx.repo_root, mode=mode, event=event, head=head,
                                        ci_trusted=ci_trusted, policy_raw=hp)
        if pre.rc == 0 and pre.sha:
            apol = _peek_policy_raw(ctx.repo_root, pre.sha, policy_path)
            rel_policy = apol if apol else hp
    d = anchor_mod.resolve_anchor(ctx.repo_root, mode=mode, event=event, base=base,
                                  head=head, ci_trusted=ci_trusted, policy_raw=rel_policy or rel_hp)
    ctx.local_only = bool(d.local_only)
    if d.rc != 0:
        ctx.errors.append("%s: %s" % (d.reason, d.detail))
        ctx.error_rc = d.rc
        return ctx
    ctx.anchor_sha = d.sha
    ctx.anchor_source = d.source
    ctx.target_sha = anchor_mod.rev_parse(ctx.repo_root, head or "HEAD")
    ctx.base_tree_oid = anchor_mod.tree_oid(ctx.repo_root, ctx.anchor_sha)

    # ---- 从锚快照读 control / policy / schema（不看工作区）----
    policy_path = _resolve_policy_path_at(ctx.repo_root, ctx.anchor_sha, policy_path)
    ctx.policy_path = policy_path
    base_files = anchor_mod.list_tree(ctx.repo_root, ctx.anchor_sha, ctx.gate_dir)
    ctx.base_control_files = base_files
    ctx.base_control_plane_digest = _plane_digest(ctx.repo_root, ctx.anchor_sha, ctx.gate_dir, policy_path)
    ctx.control_tree_digest = _tree_digest(base_files)

    unsafe_b = _unsafe_entries(base_files)
    if unsafe_b:
        ctx.errors.append("CONTROL_UNSAFE_ENTRY(base): " + ",".join(unsafe_b[:5]))
        ctx.error_rc = 2
        return ctx
    policy_blob, pol = _load_base_policy(ctx, policy_path)
    if pol is None:
        return ctx
    ctx.base_policy = pol
    ctx.policy_digest = pol.policy_digest
    ctx.schema_digest = pol.schema_digest

    if not _protected_ref_check(ctx, event, pol):
        return ctx
    _candidate_plane(ctx, policy_path, policy_blob)
    return ctx


def _email_ok(ident, email):
    if not (isinstance(email, str) and email.strip()):
        return False
    e = email.strip().lower()
    if e in [x.strip().lower() for x in ident.get("allowed_emails", [])]:
        return True
    if "@" in e and e.split("@")[-1].strip() in [x.strip().lower() for x in ident.get("allowed_email_domains", [])]:
        return True
    return False


def _date_of(today):
    import datetime
    if today is None:
        return datetime.date.today()
    if isinstance(today, str):
        try:
            return datetime.datetime.strptime(today, "%Y-%m-%d").date()
        except ValueError:
            return None
    return today


def _sha_exception_ok(ident, sha, today):
    if not (isinstance(sha, str) and sha):
        return False
    import datetime
    td = _date_of(today)
    if td is None:
        return False
    for ex in (ident.get("allowed_sha_exceptions") or []):
        if not isinstance(ex, dict) or ex.get("sha") != sha:
            continue
        exp = ex.get("expires")
        if not isinstance(exp, str):
            continue
        try:
            ed = datetime.datetime.strptime(exp, "%Y-%m-%d").date()
        except ValueError:
            continue  # reason: 格式坏 → 视为无效
        if td <= ed:
            return True
    return False


def identity_allowed(ctx, email=None, *, bot_ident=None, sha=None, today=None):
    """只按锚快照的 base policy 判（default deny；无 base_policy → False）。

    消费全部 identity 字段：allowed_emails（大小写不敏感精确）/ allowed_email_domains（精确域匹配）/
    allowed_bot_idents（精确等值）/ allowed_sha_exceptions（sha 精确 + expires 未过期才有效）。
    威胁模型边界：email/bot_ident 是自报身份，只做 leak-prevention，不宣称防冒名（见 T4a_report）。
    """
    if ctx.base_policy is None:
        return False
    ident = ctx.base_policy.raw.get("identity") or {}
    if _email_ok(ident, email):
        return True
    if isinstance(bot_ident, str) and bot_ident and bot_ident in (ident.get("allowed_bot_idents") or []):
        return True
    return _sha_exception_ok(ident, sha, today)


def evaluate(ctx):
    """T2 级判定：错误→UNVERIFIED/ERROR；local-audit→unverified（永不算发布 PASS）；control-plane 改动→UNVERIFIED；否则 PASS。
    UNVERIFIED 的 rc 由 policy.verdicts.unverified_exit_code 决定（默认 2；AUD-04 消费该字段）。"""
    unv = 2
    try:
        v = ((ctx.base_policy.raw.get("verdicts") or {}).get("unverified_exit_code")) if ctx.base_policy else None
        if isinstance(v, int) and not isinstance(v, bool):
            unv = v
    except Exception:  # noqa: BLE001 - 读不到就用默认 2  # reason: 防御性捕获（读/解析/子进程/外部调用失败转 error/UNVERIFIED，不崩）
        unv = 2
    if ctx.error_rc != 0:
        status = ERROR if ctx.error_rc == 3 else UNVERIFIED
        return {"status": status, "rc": 3 if ctx.error_rc == 3 else unv, "reasons": list(ctx.errors)}
    if ctx.local_only:
        return {"status": "local-only", "rc": unv,
                "reasons": ["local-only: audit result only; not a release verdict (pr/push/release required)"]}
    if ctx.control_diff:
        return {"status": UNVERIFIED, "rc": unv,
                "reasons": ["control-plane-change: candidate modifies gate-policy.json or tools/gate/**"
                            " (not effective for this run; approval flow is T2-fix)"]}
    return {"status": PASS, "rc": 0, "reasons": ["ok"]}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python3 -m tools.gate.context")
    ap.add_argument("--repo", default=".")
    ap.add_argument("--mode", required=True,
                    choices=["local-audit", "pr", "push-main", "release"])
    ap.add_argument("--base", default=None, help="explicit base sha (local-audit only)")
    ap.add_argument("--event", default=None, help="event payload json path (pr/push-main)")
    ap.add_argument("--ci-trusted", action="store_true", help="(tests/fixtures) treat event as CI-trusted")
    ap.add_argument("--policy", default=DEFAULT_POLICY)
    ap.add_argument("--gate-dir", default=DEFAULT_GATE_DIR)
    args = ap.parse_args(argv)

    ctx = build_context(args.repo, mode=args.mode, base=args.base,
                        event_path=args.event,
                        ci_trusted=True if args.ci_trusted else None,
                        policy_path=args.policy, gate_dir=args.gate_dir)
    ev = evaluate(ctx)
    out = ctx.to_dict()
    out["status"] = ev["status"]
    out["rc"] = ev["rc"]
    out["reasons"] = ev["reasons"]
    out["anchor_ok"] = bool(ctx.anchor_sha and ctx.error_rc == 0)
    print(json.dumps(out, ensure_ascii=False, indent=1))
    return ev["rc"]


if __name__ == "__main__":
    sys.exit(main())
