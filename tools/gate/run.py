"""run.py — shadow runner（T4b4c 硬化：子进程隔离/超时/严格校验/锚策略/profile）。

用法（repo 根目录）：
  python3 -m tools.gate.run --repo . --mode shadow [--shadow] [--profile gate-policy.json]
  python3 -m tools.gate.run --repo . --mode local-audit --base <sha>
  python3 -m tools.gate.run --repo . --mode pr --event <event.json> --ci-trusted

T4b4c 硬化点（delta 审计 N1–N4/N8）：
  - 每个检查器在**子进程**执行（cwd=目标树，结果写独立 JSON 文件；stdout/stderr 噪声不污染 runner JSON）
  - 子进程有超时（env GATE_CHECK_TIMEOUT 秒，默认 30）；超时/无结果/BaseException(含 sys.exit(0)) → item error rc=3
  - 严格 status↔rc：rc 必须 int 且非 bool；须与 rc_for(status) 一致（unverified 另允许 policy.verdicts.unverified_exit_code）
  - profile/--profile 真正被检查器消费：runner 通过 GATE_POLICY_OVERRIDE 注入被评估的 policy（PR/push = 锚策略快照）
  - --repo 跨树（!= 运行本 runner 的包根）→ fail-closed 拒绝
  - counts 含 skip，statuses 合计 == items 数；not_executed 单独计数
"""
import argparse
import json
import os
import signal
import subprocess
import sys
import tempfile
import time

from . import anchor as anchor_mod
from . import context as context_mod
from . import manifest as manifest_mod
from . import meta as meta_mod
from . import policy as policy_mod
from . import registry as registry_mod
from . import selfcheck
from . import timeouts as timeouts_mod
from .verdict import FAIL, UNVERIFIED, ERROR, aggregate, rc_for, worst_status, exit_code_for

ALLOWED = ("pass", "fail", "unverified", "error", "skip")
CTX_MODES = ("pr", "push-main", "local-audit", "release", "shadow")
PKG_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


# T7c1：-P（safe path）仅 3.11+；3.10 用 -I（isolated，同样不把 cwd 放 sys.path）
_PY_SAFE_FLAGS = ["-I", "-P"] if sys.version_info >= (3, 11) else ["-I"]


def _timeout_s():
    """T13 B1：默认外层超时来自 timeouts.py 单源（不再散落硬编码 30/120/900）。"""
    return timeouts_mod.default_check_timeout_s()


def _digests(repo_root, prof_path):
    out = {"manifest_sha256": None, "policy_digest": None, "control_tree_digest": None,
           "worktree_policy_digest": None, "anchor_policy_digest": None, "errors": []}
    try:
        lock = json.load(open(os.path.join(repo_root, manifest_mod.LOCK), encoding="utf-8"))
        out["manifest_sha256"] = lock.get("manifest_sha256")
    except Exception as e:  # noqa: BLE001  # reason: 防御性捕获（读/解析/子进程/外部调用失败转 error/UNVERIFIED，不崩）
        out["errors"].append("manifest lock: %r" % (e,))
    try:
        pol, rc, _e = policy_mod.load_status(prof_path)
        if rc == 0 and pol is not None:
            out["policy_digest"] = pol.policy_digest
            out["worktree_policy_digest"] = pol.policy_digest
        else:
            out["errors"].append("policy load rc=%r" % (rc,))
    except Exception as e:  # noqa: BLE001  # reason: 防御性捕获（读/解析/子进程/外部调用失败转 error/UNVERIFIED，不崩）
        out["errors"].append("policy: %r" % (e,))
    try:
        out["control_tree_digest"] = selfcheck.tree_digest(os.path.join(repo_root, "tools", "gate"))
    except Exception as e:  # noqa: BLE001  # reason: 防御性捕获（读/解析/子进程/外部调用失败转 error/UNVERIFIED，不崩）
        out["errors"].append("control_tree_digest: %r" % (e,))
    return out


def _run_check(repo_root, modname, policy_override, timeout_s, subject=None, head=None):
    """子进程执行单个检查器；返回 dict（status/rc/detail/fields）或 error 结果。"""
    fd, out_path = tempfile.mkstemp(prefix="gate_chk_", suffix=".json")
    os.close(fd)
    os.unlink(out_path)
    # T4d P2-2：子进程最小 env 白名单（不继承代理/token/随机变量）；逐 key 字面读（静态 env 扫描可见）
    env = {"PATH": os.environ.get("PATH") or os.defpath, "PYTHONDONTWRITEBYTECODE": "1"}
    # R12-P1-10：不继承 HOME（trustroot_gate 禁区；子检查应使用显式路径/TMPDIR，不依赖宿主根）
    _t = os.environ.get("TMPDIR")
    if _t:
        env["TMPDIR"] = _t
    env["GATE_NAME_ALIAS_KEY"] = os.environ.get("GATE_NAME_ALIAS_KEY", "")
    _subj = os.environ.get("GATE_SUBJECT") if subject else subject   # T5c1：显式 --subject → 只读数据面目录
    if subject:
        env["GATE_SUBJECT"] = os.path.abspath(subject)   # 仅传给 check 子进程（仍是最小 env，不含 token/代理）
    if subject and head:
        env["GATE_SUBJECT_HEAD"] = str(head)   # T8-fix1 F03：候选 head（数据，sha 字符串）
    wrap = ("import os,sys; sys.path.append(os.path.abspath(sys.argv[1])); "
            "from tools.gate._check_exec import main; raise SystemExit(main(sys.argv[2:]))")
    cmd = [sys.executable] + _PY_SAFE_FLAGS + ["-B", "-c", wrap, repo_root, modname, repo_root, out_path,
           policy_override or ""]
    try:
        proc = None
        try:
            # T13 B1：独立会话跑 checker；超时 killpg 回收 checker 及其探针/子进程（不留孤儿）
            proc = subprocess.Popen(cmd, cwd=repo_root, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    text=True, env=env, start_new_session=True)
            try:
                proc.communicate(timeout=timeout_s)
                ret = proc.returncode
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                except (ProcessLookupError, PermissionError, OSError):
                    try:
                        proc.kill()
                    except OSError:
                        pass
                try:
                    proc.communicate(timeout=10)
                except Exception:  # noqa: BLE001  # reason: 回收兜底，不掩盖 timeout 结果
                    pass
                return {"status": ERROR, "rc": 3, "detail": "checker timeout after %ss" % timeout_s}
        except OSError as e:  # noqa: BLE001
            return {"status": ERROR, "rc": 3, "detail": "checker spawn error: %r" % (e,)}
        try:
            data = json.load(open(out_path, encoding="utf-8"))
        except Exception:  # noqa: BLE001  # reason: 防御性捕获（读/解析/子进程/外部调用失败转 error/UNVERIFIED，不崩）
            return {"status": ERROR, "rc": 3,
                    "detail": "checker exited rc=%d without result (e.g. sys.exit/import error)" % ret}
        return data if isinstance(data, dict) else {"status": ERROR, "rc": 3, "detail": "checker result non-dict"}
    finally:
        try:
            if os.path.exists(out_path):
                os.unlink(out_path)
        except OSError:
            pass


def _validate(r, unver_rc):
    """N3：status/rc 严格校验 → (status, rc, detail) 或 error。"""
    if not isinstance(r, dict):
        return ERROR, 3, "checker result non-dict"
    st = r.get("status")
    if st not in ALLOWED:
        return ERROR, 3, "invalid status: %r" % (st,)
    rc = r.get("rc")
    if not isinstance(rc, int) or isinstance(rc, bool):
        return ERROR, 3, "rc must be int (not bool): %r" % (rc,)
    allowed = {rc_for(st)}
    if st == UNVERIFIED and isinstance(unver_rc, int) and not isinstance(unver_rc, bool):
        allowed.add(unver_rc)
    if rc not in allowed:
        return ERROR, 3, "status/rc inconsistent: status=%r rc=%r allowed=%r" % (st, rc, sorted(allowed))
    return st, rc, str(r.get("detail", ""))[:300]


def _write_json_tmp(raw):
    fd, p = tempfile.mkstemp(prefix="gate_pol_", suffix=".json")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(raw, f, ensure_ascii=True)
    return p


def _unver_code(pol_raw):
    v = ((pol_raw or {}).get("verdicts") or {}).get("unverified_exit_code")
    return v if isinstance(v, int) and not isinstance(v, bool) else None


def _context_detail(result, ev, ctx, mode, event):
    """context item detail；control_diff 的 PR 附 A11 审批判定（结果写 result["approval"]）。"""
    detail = "; ".join(ev.get("reasons") or [])
    if mode == "pr" and ctx.control_diff:
        from . import approval as approval_mod
        raw = ctx.base_policy.raw if ctx.base_policy else {}
        tok = os.environ.get("GATE_GH_TOKEN")
        info = approval_mod.decide_control_change(ctx.repo_root, ctx.anchor_sha, ctx.target_sha, event, raw,
                                                  token=tok)
        result["approval"] = info
        tag = "approved:%s(not_independent=%s)" % (info.get("source"), info.get("not_independent"))
        if info.get("status") != "approved":
            tag = "unapproved:" + ";".join(info.get("reasons") or [])[:160]
        detail = (detail + "; control-plane-change " + tag)[:300]
    return detail


def _shadow_context_meta(repo_root, base, event, ci_trusted, head):
    """R12-P1-08：--mode shadow 也产出 context 元数据（本地 report-only，不建立外锚覆盖）。

    - 显式 --base 或 CI-trusted pr/push event 能解析出与 target 不同的可信锚时如实记录；
    - 否则记录本地 HEAD 自锚（anchor_ok=false, local_only=true），不冒充外锚。
    """
    target = anchor_mod.rev_parse(repo_root, head or "HEAD")
    anchor_sha, source, anchor_ok = target, "local:shadow-head", False
    if isinstance(base, str) and anchor_mod.commit_exists(repo_root, base) and base != target:
        anchor_sha, source, anchor_ok = base, "local-arg", True
    elif isinstance(event, dict) and (event.get("pull_request") or event.get("before")):
        emode = "pr" if isinstance(event.get("pull_request"), dict) else "push-main"
        d = anchor_mod.resolve_anchor(repo_root, mode=emode, event=event,
                                      head=head or _event_head(event), ci_trusted=ci_trusted)
        if d.rc == 0 and d.sha and d.sha != target:
            anchor_sha, source, anchor_ok = d.sha, "event:" + emode, True
    return {"anchor_sha": anchor_sha, "anchor_source": source, "target_sha": target,
            "control_diff": False, "local_only": True, "anchor_ok": anchor_ok}


def _setup_context(result, repo_root, profile, mode, base, event, ci_trusted, prof_path, head=None):
    """建立 context：pr/push-main/release/local-audit 追加 context item；shadow 写本地 context 元数据。

    返回 (policy_override, unver_rc, ctx)。shadow 不追加 item、不切锚 policy，保持 T5c2 等既有
    meta 分类计数与 shadow report-only 语义；但产物 context 非空（R12-P1-08）。
    """
    policy_override, unver_rc, ctx = prof_path, None, None
    if mode == "shadow":
        result["context"] = _shadow_context_meta(repo_root, base, event, ci_trusted, head)
        return policy_override, unver_rc, ctx
    ctx = context_mod.build_context(repo_root, mode=mode, base=base, event=event, head=head,
                                    ci_trusted=ci_trusted, policy_path=profile)
    ev = context_mod.evaluate(ctx)
    status = UNVERIFIED if ev["status"] == "local-only" else ev["status"]
    result["context"] = {"anchor_sha": ctx.anchor_sha, "anchor_source": ctx.anchor_source,
                         "target_sha": ctx.target_sha, "control_diff": ctx.control_diff,
                         "local_only": ctx.local_only,
                         "anchor_ok": bool(ctx.anchor_sha and ctx.error_rc == 0)}
    result["items"].append({"id": "context", "kind": "context", "status": status, "rc": ev["rc"],
                            "detail": _context_detail(result, ev, ctx, mode, event)})
    result["digests"]["anchor_policy_digest"] = ctx.policy_digest
    if ctx.base_policy is not None:
        policy_override = _write_json_tmp(ctx.base_policy.raw)
        unver_rc = _unver_code(ctx.base_policy.raw)
    return policy_override, unver_rc, ctx


def _run_manifest_check(result, repo_root):
    mchk = manifest_mod.check(repo_root)
    if mchk.get("ok"):
        return True
    result["errors"] = mchk.get("errors", [])
    result["items"].append({"id": "manifest", "kind": "meta", "status": FAIL, "rc": 1,
                            "detail": "; ".join(result["errors"])[:300]})
    return False



def _build_meta_ctx(repo_root, subject, pol_path, external_results, head):
    if not head:
        try:
            head = subprocess.run(["git", "-C", os.path.abspath(repo_root), "rev-parse", "HEAD"],
                                  capture_output=True, text=True, timeout=30).stdout.strip() or None
        except (OSError, subprocess.SubprocessError):  # noqa: BLE001  # reason: 无 git → head None → external 全 UNVERIFIED
            head = None
    ext_map, ext_err = meta_mod.load_external(external_results, head)
    ctx = {"repo_root": repo_root, "subject": subject, "head": head, "policy_raw": None, "policy_rc": 2,
           "external": ext_map, "ext_err": ext_err}
    try:
        pr = None
        if os.path.basename(pol_path) == "gate-policy.json":
            try:
                from . import profile as _pm
                pr = _pm.load_merged_policy(os.path.dirname(os.path.abspath(pol_path)))
            except Exception:  # noqa: BLE001  # reason: overlay 坏 → 回落 raw（下面 schema 项会判 fail/unverified）
                pr = None
        if pr is None:
            pr = json.load(open(pol_path, encoding="utf-8"))
    except (OSError, ValueError):  # noqa: BLE001  # reason: policy 不可读 → policy 项 UNVERIFIED，不崩
        return ctx
    if isinstance(pr, dict):
        ctx["policy_raw"], ctx["policy_rc"] = pr, 0
    return ctx


def _judge_for(ctxd, repo_root, subject):
    """惰性物化 judge view（一次）；失败返回 (None, reason)。"""
    if ctxd.get("judge") is not None:
        return ctxd["judge"], None
    if ctxd.get("judge_err"):
        return None, ctxd["judge_err"]
    if not subject:
        ctxd["judge_err"] = "subject missing (--subject required for judge-view meta items)"
        return None, ctxd["judge_err"]
    from tools.gate import subject as subject_mod
    from tools.gate.checks import data_subject as ds_mod
    try:
        ctxd["judge"] = subject_mod.materialize(os.path.abspath(repo_root), os.path.abspath(subject),
                                               head_sha=ctxd.get("head"))   # T8-fix1 F03：候选 head
    except subject_mod.SubjectError as e:  # noqa: BLE001  # reason: 原因码原样回传 UNVERIFIED
        ctxd["judge_err"] = "subject rejected: %s" % e.reason
        return None, ctxd["judge_err"]
    return ctxd["judge"], None


def _run_meta_item(result, iid, kind, ctxd):
    """T5c2：runner 11（policy 9 + make:quality/ledger）/ external 9 / na 3。返回 True=已处理。"""
    ctxd = ctxd or {}
    cls = meta_mod.classify(iid, kind)
    if cls == "na":
        result["items"].append({"id": iid, "kind": kind, "status": "na", "rc": 2,
                                "detail": "n/a: declared meta not applicable (excluded from ALLOWED/counts)"})
        return True   # T5c2：na 不算 not_executed（不进 ALLOWED/counts）
    if cls == "external":
        result["items"].append(_meta_external_item(ctxd, iid, kind))
        return True
    if iid.startswith("policy:"):
        st, rc, det = meta_mod.eval_policy_item(iid, ctxd.get("policy_raw"), ctxd.get("policy_rc"))
        result["items"].append({"id": iid, "kind": kind, "status": st, "rc": rc, "detail": det})
        return True
    result["items"].append(_meta_make_item(ctxd, iid, kind))
    return True


def _meta_external_item(ctxd, iid, kind):
    err = ctxd.get("ext_err")
    if err:
        return {"id": iid, "kind": kind, "status": UNVERIFIED, "rc": 2,
                "detail": "external result unusable: %s" % err}
    ctxname = meta_mod.context_for(iid, ctxd.get("policy_raw"))
    got = (ctxd.get("external") or {}).get(ctxname)
    if not got:
        return {"id": iid, "kind": kind, "status": UNVERIFIED, "rc": 2,
                "detail": "external context %r missing (not impersonated locally)" % ctxname}
    st, raw_st = got   # T5c5：变量名避开 SEED_NAMES(raw) 以减少误判面
    rc = {"pass": 0, "fail": 1}.get(st, 2)
    return {"id": iid, "kind": kind, "status": st, "rc": rc,
            "detail": "external context %r status=%r (from --external-results)" % (ctxname, raw_st)}


def _meta_make_item(ctxd, iid, kind):
    from tools.gate.checks import data_subject as ds_mod
    judge, jerr = _judge_for(ctxd, ctxd.get("repo_root") or ".", ctxd.get("subject"))
    if judge is None:
        return {"id": iid, "kind": kind, "status": UNVERIFIED, "rc": 2, "detail": jerr}
    croot = os.path.abspath(ctxd.get("repo_root") or ".")
    args = {"make:quality": ["--root", judge, "--quiet", "--assert-debt",
                             "--baseline", os.path.join(judge, "tools", "quality_baseline.json"),
                             "--thresholds", os.path.join(judge, "tools", "quality_thresholds.json")],
            "make:ledger": ["--doc", os.path.join(judge, "docs", "REVIEW_LEDGER.md")]}
    mods = {"make:quality": "tools.quality_checks", "make:ledger": "tools.check_ledger"}
    if iid not in args:
        return {"id": iid, "kind": kind, "status": UNVERIFIED, "rc": 2,
                "detail": "runner meta item not wired yet: %s" % iid}
    rc, tail = ds_mod._probe(croot, mods[iid], args[iid])
    st = "pass" if rc == 0 else ("fail" if rc == 1 else UNVERIFIED)
    return {"id": iid, "kind": kind, "status": st,
            "rc": 0 if rc == 0 else (1 if rc == 1 else 2), "detail": "judge view: %s" % tail}


def _run_one_item(result, it, repo_root, by_id, policy_override, unver_rc, tmo, subject=None, meta_ctx=None):
    """执行 manifest 单项；返回 False = not executed（非 check 类），True = 已处理。"""
    iid, kind = it.get("id"), it.get("kind")
    if kind != "check":
        return _run_meta_item(result, iid, kind, meta_ctx)
    cid = iid[len("check:"):]
    modname = by_id.get(cid)
    if not modname:
        result["items"].append({"id": iid, "kind": "check", "status": FAIL, "rc": 1,
                                "detail": "runner missing: no registry check for %r" % cid})
        return True
    eff_tmo = timeouts_mod.effective_timeout_s(cid, tmo)   # T13 B1：按 checker 预算推导（override 优先）
    r = _run_check(repo_root, modname, policy_override, eff_tmo, subject=subject,
                   head=(meta_ctx or {}).get("head"))
    st, rc, detail = _validate(r, unver_rc)
    fields = r.get("fields") if isinstance(r, dict) and isinstance(r.get("fields"), list) else []
    if it.get("blocking") is False:
        result["items"].append({"id": iid, "kind": "check", "status": "advisory", "rc": 0,
                                "detail": "advisory lint (non-blocking, T4d-fix4b): " + str(detail)[:240],
                                "advisory_status": st, "fields": fields[:20]})
        return True
    result["items"].append({"id": iid, "kind": "check", "status": st, "rc": rc, "detail": detail,
                            "fields": fields[:20]})
    return True


def _unlink_quiet(path):
    try:
        os.unlink(path)
    except OSError:
        pass


def _execute_core(repo_root, profile, mode, base, event, ci_trusted, shadow, result, head=None, subject=None, external_results=None, timeout_override=None):
    prof_path = profile if os.path.isabs(profile) else os.path.join(repo_root, profile)
    result["profile"] = profile
    dg = _digests(repo_root, prof_path)
    result["digests_errors"] = dg.pop("errors", [])
    result["digests"] = dg

    pol_w, prc, _perr = policy_mod.load_status(prof_path)
    unver_rc = _unver_code(pol_w.raw) if (pol_w is not None and prc == 0) else None
    policy_override, ctx_unver, ctx = _setup_context(result, repo_root, profile, mode, base, event,
                                                     ci_trusted, prof_path, head=head)
    if ctx_unver is not None:
        unver_rc = ctx_unver

    if not _run_manifest_check(result, repo_root):
        return result
    mobj = json.load(open(os.path.join(repo_root, manifest_mod.MANIFEST), encoding="utf-8"))
    disc = registry_mod.discover()
    by_id = {e["contract"]["id"]: e["module"] for e in disc["checks"]}
    tmo = timeout_override   # T13 B1：None=按各 checker 预算推导；显式覆盖已契约校验
    meta_ctx = _build_meta_ctx(repo_root, subject, policy_override or prof_path,
                              external_results, head or (result.get("context") or {}).get("target_sha"))
    n_not_exec = 0
    for it in mobj.get("items", []):
        if not _run_one_item(result, it, repo_root, by_id, policy_override, unver_rc, tmo, subject=subject, meta_ctx=meta_ctx):
            n_not_exec += 1
    if ctx is not None and policy_override != prof_path:
        _unlink_quiet(policy_override)
    executed_ids = sorted(x["id"][len("check:"):] for x in result["items"] if x.get("kind") == "check")
    reg_ids = sorted(by_id)
    if executed_ids != reg_ids:
        result["items"].append({"id": "registry.closure", "kind": "meta", "status": FAIL, "rc": 1,
                                "detail": "runner executed checks %r != registry %r" % (executed_ids, reg_ids)})
    result["not_executed"] = n_not_exec
    return result


def _status_line_keep(ln):
    """T4d-fix5 P2-2：只过滤 __pycache__/*.pyc 与被 ignore 的 .log（tracked .log 修改必须 dirty）。"""
    if "__pycache__" in ln or ln.rstrip().endswith(".pyc"):
        return False
    return not (ln.startswith("!! ") and ln.rstrip().endswith(".log"))


def _dirty_meta(repo_root):
    """T4d P1-7：→ (dirty: bool|None, reasons)。None=无法判定（调用方 fail-closed）。
    检测：git status --porcelain（忽略 __pycache__/*.pyc）+ `git ls-files -v` 的 assume-unchanged/skip-worktree 标记。"""
    try:
        r = subprocess.run(["git", "-C", repo_root, "status", "--porcelain", "--ignored"], capture_output=True,
                           text=True, timeout=30)
    except Exception:  # noqa: BLE001  # reason: git 不可用 → 无法判定（返回 None → fail-closed）
        return None, ["git-status-exception"]
    if r.returncode != 0:
        return None, ["git-status-rc=%d" % r.returncode]
    keep = [ln for ln in r.stdout.splitlines() if ln.strip() and _status_line_keep(ln)]
    reasons = ["status: %d changed files" % len(keep)] if keep else []
    ign = [ln for ln in keep if ln.startswith("!! ")]
    if ign:
        reasons.append("ignored-files: %d (%s)" % (len(ign), ign[0][3:60]))
    try:
        v = subprocess.run(["git", "-C", repo_root, "ls-files", "-v"], capture_output=True, text=True, timeout=30)
    except Exception:  # noqa: BLE001  # reason: git 不可用 → 无法判定 → fail-closed
        return None, ["ls-files-exception"]
    if v.returncode != 0:
        return None, ["ls-files-rc=%d" % v.returncode]
    special = [ln for ln in v.stdout.splitlines() if ln[:1] == "S" or (ln[:1].isalpha() and ln[:1].islower())]
    if special:
        reasons.append("special-index-flags (assume-unchanged/skip-worktree): %d" % len(special))
    return bool(reasons), reasons


def _dirty_gate(result, repo_root, mode, allow_dirty):
    """默认 dirty/未知 fail-closed（PR/push/release/local-audit）；--allow-dirty 仅 local-audit。返回 True=继续。"""
    dirty, reasons = _dirty_meta(repo_root)
    result["dirty"] = dirty
    if dirty is None:
        if mode == "shadow":
            result["shadow_dirty_unknown"] = True
            return True
        result["items"].append({"id": "worktree", "kind": "meta", "status": UNVERIFIED, "rc": 2,
                                "detail": "dirty status unknown (fail-closed): " + "; ".join(reasons)})
        return False
    if not dirty:
        return True
    if mode == "shadow":
        result["shadow_dirty"] = True  # shadow 是开发模式：显式标记 dirty，不拦
        return True
    if not allow_dirty:
        result["items"].append({"id": "worktree", "kind": "meta", "status": UNVERIFIED, "rc": 2,
                                "detail": "dirty worktree (fail-closed): " + "; ".join(reasons)})
        return False
    if mode != "local-audit":
        result["errors"].append("--allow-dirty is only valid for local-audit (mode=%s)" % mode)
        result["items"].append({"id": "worktree", "kind": "meta", "status": UNVERIFIED, "rc": 2,
                                "detail": "--allow-dirty rejected for mode %s" % mode})
        return False
    result["dirty_allowed_local"] = True
    return True


def _event_head(event):
    if not isinstance(event, dict):
        return None
    pr = event.get("pull_request") or {}
    return ((pr.get("head") or {}).get("sha") if isinstance(pr, dict) else None) or event.get("after")


def _head_gate(result, mode, head, event, subject=None):
    """T5c6：PR/push 缺 --head 且 event 无 head → 拒绝（UNVERIFIED rc2，不 fallback repo HEAD）；shadow/local 标记 fallback。
    T8-fix3 F11/A-N-1：给了 --subject 但 head 缺失（--head/event 都无）→ 任何模式都拒绝（含 shadow），
    不得回落 control HEAD 造成 judge=base（候选纯新增文件逃逸）。True=已拒绝。"""
    h = head or _event_head(event)
    if subject and not h:
        result["errors"].append("SUBJECT_WITHOUT_HEAD: --subject given without --head/event head; refuse judge=control-HEAD fallback")
        result["items"].append({"id": "context", "kind": "context", "status": "unverified", "rc": 2,
                                "detail": "subject provided but no explicit head (--head/event head); fail-closed (no repo-HEAD judge fallback)"})
        result["rc"] = 2
        return True
    if mode in ("pr", "push") and not h:
        result["errors"].append("head required for mode %s (--head or event head; no repo-HEAD fallback)" % mode)
        result["items"].append({"id": "context", "kind": "context", "status": "unverified", "rc": 2,
                                "detail": "head required for mode %s (--head or event head)" % mode})
        result["rc"] = 2
        return True
    if h:
        result["head_source"] = "explicit" if head else "event"
    elif mode in ("shadow", "local-audit"):
        result["head_source"] = "repo-fallback(local-only)"
    return False


def execute(repo_root=".", profile="gate-policy.json", mode="shadow", base=None, event=None,
            ci_trusted=None, shadow=None, head=None, allow_dirty=False, subject=None, external_results=None):
    """shadow 旗标（R12-P1-08）：mode=shadow 恒 True；锚定上下文模式 pr/push-main 可通过 --shadow 置 True。

    mode 表示锚/上下文模式（pr/push-main/release/local-audit/shadow），shadow 表示 report-only 产物标记。
    workflow 的 shadow-only 实跑用 `--mode pr|push-main --shadow`，因而产物同时满足 shadow=true 与
    非空 anchor/context（anchor_ok=true）。`--mode shadow` 是本地开发模式：仍建立本地 context 元数据
    （有可信 event/base 时记录真实锚，否则 HEAD 自锚且 anchor_ok=false/local_only=true），不切锚 policy。
    """
    repo_root = os.path.abspath(repo_root)
    mode_shadow = (mode == "shadow")
    shadow_val = True if mode_shadow else (bool(shadow) if shadow is not None else False)
    result = {"schema": "gate-result-1", "mode": mode, "shadow": shadow_val,
              "repo": ".", "digests": {}, "digests_errors": [], "context": None,
              "items": [], "errors": [], "rc": 2}
    # N8：跨树执行 fail-closed（检查器/manifest 必须来自被评估树本身）
    if os.path.realpath(PKG_ROOT) != os.path.realpath(repo_root):
        result["errors"] = ["cross-tree --repo rejected (fail-closed): runner package root %s != repo %s"
                            % (PKG_ROOT, repo_root)]
        result["items"].append({"id": "cross-tree", "kind": "meta", "status": ERROR, "rc": 3,
                                "detail": result["errors"][0]})
        result["counts"] = {"pass": 0, "fail": 0, "unverified": 0, "error": 1, "skip": 0}
        result["rc"] = 2   # T13 B1：对外顶层统一 0/1/2（内部 item 仍 error/rc3 调试）
        return result
    _ov, _ov_err = timeouts_mod.resolve_override(os.environ.get("GATE_CHECK_TIMEOUT"))
    if _ov_err:
        result["errors"] = [_ov_err]
        result["items"].append({"id": "timeout-config", "kind": "meta", "status": UNVERIFIED,
                                "rc": 2, "detail": _ov_err})
        result["counts"] = {"pass": 0, "fail": 0, "unverified": 1, "error": 0, "skip": 0, "advisory": 0}
        result["not_executed"] = 0
        result["rc"] = 2
        return result
    if _head_gate(result, mode, head, event, subject=subject):
        return result
    try:
        if _dirty_gate(result, repo_root, mode, allow_dirty):
            result = _execute_core(repo_root, profile, mode, base, event, ci_trusted, shadow, result, head=head, subject=subject, external_results=external_results, timeout_override=_ov)
    except Exception as e:  # noqa: BLE001  # reason: 防御性捕获（读/解析/子进程/外部调用失败转 error/UNVERIFIED，不崩）
        result["errors"] = result.get("errors", []) + ["runner crashed: %r" % (e,)]
        result["items"].append({"id": "runner", "kind": "meta", "status": ERROR, "rc": 3, "detail": repr(e)[:200]})
    counts = {"pass": 0, "fail": 0, "unverified": 0, "error": 0, "skip": 0, "advisory": 0}
    for x in result.get("items", []):
        if x.get("status") in counts:
            counts[x["status"]] += 1
    result["counts"] = counts
    statuses = [x["status"] for x in result["items"] if x.get("status") in ALLOWED]
    worst = worst_status(statuses) if statuses else UNVERIFIED
    pol_raw = None
    try:
        prof_path = profile if os.path.isabs(profile) else os.path.join(repo_root, profile)
        _p, _prc, _pe = policy_mod.load_status(prof_path)
        pol_raw = _p.raw if (_p is not None and _prc == 0) else None
    except Exception:  # noqa: BLE001  # reason: 防御性捕获（读/解析/子进程/外部调用失败转 error/UNVERIFIED，不崩）
        pol_raw = None
    result["not_executed"] = result.get("not_executed", 0)
    if worst == ERROR:
        # T13 B1：checker timeout / checker error 折成顶层 UNVERIFIED rc=2，带结构化 reason（保留 timeout 字样）
        err_txt = "; ".join("%s:%s" % (x.get("id"), x.get("detail", "")) for x in result.get("items", [])
                            if x.get("status") == ERROR)[:400]
        result["errors"].append("checker-error folded to UNVERIFIED rc=2: " + err_txt)
    result["rc"] = exit_code_for(worst, pol_raw)
    _fix_meta_rc(result, pol_raw)
    return result


def _fix_meta_rc(result, pol_raw):
    """T4d-fix4b P2-2：meta 项 UNVERIFIED 的 rc 用 policy.unverified_exit_code（不再硬编码 2）。"""
    for x in result.get("items", []):
        if x.get("kind") == "meta" and x.get("status") == UNVERIFIED:
            x["rc"] = exit_code_for(UNVERIFIED, pol_raw)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python3 -m tools.gate.run")
    ap.add_argument("--repo", default=".")
    ap.add_argument("--profile", default="gate-policy.json")
    ap.add_argument("--mode", default="shadow", choices=list(CTX_MODES))
    ap.add_argument("--base", default=None, help="local-audit explicit base sha")
    ap.add_argument("--event", default=None, help="event payload json path (pr/push-main)")
    ap.add_argument("--head", default=None,
                    help="candidate/target sha (A1: control job checks out BASE, head stays data-only; "
                         "pr=event.pull_request.head.sha, push-main=event.after)")
    ap.add_argument("--ci-trusted", action="store_true")
    ap.add_argument("--external-results", default=None, help="T5c2: external contexts JSON (head_sha + contexts); absent -> external items UNVERIFIED")
    ap.add_argument("--subject", default=None, help="T5c1: read-only data subject dir (PR/push candidate snapshot); data checks only, never executed")
    ap.add_argument("--allow-dirty", action="store_true",
                    help="仅 local-audit：允许脏 worktree（结果标 dirty=true, dirty_allowed_local=true）")
    ap.add_argument("--shadow", action="store_true",
                    help="mark report as report-only shadow (valid with mode shadow, or context modes pr/push-main)")
    args = ap.parse_args(argv)
    if args.shadow and args.mode not in ("shadow", "pr", "push-main"):
        out = {"schema": "gate-result-1", "mode": args.mode, "shadow": False,
               "errors": ["--shadow flag is only valid with --mode shadow, pr, or push-main (DN9 reject)"],
               "items": [], "rc": 2}
        print(json.dumps(out, ensure_ascii=True, indent=1))
        return 2

    event = None
    if args.event:
        try:
            event = json.load(open(args.event, encoding="utf-8"))
        except Exception as e:  # noqa: BLE001  # reason: 防御性捕获（读/解析/子进程/外部调用失败转 error/UNVERIFIED，不崩）
            out = {"schema": "gate-result-1", "mode": args.mode,
                   "shadow": (args.mode == "shadow" or args.shadow),
                   "errors": ["event unreadable: %r" % (e,)], "items": [], "rc": 2}
            print(json.dumps(out, ensure_ascii=True, indent=1))
            return 2

    res = execute(args.repo, profile=args.profile, mode=args.mode, base=args.base, subject=args.subject, external_results=args.external_results,
                  event=event, ci_trusted=True if args.ci_trusted else None,
                  shadow=(args.mode == "shadow" or args.shadow), head=args.head, allow_dirty=args.allow_dirty)
    print(json.dumps(res, ensure_ascii=True, indent=1, sort_keys=True))
    return res["rc"]


if __name__ == "__main__":
    sys.exit(main())
