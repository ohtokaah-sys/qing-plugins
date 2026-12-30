"""anchor.py — 锚（可信基线）解析唯一实现（stdlib only；不 import 旧 tools）。

规则（T2）：
  pr         : 锚 = event.pull_request.base.sha；要求 CI 可信、对象存在、base!=head、merge-base 可算；
               只从 base 读 policy/control（调用方用 blob/list_tree 从对象库读，不读工作区）。
  push-main  : 锚 = event.before；要求 CI 可信、非全 0、before!=after/head、before 是 after 祖先。
  release    : 锚 = event.release.anchor_sha（bootstrap 前无则 UNVERIFIED）。
  local-audit: 显式 --base；对象存在且 base!=head；**标 local_only，永不算发布 PASS**。
  api 解析   : 只给 local-audit 用；timeout=15s，超时/失败 → rc=2；CI 的 pr/push 不读远端 main。
任何异常/自锚/缺失/不可达/非祖先 → rc=2（UNVERIFIED），reason 以 ANCHOR_ 开头。
"""
import os
import re
import subprocess

ZERO_SHA = "0" * 40
_HEX40 = re.compile(r"^[0-9a-f]{40}$")
API_TIMEOUT = 15


class AnchorDecision(object):
    __slots__ = ("rc", "sha", "source", "reason", "detail", "local_only")

    def __init__(self, rc, sha=None, source=None, reason=None, detail="", local_only=False):
        self.rc = rc
        self.sha = sha
        self.source = source
        self.reason = reason
        self.detail = detail
        self.local_only = local_only

    def __repr__(self):
        return "AnchorDecision(rc=%r, sha=%r, source=%r, reason=%r, local_only=%r)" % (
            self.rc, self.sha, self.source, self.reason, self.local_only)


_GIT_CANDIDATES = ("/usr/bin/git", "/bin/git", "/usr/local/bin/git")


def _find_git():
    """绝对 git 路径：优先系统固定位置（候选树 PATH 劫持无效），最后才回退 which。"""
    for p in _GIT_CANDIDATES:
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    import shutil as _sh
    return _sh.which("git") or "git"


GIT_BIN = _find_git()
_POISON_ENV = ("GIT_DIR", "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_OBJECT_DIRECTORY",
               "GIT_COMMON_DIR", "GIT_REPLACE_REF_BASE", "GIT_INDEX_FILE", "PYTHONPATH",
               "GIT_NAMESPACE", "GIT_WORK_TREE", "GIT_CEILING_DIRECTORIES")


def _clean_env():
    """净化的子进程环境：去 GIT_*/PYTHONPATH 污染、禁 replace/grafts、禁 SSH/非白名单协议、禁交互。"""
    e = {k: v for k, v in os.environ.items() if k not in _POISON_ENV}
    e["PATH"] = "/usr/bin:/bin"
    e["GIT_NO_REPLACE_OBJECTS"] = "1"
    e["GIT_GRAFT_FILE"] = "/dev/null"
    e["GIT_ALLOW_PROTOCOL"] = "file:https"
    e["GIT_SSH_COMMAND"] = "/bin/false"
    e["GIT_TERMINAL_PROMPT"] = "0"
    e["GIT_CONFIG_NOSYSTEM"] = "1"
    return e


def _git_dir_of(repo):
    """用净化环境求真实 gitdir（绝对路径）。"""
    e = _clean_env()
    r = subprocess.run([GIT_BIN, "-C", repo, "rev-parse", "--absolute-git-dir"],
                       capture_output=True, text=True, timeout=30, env=e)
    if r.returncode == 0 and r.stdout.strip():
        return r.stdout.strip()
    r = subprocess.run([GIT_BIN, "-C", repo, "rev-parse", "--git-dir"],
                       capture_output=True, text=True, timeout=30, env=e)
    gd = r.stdout.strip() if r.returncode == 0 else ""
    if gd and not os.path.isabs(gd):
        gd = os.path.join(os.path.abspath(repo), gd)
    return gd


def _git_env(repo=None):
    """对象库读取的硬隔离：固定 GIT_DIR、禁 replace/grafts、清 GIT_*/PYTHONPATH 污染。"""
    e = _clean_env()
    if repo:
        gd = _git_dir_of(repo)
        if gd:
            e["GIT_DIR"] = gd
    return e


def _git(repo, args, timeout=None, runner=None):
    """runner 注入点（测试用）；默认：绝对 git + 净化环境 + 固定 GIT_DIR + 关 commit-graph。"""
    if runner is not None:
        return runner(repo, args, timeout)
    cmd = [GIT_BIN, "-c", "core.commitGraph=false", "-C", repo] + list(args)
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=_git_env(repo))


def _out(res):
    return (getattr(res, "stdout", "") or "").strip()


def rev_parse(repo, ref):
    try:
        r = _git(repo, ["rev-parse", "--verify", "%s^{commit}" % ref])
    except Exception:  # reason: 防御性捕获（读/解析/子进程/外部调用失败转 error/UNVERIFIED，不崩）
        return None
    return _out(r) if r.returncode == 0 and _HEX40.match(_out(r)) else None


def commit_exists(repo, sha):
    if not isinstance(sha, str) or not _HEX40.match(sha):
        return False
    try:
        r = _git(repo, ["cat-file", "-e", "%s^{commit}" % sha])
    except Exception:  # reason: 防御性捕获（读/解析/子进程/外部调用失败转 error/UNVERIFIED，不崩）
        return False
    return r.returncode == 0


def is_ancestor(repo, older, newer):
    try:
        r = _git(repo, ["merge-base", "--is-ancestor", older, newer])
    except Exception:  # reason: 防御性捕获（读/解析/子进程/外部调用失败转 error/UNVERIFIED，不崩）
        return False
    return r.returncode == 0


def merge_base(repo, a, b):
    try:
        r = _git(repo, ["merge-base", a, b])
    except Exception:  # reason: 防御性捕获（读/解析/子进程/外部调用失败转 error/UNVERIFIED，不崩）
        return None
    return _out(r) if r.returncode == 0 and _HEX40.match(_out(r)) else None


def tree_oid(repo, sha):
    """<sha>^{tree} 的 40-hex OID（输出用于证据绑定）。"""
    try:
        r = _git(repo, ["rev-parse", "%s^{tree}" % sha])
    except Exception:  # reason: 防御性捕获（读/解析/子进程/外部调用失败转 error/UNVERIFIED，不崩）
        return None
    return _out(r) if r.returncode == 0 and _HEX40.match(_out(r)) else None


def cat_blob(repo, oid):
    """按 oid 读 blob 原始字节（不依赖路径解析，newline 路径安全）。"""
    try:
        r = subprocess.run([GIT_BIN, "-c", "core.commitGraph=false", "-C", repo, "cat-file", "blob", oid],
                           capture_output=True, timeout=60, env=_git_env(repo))
    except Exception:  # reason: 防御性捕获（读/解析/子进程/外部调用失败转 error/UNVERIFIED，不崩）
        return None
    return r.stdout if r.returncode == 0 else None


def blob(repo, sha, path):
    """从对象库读 <sha>:<path> 的原始字节；不存在返回 None。"""
    if not commit_exists(repo, sha):
        return None
    try:
        r = subprocess.run([GIT_BIN, "-c", "core.commitGraph=false", "-C", repo,
                            "show", "%s:%s" % (sha, path)],
                           capture_output=True, timeout=30, env=_git_env(repo))
    except Exception:  # reason: 防御性捕获（读/解析/子进程/外部调用失败转 error/UNVERIFIED，不崩）
        return None
    return r.stdout if r.returncode == 0 else None


def list_tree(repo, sha, subdir):
    """返回 {相对 subdir 路径: {mode,type,oid,data}}；ls-tree -r -z 原始字节解析（换行/特殊名安全）。
    不静默丢条目：非 blob / symlink(mode 120000) / gitlink(type commit) 也保留（data=None），由调用方判错。
    """
    out = {}
    if not commit_exists(repo, sha):
        return out
    r = subprocess.run([GIT_BIN, "-c", "core.commitGraph=false", "-C", repo,
                        "ls-tree", "-r", "-z", sha, "--", subdir],
                       capture_output=True, timeout=120, env=_git_env(repo))
    if r.returncode != 0:
        return out
    prefix = subdir.rstrip("/") + "/"
    for chunk in r.stdout.split(b"\0"):
        if not chunk:
            continue
        meta, _, raw_path = chunk.partition(b"\t")
        parts = meta.decode("ascii", "replace").split()
        if len(parts) < 3:
            continue
        mode, typ, oid = parts[0], parts[1], parts[2]
        path = raw_path.decode("utf-8", "surrogateescape")
        rel = path[len(prefix):] if path.startswith(prefix) else path
        data = cat_blob(repo, oid) if typ == "blob" else None
        out[rel] = {"mode": mode, "type": typ, "oid": oid, "data": data}
    return out


def _ci_is_trusted(ci_trusted):
    """仅显式 ci_trusted is True 授信（B2a 2-P1-01）；绝不凭 GITHUB_ACTIONS/GITHUB_EVENT_NAME 环境变量推断。"""
    return ci_trusted is True


def _event_name_of(event_name):
    """事件名来源：显式参数优先，否则读 GITHUB_EVENT_NAME；缺失 = 空串（EVENT_NAME_MATCH 必拒）。"""
    if event_name is not None:
        return event_name if isinstance(event_name, str) else ""
    return os.environ.get("GITHUB_EVENT_NAME") or ""


def resolve_api_anchor(repo, ref, remote="origin", timeout=API_TIMEOUT, runner=None):
    """local-audit 可选：git ls-remote 取远端 ref。超时/失败 → rc=2；从不用于 CI pr/push。"""
    try:
        r = _git(repo, ["ls-remote", remote, ref], timeout=timeout, runner=runner)
    except subprocess.TimeoutExpired:
        return AnchorDecision(2, reason="ANCHOR_API_TIMEOUT", detail="ls-remote > %ss" % (timeout,))
    except Exception as e:  # reason: 防御性捕获（读/解析/子进程/外部调用失败转 error/UNVERIFIED，不崩）
        return AnchorDecision(2, reason="ANCHOR_API_UNAVAILABLE", detail=str(e)[:200])
    if r.returncode != 0:
        return AnchorDecision(2, reason="ANCHOR_API_UNAVAILABLE", detail=_out(r)[:200])
    lines = [l for l in _out(r).splitlines() if l.strip()]
    if not lines:
        return AnchorDecision(2, reason="ANCHOR_API_EMPTY", detail="ls-remote returned no ref")
    sha = lines[0].split()[0]
    if not _HEX40.match(sha):
        return AnchorDecision(2, reason="ANCHOR_API_BAD_SHA", detail=sha[:80])
    return AnchorDecision(0, sha=sha, source="api:%s" % ref, local_only=True)


def _ok(sha, source, local_only=False):
    return AnchorDecision(0, sha=sha, source=source, local_only=local_only)


def _bad(reason, detail="", local_only=False):
    return AnchorDecision(2, reason=reason, detail=detail, local_only=local_only)


def find_git_anomalies(repo):
    """对象视图异常（fail-closed）：replace refs / grafts / alternates / shallow / promisor。
    返回 [(reason, detail), ...]。"""
    import glob as _glob
    bad = []
    try:
        r = _git(repo, ["for-each-ref", "refs/replace", "--format=%(refname)"])
        if r.returncode == 0 and _out(r).strip():
            bad.append(("ANCHOR_REPLACE_DETECTED", "refs/replace: " + ",".join(_out(r).splitlines()[:3])))
    except Exception:  # reason: 防御性捕获（读/解析/子进程/外部调用失败转 error/UNVERIFIED，不崩）
        pass
    gd = _git_dir_of(repo)
    if gd:
        gp = os.path.join(gd, "info", "grafts")
        if os.path.isfile(gp) and os.path.getsize(gp) > 0:
            bad.append(("ANCHOR_REPLACE_DETECTED", "grafts file non-empty: %s" % gp))
        alt = os.path.join(gd, "objects", "info", "alternates")
        if os.path.isfile(alt) and os.path.getsize(alt) > 0:
            bad.append(("ANCHOR_ALTERNATES_DETECTED", "objects/info/alternates: %s" % alt))
        if os.path.isfile(os.path.join(gd, "shallow")):
            bad.append(("ANCHOR_SHALLOW_DETECTED", "shallow file present (need full-depth clone): %s" % gd))
        prom = _glob.glob(os.path.join(gd, "objects", "pack", "*.promisor"))
        if prom:
            bad.append(("ANCHOR_PROMISOR_DETECTED", "promisor packs: " + ",".join(os.path.basename(x) for x in prom[:3])))
    return bad


def find_replace_or_grafts(repo):
    """兼容旧调用：返回第一条 anomaly 的 detail（无则 None）。"""
    a = find_git_anomalies(repo)
    return a[0][1] if a else None


DEFAULT_PROTECTED_REFS = ("refs/heads/main", "refs/heads/master")
INVARIANTS = ("SELF", "REACHABLE", "HEAD_BINDING", "STRICT_ANCESTOR", "PROTECTED_REF", "EVENT_TRUSTED",
              "EVENT_NAME_MATCH")
MODE_INVARIANTS = {
    "pr": frozenset(INVARIANTS),
    "push-main": frozenset(INVARIANTS),
    "release": frozenset(("SELF", "REACHABLE", "HEAD_BINDING", "STRICT_ANCESTOR", "EVENT_TRUSTED",
                          "EVENT_NAME_MATCH")),
    "local-audit": frozenset(("SELF", "REACHABLE")),
    "provider": frozenset(("SELF", "REACHABLE", "PROTECTED_REF", "STRICT_ANCESTOR")),
    # R14 integration: materialized judge view（subject.materialize 合成单提交树，无祖先链）
    "provider-view": frozenset(("SELF", "REACHABLE", "PROTECTED_REF")),
}


def _ref_ok(ref, protected_refs):
    refs = protected_refs if protected_refs is not None else DEFAULT_PROTECTED_REFS
    if not isinstance(ref, str) or not ref:
        return False
    return ref in refs or ("refs/heads/" + ref) in refs


def _rel_tag(event):
    rel = (event or {}).get("release") or {}
    return rel.get("tag_name") or str((event or {}).get("ref") or "").replace("refs/tags/", "")


_EVENT_NAMES = {"pr": ("pull_request", "pull_request_target"), "push-main": ("push",),
                "release": ("release", "push")}
# B2b 7-N04：event provider / 旧 tools/anchor_provider 共用的合法事件名集合（唯一来源，不再各写一份）。
EVENT_NAMES_OK = tuple(sorted({n for _names in _EVENT_NAMES.values() for n in _names}))


def _inv_self(env):
    _repo, h, _mode, _ev, cand, _ci, _prefs, _ename = env
    return None if cand != h else ("ANCHOR_SELF", "anchor==target/HEAD")


def _inv_reachable(env):
    repo, _h, _mode, _ev, cand, _ci, _prefs, _ename = env
    return None if commit_exists(repo, cand) else ("ANCHOR_UNREACHABLE", "anchor %s not in object db" % cand[:12])


def _event_head_ok(repo, h, mode, ev):
    if mode == "pr":
        return ((ev.get("pull_request") or {}).get("head") or {}).get("sha") == h
    if mode == "push-main":
        return ev.get("after") == h
    if mode == "release":
        tag = _rel_tag(ev)
        return bool(tag) and rev_parse(repo, tag + "^{commit}") == h
    return True


def _inv_head_binding(env):
    repo, h, mode, ev, _cand, _ci, _prefs, _ename = env
    return None if _event_head_ok(repo, h, mode, ev) else ("ANCHOR_HEAD_MISMATCH", "event head/after/tag != target HEAD")


def _inv_strict_ancestor(env):
    repo, h, _mode, _ev, cand, _ci, _prefs, _ename = env
    return None if is_ancestor(repo, cand, h) else ("ANCHOR_NOT_ANCESTOR", "anchor is not a strict ancestor of target")


def _event_ref(mode, ev):
    if mode == "pr":
        return ((ev.get("pull_request") or {}).get("base") or {}).get("ref")
    return ev.get("ref")


def _inv_protected_ref(env):
    _repo, _h, mode, ev, _cand, _ci, prefs, _ename = env
    ref = _event_ref(mode, ev)
    return None if _ref_ok(ref, prefs) else ("ANCHOR_REF_NOT_PROTECTED", "ref %r not protected" % (ref,))


def _inv_event_trusted(env):
    _repo, _h, mode, ev, _cand, ci_trusted, _prefs, _ename = env
    ok = isinstance(ev, dict) and bool(ev) and _ci_is_trusted(ci_trusted)
    return None if ok else ("ANCHOR_EVENT_UNTRUSTED",
                            "mode %s requires explicit ci_trusted=True event (env is not authority)" % mode)


def _inv_event_name_match(env):
    """B2a 5-N2：事件名合法性是独立不变量——显式 ci_trusted=True 不能绕过。"""
    _repo, _h, mode, _ev, _cand, _ci, _prefs, event_name = env
    expected = _EVENT_NAMES.get(mode, ())
    ok = bool(expected) and isinstance(event_name, str) and event_name in expected
    return None if ok else ("ANCHOR_EVENT_NAME_MISMATCH",
                            "mode %s requires event name in %r, got %r" % (mode, expected, event_name))


INVARIANT_FUNCS = {"SELF": _inv_self, "REACHABLE": _inv_reachable, "HEAD_BINDING": _inv_head_binding,
                   "STRICT_ANCESTOR": _inv_strict_ancestor, "PROTECTED_REF": _inv_protected_ref,
                   "EVENT_TRUSTED": _inv_event_trusted, "EVENT_NAME_MATCH": _inv_event_name_match}


def _check_invariant(inv, repo, h, mode, event, cand, ci_trusted, protected_refs, event_name=""):
    """T12-4 A：单条具名不变量判定 → None 或 (reason, detail)；未知不变量 fail-closed。"""
    fn = INVARIANT_FUNCS.get(inv)
    if fn is None:
        return ("ANCHOR_INVARIANT_UNKNOWN", inv)
    return fn((repo, h, mode, event or {}, cand, ci_trusted, protected_refs, event_name))


def _sha_field(event, *keys):
    cur = event or {}
    for k in keys:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(k)
    return cur if isinstance(cur, str) and _HEX40.match(cur) else None


def event_anchor_sha(event):
    """B2b 7-N04：event provider 候选锚提取唯一实现（旧 tools/anchor_provider 复用，不再自带一套）。
    pull_request.base.sha 优先，否则 before；缺/非法/全 0 → ("", why)。不做 HEAD 绑定（那是 gate 侧不变量）。"""
    if not isinstance(event, dict):
        return "", "bad-event-json"
    pr = event.get("pull_request") or {}
    base = pr.get("base") if isinstance(pr, dict) else None
    sha = base.get("sha") if isinstance(base, dict) else ""
    if isinstance(sha, str) and sha and sha != ZERO_SHA:
        if not _HEX40.match(sha):
            return "", "event:bad-sha(pull_request.base.sha 需完整 40-hex，缩写/非法拒绝)"
        return sha, "event:pull_request.base.sha"
    before = event.get("before")
    if isinstance(before, str) and before and before != ZERO_SHA:
        if not _HEX40.match(before):
            return "", "event:bad-sha(before 需完整 40-hex，缩写/非法拒绝)"
        return before, "event:before"
    return "", "event:no-anchor(before=0/absent)"


def _anchor_pr(repo, h, event, ci_trusted, protected_refs=None):
    pr = (event or {}).get("pull_request") or {}
    cand = _sha_field({"e": pr}, "e", "base", "sha")
    ev_head = _sha_field({"e": pr}, "e", "head", "sha")
    if not cand:
        return _bad("ANCHOR_MISSING", "event.pull_request.base.sha missing/invalid")
    if not ev_head:
        return _bad("ANCHOR_MISSING", "event.pull_request.head.sha missing/invalid (binding required)")
    return _ok(cand, "event:pr")


def _anchor_push(repo, h, event, ci_trusted, protected_refs):
    before = (event or {}).get("before")
    after = (event or {}).get("after")
    if not isinstance(before, str) or not _HEX40.match(before) or not isinstance(after, str) or not _HEX40.match(after):
        return _bad("ANCHOR_MISSING", "event.before/after missing/invalid")
    if before == ZERO_SHA:
        return _bad("ANCHOR_ZERO", "first push / new branch: no trusted anchor (bootstrap required)")
    if before == after:
        return _bad("ANCHOR_SELF", "before == after (self anchor)")
    return _ok(before, "event:push")


def _release_tags(repo, policy_raw):
    """T4c3 AUD-09：release 候选 tag 按 policy.anchor.tag_prefix 过滤；bootstrap_tag 单独返回。"""
    anchor_cfg = (policy_raw or {}).get("anchor") or {}
    prefix = anchor_cfg.get("tag_prefix")
    r = _git(repo, ["tag", "--sort=-v:refname"])
    tags = [t.strip() for t in _out(r).splitlines() if t.strip()] if r.returncode == 0 else []
    if isinstance(prefix, str) and prefix:
        tags = [t for t in tags if t.startswith(prefix)]
    return tags, anchor_cfg.get("bootstrap_tag")


def _prev_stable_tag(tag, tags):
    prev = [t for t in tags if t != tag]
    return prev[0] if prev else None


_FP_FULL = re.compile(r"^(?:[0-9A-F]{40}|[0-9A-F]{64})$")


def _allowed_fps(policy_raw):
    """allowed_signing_keys 只接受完整 40/64 hex fingerprint（大写归一）；UID 后缀/子串一律不匹配。"""
    ident = (policy_raw or {}).get("identity") or {}
    out = []
    for k in ident.get("allowed_signing_keys") or []:
        if not isinstance(k, str):
            continue
        fp = k.strip().upper()
        if _FP_FULL.match(fp):
            out.append(fp)
    return out


def _validsig_fps(raw_out):
    """从 `git verify-tag --raw` 输出提取 VALIDSIG 完整 fingerprint（40/64 hex）。"""
    fps = []
    for line in (raw_out or "").splitlines():
        parts = line.split()
        if "VALIDSIG" in parts:
            i = parts.index("VALIDSIG")
            if i + 1 < len(parts):
                cand_fp = parts[i + 1].strip().upper()
                if _FP_FULL.match(cand_fp):
                    fps.append(cand_fp)
    return fps


def _verify_tag_sig(repo, tag, allowed_fps):
    """B2b 7-N04：tag 验签唯一实现。`git verify-tag --raw` 通过且 VALIDSIG 完整 fingerprint 精确命中
    allowed_fps → (hit_fp, "")；否则 (None, why)。"""
    allowed = [fp.strip().upper() for fp in (allowed_fps or []) if isinstance(fp, str)]
    allowed = [fp for fp in allowed if _FP_FULL.match(fp)]
    if not allowed:
        return None, "no-allowed_signing_keys"
    r = _git(repo, ["verify-tag", "--raw", tag])
    if r.returncode != 0:
        return None, "tag-unsigned-or-bad-signature"
    fps = _validsig_fps((r.stdout or "") + (r.stderr or ""))
    if not fps:
        return None, "tag-no-validsig"
    for fp in fps:
        if fp in allowed:
            return fp, ""
    return None, "tag-key-not-allowed"


def _tag_signed_allowed(repo, tag, policy_raw):
    """T12-4 B / B2a 2-P1-02：tag 必须 verify-tag --raw 通过，且 VALIDSIG 完整 fingerprint 精确命中 allowed_signing_keys。"""
    hit, why = _verify_tag_sig(repo, tag, _allowed_fps(policy_raw))
    return bool(hit), why


def signed_tag_anchor(repo, tag_prefix, allowed_fps):
    """B2b 7-N04：tag provider 解析唯一实现（旧 tools/anchor_provider 委托到这里，不再自带第二套）。
    按 -creatordate 取 tag_prefix 下最新一个「验签命中 allowed_fps」的 tag →
    (sha, "tag:<t>+key:<FP>", "")；否则 ("", "", "tag:...")（fail-closed rc2）。"""
    if not isinstance(tag_prefix, str) or not tag_prefix:
        return "", "", "tag:no-tag_prefix"
    allowed = [fp.strip().upper() for fp in (allowed_fps or [])
               if isinstance(fp, str) and _FP_FULL.match(fp.strip().upper())]
    if not allowed:
        return "", "", "tag:no-allowed_signing_keys"
    try:
        r = _git(repo, ["tag", "--list", tag_prefix + "*", "--sort=-creatordate"])
    except Exception:  # reason: 防御性捕获（读/解析/子进程/外部调用失败转 error/UNVERIFIED，不崩）
        return "", "", "tag:none-with-prefix"
    tags = [t.strip() for t in _out(r).splitlines() if t.strip()] if r.returncode == 0 else []
    if not tags:
        return "", "", "tag:none-with-prefix"
    for t in tags:
        hit, _why = _verify_tag_sig(repo, t, allowed)
        if hit:
            sha = rev_parse(repo, t + "^{commit}")
            if sha:
                return sha, "tag:%s+key:%s" % (t, hit), ""
    return "", "", "tag:no-signed-tag-with-allowed-key"


def _anchor_release(repo, h, event, policy_raw=None):
    if not isinstance(event, dict):
        return _bad("ANCHOR_EVENT_MISSING", "release needs event payload")
    tag = _rel_tag(event)
    if not tag:
        return _bad("ANCHOR_EVENT_MISSING", "release needs release.tag_name or ref refs/tags/<t>")
    tags, bootstrap_tag = _release_tags(repo, policy_raw)
    if isinstance(bootstrap_tag, str) and bootstrap_tag and tag == bootstrap_tag:
        return _bad("RELEASE_BOOTSTRAP_REQUIRED", "tag %r is the bootstrap tag" % tag)
    if tag not in tags:
        return _bad("RELEASE_BOOTSTRAP_REQUIRED", "tag %r not in tag_prefix scope (no previous stable tag)" % tag)
    ok_sig, why = _tag_signed_allowed(repo, tag, policy_raw)
    if not ok_sig:
        return _bad("ANCHOR_TAG_UNTRUSTED", "release tag %r: %s" % (tag, why))
    cand_tag = _prev_stable_tag(tag, tags)
    if cand_tag is None:
        return _bad("RELEASE_BOOTSTRAP_REQUIRED", "no previous stable tag before %r (bootstrap not supported)" % tag)
    cand = rev_parse(repo, cand_tag + "^{commit}")
    if not cand:
        return _bad("ANCHOR_UNREACHABLE", "previous tag %s does not peel to a commit" % cand_tag)
    if cand == h:
        return _bad("ANCHOR_SELF", "previous stable tag == target HEAD (self anchor)")
    ok_p, why_p = _tag_signed_allowed(repo, cand_tag, policy_raw)
    if not ok_p:
        return _bad("ANCHOR_TAG_UNTRUSTED", "previous tag %r: %s" % (cand_tag, why_p))
    return _ok(cand, "tag:%s" % cand_tag)


def _anchor_provider(repo, h, base, event, protected_refs=None):
    """B3 4-F-01：api/ledger 候选锚 handler（不变量统一由 MODE_INVARIANTS 跑）。"""
    if not isinstance(base, str) or not base:
        return _bad("ANCHOR_MISSING", "provider anchor sha missing")
    if base == ZERO_SHA:
        return _bad("ANCHOR_ZERO", "zero sha is not an anchor")
    if not _HEX40.match(base):
        return _bad("ANCHOR_MISSING", "provider sha 需完整 40-hex（缩写拒绝）: %r" % (base[:24],))
    return _ok(base, "provider")


def _anchor_local(repo, h, base):
    if base is None:
        return _bad("LOCAL_BASE_REQUIRED", "local-audit requires explicit --base <sha>", local_only=True)
    if not isinstance(base, str) or not _HEX40.match(base):
        return _bad("ANCHOR_MISSING", "base must be 40-hex sha", local_only=True)
    return _ok(base, "local-arg", local_only=True)


def resolve_anchor(repo, *, mode, event=None, base=None, head=None, ci_trusted=None, protected_refs=None,
                   policy_raw=None, event_name=None):
    """唯一锚入口（T12-4 A）：按 MODE_INVARIANTS 声明跑完全部不变量才返回 rc=0；未声明 mode/未知不变量 = UNVERIFIED。
    B2a：ci_trusted 只认显式 True（env 不授信）；event_name 显式参数优先，否则读 GITHUB_EVENT_NAME。"""
    if mode not in MODE_INVARIANTS or not MODE_INVARIANTS[mode]:
        return _bad("ANCHOR_UNKNOWN_MODE", "unknown/undeclared mode %r" % (mode,))
    unknown = [x for x in MODE_INVARIANTS[mode] if x not in INVARIANTS]
    if unknown:
        return _bad("ANCHOR_INVARIANTS_UNDECLARED", "mode %s declares unknown invariants %r" % (mode, unknown))
    anomalies = find_git_anomalies(repo)
    if mode == "provider-view":
        # materialized judge view 故意用 alternates 指向 control 对象库（subject.materialize）；
        # 仅此合成视图模式允许 alternates，其它异常仍拒绝。真实仓仍走 provider 模式（alternates 必拒）。
        anomalies = [a for a in anomalies if a[0] != "ANCHOR_ALTERNATES_DETECTED"]
    if anomalies:
        return _bad(anomalies[0][0], anomalies[0][1])
    h = head or rev_parse(repo, "HEAD")
    if not h or not _HEX40.match(h):
        return _bad("ANCHOR_NO_HEAD", "cannot resolve HEAD commit in %s" % repo)
    handlers = {
        "pr": lambda: _anchor_pr(repo, h, event, ci_trusted, protected_refs),
        "push-main": lambda: _anchor_push(repo, h, event, ci_trusted, protected_refs),
        "release": lambda: _anchor_release(repo, h, event, policy_raw),
        "local-audit": lambda: _anchor_local(repo, h, base),
        "provider": lambda: _anchor_provider(repo, h, base, event, protected_refs),
        "provider-view": lambda: _anchor_provider(repo, h, base, event, protected_refs),
    }
    d = handlers[mode]()
    if d.rc != 0 or not d.sha:
        return d
    ename = _event_name_of(event_name)
    for inv in sorted(MODE_INVARIANTS[mode]):
        bad_inv = _check_invariant(inv, repo, h, mode, event, d.sha, ci_trusted, protected_refs, ename)
        if bad_inv:
            return _bad(bad_inv[0], "%s: %s" % (inv, bad_inv[1]), local_only=d.local_only)
    return d
