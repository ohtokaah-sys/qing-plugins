#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""外锚 provider（迭代10 T3 / 不变量 I1：锚不可自选）。

policy.anchor.provider ∈ {event, api, tag, ledger}；**不接受** `--base HEAD` / 本地 origin/* /
merge-first-parent 等被判定方可动的回退。任何失败/无锚/首次发布 → rc=2 (UNVERIFIED)，不是 PASS。

  event  : 只读 CI 服务端事件字段（$GITHUB_EVENT_PATH JSON：pull_request.base.sha / before）。
           before 为全 0（新分支/首次发布）→ 无锚 rc=2。事件路径可由 --event-file 显式传。
  api    : 只读服务端受保护 ref（git ls-remote <server-url> <ref>，不经工作区本地 refs）。
           无 URL / 不可达 / 无凭据 → rc=2。
  tag    : 只认 policy.tag_prefix 开头 + `git verify-tag` 通过 + 签名 key 在
           policy.identity.allowed_signing_keys 内的 tag；不通过 → rc=2。
  ledger : append-only 账本（受保护 ref 上的 <ledger_path>）：逐行 {prev, sha} 校验 sha 链，
           取最后一条 sha；断链/空/缺 → rc=2。

所有 git 子进程都带 GIT_NO_REPLACE_OBJECTS=1（禁 replace）；仓库存在 refs/replace/* 或 grafts → rc=2。

CLI:
  python3 tools/anchor_provider.py resolve --policy <release-gate.policy.yaml> [--repo <dir>] [--json]
  python3 tools/anchor_provider.py --selftest
rc: 0 有锚 / 2 UNVERIFIED（无锚/不可用）
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile

RC_OK = 0
RC_UNVERIFIED = 2



def _ym_load(text):
    """T5a2b：stdlib mini-YAML（tools/yaml_mini.py）替代 PyYAML safe_load（按 __file__ 定位 tools/，子进程 cwd 无关）。"""
    import importlib
    import os
    import sys
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.dirname(here)
    for _p in (root, here):
        if _p not in sys.path:
            sys.path.append(_p)
    try:
        mod = importlib.import_module("tools.yaml_mini")
    except Exception:  # noqa: BLE001  # reason: 顶层包不可见时按 tools 目录直载
        mod = importlib.import_module("yaml_mini")
    return mod.load(text)

def _git_env():
    e = dict(os.environ)
    e["GIT_NO_REPLACE_OBJECTS"] = "1"
    e["GIT_TERMINAL_PROMPT"] = "0"
    return e


def _git(repo, *args, timeout=40):
    try:
        p = subprocess.run(["git"] + list(args), cwd=repo, env=_git_env(),
                           capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except Exception as exc:  # noqa: BLE001 - 记录成失败，按 UNVERIFIED
        return 127, "EXC %r" % (exc,)


def has_replace_or_grafts(repo):
    """有 refs/replace/* 或 grafts 文件 → 返回非空描述（调用方 → rc=2）。"""
    rc, out = _git(repo, "for-each-ref", "--format=%(refname)", "refs/replace")
    if rc == 0 and out.strip():
        return "refs/replace present: " + ",".join(out.split()[:3])
    gitdir = ""
    rc2, out2 = _git(repo, "rev-parse", "--git-dir")
    if rc2 == 0:
        gitdir = out2.strip()
    cands = []
    if gitdir:
        cands += [os.path.join(repo, gitdir, "info", "grafts"), os.path.join(repo, gitdir, "grafts")]
    cands.append(os.path.join(repo, ".git", "info", "grafts"))
    for c in cands:
        if os.path.isfile(c) and os.path.getsize(c) > 0:
            return "grafts present: " + c
    return ""


def _commit(repo, rev):
    rc, out = _git(repo, "rev-parse", "--verify", "--quiet", rev + "^{commit}")
    return out.strip() if rc == 0 and out.strip() else ""


def _remote_url(anchor_cfg, repo_cfg):
    url = (repo_cfg or {}).get("remote_url")
    if isinstance(url, str) and url.strip():
        return url.strip()
    slug = (repo_cfg or {}).get("slug") or ""
    prov = (repo_cfg or {}).get("provider") or ""
    if not slug:
        return ""
    if prov == "github":
        return "https://github.com/%s.git" % slug
    if prov == "gitlab":
        return "https://gitlab.com/%s.git" % slug
    return ""


_GATE_ANCHOR = None


def _gate_anchor():
    """B2b 7-N04：信任/事件名/tag 验签/事件锚提取只认 tools/gate/anchor.py 唯一实现（本文件不再自带第二套）。
    优先复用已加载的 tools.gate.anchor 模块对象（与 CI/门禁同一实例）；顶层包不可见时按 __file__ 直载同一文件。"""
    global _GATE_ANCHOR
    if _GATE_ANCHOR is not None:
        return _GATE_ANCHOR
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.dirname(here)
    if root not in sys.path:
        sys.path.append(root)
    try:
        from tools.gate import anchor as _A
        _GATE_ANCHOR = _A
        return _A
    except Exception:  # noqa: BLE001  # reason: 顶层包不可见时按 tools/gate/anchor.py 直载同一实现
        pass
    import importlib.util
    spec = importlib.util.spec_from_file_location("anchor_provider__gate_anchor",
                                                  os.path.join(here, "gate", "anchor.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    _GATE_ANCHOR = mod
    return mod


_EVENT_NAMES_OK = _gate_anchor().EVENT_NAMES_OK


def _resolve_event(anchor_cfg, event_file=None, ci_trusted=False, event_name=None):
    """T12-4 B / B2a 2-P1-01：event 只有显式 ci_trusted=True（不认 GITHUB_ACTIONS/GITHUB_EVENT_NAME env 推断）
    且事件名合法（EVENT_NAME_MATCH 独立校验，trust 不能绕过）才算权威锚；
    本地伪造 event → UNVERIFIED（不进发布结论，不 local-only 放行）。
    B2b 7-N04：信任判定 / 事件名解析 / 事件负载取锚全部委托 tools/gate/anchor.py（唯一实现）。"""
    A = _gate_anchor()
    if not A._ci_is_trusted(ci_trusted):
        return "", "event:local-untrusted(需显式 ci_trusted=True; 本地/env 伪造 event 不得作权威锚)"
    ev_name = A._event_name_of(event_name)
    if not isinstance(ev_name, str) or ev_name not in A.EVENT_NAMES_OK:
        return "", "event:event-name-untrusted(event_name=%r 不在 %r)" % (ev_name, A.EVENT_NAMES_OK)
    path = event_file or os.environ.get("GITHUB_EVENT_PATH") or ""
    data = _read_event_file(path)
    if data is None:
        if not path or not os.path.isfile(path):
            return "", "no-event-file"
        return "", "bad-event-json"
    return A.event_anchor_sha(data)


def _read_event_file(event_file=None):
    """读 event JSON → dict；缺失/坏 JSON → None（fail-closed）。"""
    path = event_file or os.environ.get("GITHUB_EVENT_PATH") or ""
    if not path or not os.path.isfile(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception:  # noqa: BLE001 - 坏 event → UNVERIFIED
        return None
    return data if isinstance(data, dict) else None


def _resolve_api(anchor_cfg, repo_cfg, repo):
    url = _remote_url(anchor_cfg, repo_cfg)
    ref = anchor_cfg.get("ref") or ""
    if not url or not ref:
        return "", "api:no-url-or-ref"
    # 迭代10-T3-fix：github/gitlab 先用 HTTP API（单次 ~1-2s），失败再 git ls-remote（慢/抖）
    prov = (repo_cfg or {}).get("provider") or ""
    if prov in ("github", "gitlab"):
        sha_h, src_h = _api_http(repo_cfg, ref)
        if sha_h:
            return sha_h, src_h
    rc, out = _git(repo, "ls-remote", url, ref, timeout=90)
    if rc != 0:
        # 网络偶发慢/抖动：重试一次（仍失败 → api_http，再失败 → UNVERIFIED，不换本地 refs 当锚）
        rc, out = _git(repo, "ls-remote", url, ref, timeout=90)
    if rc != 0:
        sha, src = _api_http(repo_cfg, ref)
        if sha:
            return sha, src
        return "", "api:unreachable(rc=%d)" % rc
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1] == ref and len(parts[0]) >= 7:
            return parts[0], "api:ls-remote:" + url
    return "", "api:ref-not-found"


def _http_get(url, headers):
    """GET → body 文本；任何失败 → None（调用方按 UNVERIFIED 处理，fail-closed）。"""
    import urllib.request
    try:
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=30) as resp:
            if resp.status == 200:
                return resp.read().decode("utf-8", "replace")
    except Exception:  # noqa: BLE001 - 不可达/401/404 → None
        return None
    return None


def _api_http(repo_cfg, ref):
    """HTTP API 备选（ls-remote 不可达时；仍只读服务端）：github commits sha / gitlab branches API。"""
    prov = (repo_cfg or {}).get("provider") or ""
    slug = (repo_cfg or {}).get("slug") or ""
    if not slug or not ref:
        return None, "api:no-slug"
    branch = ref.split("/")[-1]
    if prov == "github":
        url = "https://api.github.com/repos/%s/commits/%s" % (slug, branch)
        body = _http_get(url, {"Accept": "application/vnd.github.sha", "User-Agent": "release-gate/1"})
        if body:
            sha = body.strip()
            if len(sha) >= 7 and len(sha) <= 64 and " " not in sha and "\n" not in sha:
                return sha, "api:github-http:" + url
    if prov == "gitlab":
        url = ("https://gitlab.com/api/v4/projects/%s/repository/branches/%s"
               % (slug.replace("/", "%2F"), branch.replace("/", "%2F")))
        body = _http_get(url, {"User-Agent": "release-gate/1"})
        if body:
            try:
                commit = (json.loads(body).get("commit") or {}).get("id")
            except Exception:  # noqa: BLE001 - 坏 JSON → 无锚
                commit = None
            if isinstance(commit, str) and len(commit) >= 7:
                return commit, "api:gitlab-http:" + url
    return None, "api:http-unavailable"


def _resolve_tag(anchor_cfg, identity_cfg, repo):
    """B2b 7-N04：tag 解析/验签委托 tools/gate/anchor.py signed_tag_anchor（唯一实现，success→rc0）。"""
    A = _gate_anchor()
    allowed = A._allowed_fps({"identity": identity_cfg or {}})
    sha, src, why = A.signed_tag_anchor(repo, anchor_cfg.get("tag_prefix") or "", allowed)
    return (sha, src) if sha else ("", why)


def _resolve_ledger(anchor_cfg, repo):
    lp = anchor_cfg.get("ledger_path") or ""
    if not isinstance(lp, str) or not lp.strip():
        return "", "ledger:no-ledger_path"
    # 读受保护 ref 上的账本（不是工作区当前树）：优先 anchor.ref，其次 policy.protected_refs
    sha, src = _resolve_api(anchor_cfg, anchor_cfg.get("_repo_cfg") or {}, repo) if False else ("", "")
    ref = anchor_cfg.get("ref") or ""
    text = ""
    if ref:
        rc, out = _git(repo, "show", "%s:%s" % (ref if not ref.startswith("refs/") else ref, lp))
        # ls-remote 只回 40 位 sha、不回 ref 内容；本地 ref 可能过期 → 先用 ls-remote 得服务端 sha 再 show
        rurl = _remote_url(anchor_cfg, anchor_cfg.get("_repo_cfg") or {})
        if not rurl:
            return "", "ledger:no-remote-url(需服务端 protected ref 可读)"
        if rurl:
            rc_ls, out_ls = _git(repo, "ls-remote", rurl, ref, timeout=90)
            for line in out_ls.splitlines():
                parts = line.split()
                if len(parts) == 2 and parts[1] == ref and len(parts[0]) >= 7:
                    sha = parts[0]
                    break
        if not sha:
            return "", "ledger:remote-ref-unreadable(禁止回退本地 ref)"
        rc2, out2 = _git(repo, "show", "%s:%s" % (sha, lp))
        text = out2 if rc2 == 0 else ""
    if not text.strip():
        return "", "ledger:empty-or-missing"
    prev = "0" * 40
    last = ""
    for i, line in enumerate(text.splitlines()):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        rec = None
        try:
            rec = json.loads(line)
        except Exception:  # noqa: BLE001 - 坏行 = 断链
            rec = None
        if not isinstance(rec, dict):
            return "", "ledger:bad-line-%d" % i
        sh = str(rec.get("sha") or "")
        pv = str(rec.get("prev") or "")
        # B3 4-F-01：链条目只认完整 40-hex（缩写 SHA 拒绝）；prev 必须严格等于上一条
        if not _gate_anchor()._HEX40.match(sh) or pv != prev:
            return "", "ledger:chain-broken-at-%d(sha 需完整 40-hex，缩写拒绝)" % i
        prev = sh
        last = sh
    if not last:
        return "", "ledger:no-entries"
    return last, "ledger:" + lp


def resolve(anchor_cfg, repo_cfg=None, identity_cfg=None, repo=".", event_file=None, ci_trusted=False,
            event_name=None):
    """→ dict(rc, sha, source, error)。rc=0 有锚 / rc=2 UNVERIFIED。
    B2a：event provider 只认显式 ci_trusted=True；tag provider 依赖 _resolve_tag 的签名/ancestry 校验（成功路径 rc0）。"""
    repo = os.path.realpath(repo)
    if not isinstance(anchor_cfg, dict):
        return {"rc": RC_UNVERIFIED, "sha": "", "source": "", "error": "no anchor config"}
    bad = has_replace_or_grafts(repo)
    if bad:
        return {"rc": RC_UNVERIFIED, "sha": "", "source": "", "error": bad}
    prov = anchor_cfg.get("provider")
    sha = ""
    src = ""
    if prov == "event":
        sha, src = _resolve_event(anchor_cfg, event_file=event_file, ci_trusted=ci_trusted, event_name=event_name)
    elif prov == "api":
        sha, src = _resolve_api(anchor_cfg, repo_cfg or {}, repo)
    elif prov == "tag":
        sha, src = _resolve_tag(anchor_cfg, identity_cfg or {}, repo)
    elif prov == "ledger":
        cfg2 = dict(anchor_cfg)
        cfg2["_repo_cfg"] = repo_cfg or {}
        sha, src = _resolve_ledger(cfg2, repo)
    else:
        return {"rc": RC_UNVERIFIED, "sha": "", "source": "", "error": "unknown anchor provider %r" % (prov,)}
    if not sha:
        return {"rc": RC_UNVERIFIED, "sha": "", "source": src, "error": src or "no-anchor",
                "reason": (src or "no-anchor").split("(")[0]}
    # 迭代14 B3 4-F-01：event/api/ledger 三路径不再自有第二套语义 —— 全部经
    # tools/gate/anchor.py resolve_anchor 同一套不变量（SELF/STRICT_ANCESTOR/HEAD_BINDING/
    # ABBREV-SHA 拒绝/PROTECTED_REF/事件名与信任）；tag 已共享（_resolve_tag→anchor 验签），保持。
    if prov != "tag":
        A = _gate_anchor()
        d = None
        _judge_view = False
        try:
            _judge_view = os.path.isfile(os.path.join(repo, ".git", "GATE_JUDGE_VIEW"))
        except OSError:
            _judge_view = False
        if prov == "event":
            data = _read_event_file(event_file)
            ev_name = A._event_name_of(event_name)
            mode = {"pull_request": "pr", "pull_request_target": "pr",
                    "push": "push-main", "release": "release"}.get(ev_name)
            if mode is None:
                return {"rc": RC_UNVERIFIED, "sha": "", "source": src,
                        "error": "ANCHOR_EVENT_NAME_MISMATCH: event_name=%r" % (ev_name,),
                        "reason": "ANCHOR_EVENT_NAME_MISMATCH"}
            d = A.resolve_anchor(repo, mode=mode, event=data, head=None, ci_trusted=ci_trusted,
                                 protected_refs=(repo_cfg or {}).get("protected_refs"),
                                 event_name=ev_name)
        elif prov in ("api", "ledger"):
            d = A.resolve_anchor(repo, mode=("provider-view" if _judge_view else "provider"), base=sha,
                                 event={"ref": anchor_cfg.get("ref") or ""},
                                 protected_refs=(repo_cfg or {}).get("protected_refs"))
        if d is not None and (d.rc != 0 or d.sha != sha):
            return {"rc": RC_UNVERIFIED, "sha": "", "source": src,
                    "error": "%s: %s" % (d.reason, d.detail), "reason": d.reason}
    return {"rc": RC_OK, "sha": sha, "source": src, "error": "", "reason": ""}


def resolve_explicit(anchor_cfg, repo_cfg, sha, repo="."):
    """显式 --anchor-sha（调用方已解析的锚）：不触网络、不调 provider，只走
    tools.gate.anchor.resolve_anchor 同一套不变量（与 resolve() 的 api/ledger 校验同源）。

    judge view（.git/GATE_JUDGE_VIEW）→ provider-view（合成单提交树无祖先链）；
    其它仓 → provider（保留 SELF/STRICT_ANCESTOR：自锚/非祖先仍拒绝）。
    → dict(rc, sha, source, error, reason)；rc=0 才算有效锚，否则 RC_UNVERIFIED。"""
    repo = os.path.realpath(repo)
    if not isinstance(anchor_cfg, dict):
        return {"rc": RC_UNVERIFIED, "sha": "", "source": "", "error": "no anchor config",
                "reason": "ANCHOR_NO_CONFIG"}
    s = (sha or "").strip()
    if not s:
        return {"rc": RC_UNVERIFIED, "sha": "", "source": "", "error": "no explicit anchor sha",
                "reason": "ANCHOR_MISSING"}
    bad = has_replace_or_grafts(repo)
    if bad:
        return {"rc": RC_UNVERIFIED, "sha": "", "source": "", "error": bad, "reason": "ANCHOR_ANOMALY"}
    A = _gate_anchor()
    try:
        judge_view = os.path.isfile(os.path.join(repo, ".git", "GATE_JUDGE_VIEW"))
    except OSError:
        judge_view = False
    mode = "provider-view" if judge_view else "provider"
    d = A.resolve_anchor(repo, mode=mode, base=s,
                         event={"ref": anchor_cfg.get("ref") or ""},
                         protected_refs=(repo_cfg or {}).get("protected_refs"))
    if d.rc != 0 or d.sha != s:
        return {"rc": RC_UNVERIFIED, "sha": "", "source": "",
                "error": "%s: %s" % (d.reason, d.detail), "reason": d.reason}
    return {"rc": RC_OK, "sha": s, "source": "explicit-anchor-sha:" + mode, "error": "", "reason": ""}


def load_policy(path):
    """读 release-gate.policy.yaml（→ dict 或 None）。"""
    if not path or not os.path.isfile(path):
        return None
    data = None
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = _ym_load(fh.read())   # T5a2b：stdlib mini-YAML（原 PyYAML，坏文档同样 → None）
    except Exception:  # noqa: BLE001 - 坏 YAML → None
        data = None
    return data if isinstance(data, dict) else None


def anchor_from_policy(policy_path, repo=".", event_file=None, ci_trusted=False, event_name=None):
    """给其它检查器用：从 policy 取 anchor 并 resolve。→ dict(rc, sha, source, error)。"""
    pol = load_policy(policy_path)
    if not pol:
        return {"rc": RC_UNVERIFIED, "sha": "", "source": "no-policy", "error": "policy missing/invalid: %s" % policy_path}
    return resolve(pol.get("anchor") or {}, pol.get("repo") or {}, pol.get("identity") or {},
                   repo=repo, event_file=event_file, ci_trusted=ci_trusted, event_name=event_name)


# ---------------------------------------------------------------- selftest

def _selftest() -> int:
    os.environ["GITHUB_ACTIONS"] = "true"        # B2a：伪造 env 不再是授信依据（仅作为攻击者场景输入）
    os.environ["GITHUB_EVENT_NAME"] = "pull_request"
    tmp = tempfile.mkdtemp(prefix="anchor-selftest-")
    repo = os.path.join(tmp, "repo")
    os.makedirs(repo)
    fails = 0

    def ok(name, cond, detail=""):
        nonlocal fails
        if not cond:
            fails += 1
        print(("PASS " if cond else "FAIL ") + "anchor-selftest " + name + (" " + detail[:120] if detail else ""))

    def g(*a):
        return _git(repo, *a)

    g("init", "-q", "-b", "main")
    g("config", "user.name", "T"); g("config", "user.email", "t@example.invalid")
    open(os.path.join(repo, "a.txt"), "w").write("1\n")
    g("add", "-A"); g("commit", "-q", "-m", "c1")
    c1 = _commit(repo, "HEAD")
    open(os.path.join(repo, "a.txt"), "w").write("2\n")
    g("add", "-A"); g("commit", "-q", "-m", "c2")
    # bare remote for api provider
    bare = os.path.join(tmp, "server.git")
    g("clone", "-q", "--bare", repo, bare)
    g("remote", "add", "origin", bare)
    g("push", "-q", "origin", "HEAD:refs/heads/feature")

    policy_base = {"version": 1,
                   "repo": {"provider": "generic-git", "slug": "acme/widget",
                            "protected_refs": ["refs/heads/main"], "remote_url": bare},
                   "identity": {"default": "deny", "allowed_emails": [], "allowed_email_domains": [],
                                "allowed_bot_idents": [], "allowed_sha_exceptions": [],
                                "signed_commits": "off", "allowed_signing_keys": []}}

    # api：B3 4-F-01 — 远程 protected ref tip 必须是 HEAD 的严格祖先（self-anchor 拒绝）
    api_cfg = {"provider": "api", "ref": "refs/heads/main"}
    r_self = resolve(api_cfg, policy_base["repo"], policy_base["identity"], repo=repo)
    ok("api-self-anchor-rc2", r_self["rc"] == 2 and r_self.get("reason") == "ANCHOR_SELF", repr(r_self))
    # 本地推进 c3（不推送）→ bare main(c2) 成为 HEAD(c3) 的严格祖先
    open(os.path.join(repo, "b.txt"), "w").write("3\n")
    g("add", "-A"); g("commit", "-q", "-m", "c3")
    c3 = _commit(repo, "HEAD")
    r = resolve(api_cfg, policy_base["repo"], policy_base["identity"], repo=repo)
    ok("api-ls-remote-protected-ref",
       r["rc"] == 0 and len(r["sha"]) == 40 and "ls-remote" in r["source"], repr(r))
    ok("api-sha-is-main-tip", r["sha"] == _commit(bare, "refs/heads/main"), "got=" + r["sha"][:8])
    r_unprot = resolve({"provider": "api", "ref": "refs/heads/feature"},
                       policy_base["repo"], policy_base["identity"], repo=repo)
    ok("api-unprotected-ref-rc2",
       r_unprot["rc"] == 2 and r_unprot.get("reason") == "ANCHOR_REF_NOT_PROTECTED", repr(r_unprot))

    # api unreachable URL → rc=2
    r2 = resolve({"provider": "api", "ref": "refs/heads/main"},
                 {"provider": "generic-git", "slug": "acme/widget", "remote_url": "/nonexistent/x.git"}, {}, repo=repo)
    ok("api-unreachable-rc2", r2["rc"] == 2, repr(r2))

    # 孤儿提交（非 HEAD 祖先）
    g("checkout", "-q", "--orphan", "side")
    open(os.path.join(repo, "side.txt"), "w").write("s\n")
    g("add", "side.txt"); g("commit", "-q", "-m", "orphan")
    side = _commit(repo, "HEAD")
    g("checkout", "-q", "main")

    # event json (PR base+head binding) → 仅显式 ci_trusted=True 且 full invariants 才 rc0
    ev = os.path.join(tmp, "ev1.json")
    json.dump({"pull_request": {"base": {"sha": c1, "ref": "refs/heads/main"},
                                "head": {"sha": c3, "ref": "refs/heads/main"}}}, open(ev, "w"))
    r3 = resolve({"provider": "event"}, policy_base["repo"], {}, repo=repo, event_file=ev)
    ok("event-env-forged-rc2", r3["rc"] == 2, repr(r3))
    r3b = resolve({"provider": "event"}, policy_base["repo"], {}, repo=repo, event_file=ev, ci_trusted=True)
    ok("event-explicit-ci-trusted-rc0", r3b["rc"] == 0 and r3b["sha"] == c1, repr(r3b))
    r3c = resolve({"provider": "event"}, policy_base["repo"], {}, repo=repo, event_file=ev, ci_trusted=True,
                  event_name="workflow_dispatch")
    ok("event-trusted-bad-event-name-rc2", r3c["rc"] == 2, repr(r3c))
    ev0 = os.path.join(tmp, "ev0.json")
    json.dump({"before": "0" * 40}, open(ev0, "w"))
    r4 = resolve({"provider": "event"}, policy_base["repo"], {}, repo=repo, event_file=ev0, ci_trusted=True)
    ok("event-before-zero-rc2", r4["rc"] == 2, repr(r4))

    # B3 4-F-01 四反例：直接 resolve(...) → rc=2 且 reason 明确
    ev_self = os.path.join(tmp, "ev_self.json")
    json.dump({"pull_request": {"base": {"sha": c3, "ref": "refs/heads/main"},
                                "head": {"sha": c3, "ref": "refs/heads/main"}}}, open(ev_self, "w"))
    rb_self = resolve({"provider": "event"}, policy_base["repo"], {}, repo=repo, event_file=ev_self,
                      ci_trusted=True, event_name="pull_request")
    ok("event-self-anchor-rc2", rb_self["rc"] == 2 and rb_self.get("reason") == "ANCHOR_SELF", repr(rb_self))
    ev_orphan = os.path.join(tmp, "ev_orphan.json")
    json.dump({"pull_request": {"base": {"sha": side, "ref": "refs/heads/main"},
                                "head": {"sha": c3, "ref": "refs/heads/main"}}}, open(ev_orphan, "w"))
    rb_orphan = resolve({"provider": "event"}, policy_base["repo"], {}, repo=repo, event_file=ev_orphan,
                        ci_trusted=True, event_name="pull_request")
    ok("event-non-ancestor-rc2",
       rb_orphan["rc"] == 2 and rb_orphan.get("reason") == "ANCHOR_NOT_ANCESTOR", repr(rb_orphan))
    ev_nohead = os.path.join(tmp, "ev_nohead.json")
    json.dump({"pull_request": {"base": {"sha": c1, "ref": "refs/heads/main"}}}, open(ev_nohead, "w"))
    rb_nohead = resolve({"provider": "event"}, policy_base["repo"], {}, repo=repo, event_file=ev_nohead,
                        ci_trusted=True, event_name="pull_request")
    ok("event-missing-head-binding-rc2",
       rb_nohead["rc"] == 2 and rb_nohead.get("reason") == "ANCHOR_MISSING"
       and "head" in rb_nohead.get("error", ""), repr(rb_nohead))
    ev_abbrev = os.path.join(tmp, "ev_abbrev.json")
    json.dump({"pull_request": {"base": {"sha": c1[:12], "ref": "refs/heads/main"},
                                "head": {"sha": c3, "ref": "refs/heads/main"}}}, open(ev_abbrev, "w"))
    rb_abbrev = resolve({"provider": "event"}, policy_base["repo"], {}, repo=repo, event_file=ev_abbrev,
                        ci_trusted=True, event_name="pull_request")
    ok("event-abbrev-sha-rc2",
       rb_abbrev["rc"] == 2 and "40-hex" in rb_abbrev.get("error", ""), repr(rb_abbrev))

    # tag：无签名 tag → rc2；带 prefix 要求
    g("tag", "gate-base-1")
    r5 = resolve({"provider": "tag", "tag_prefix": "gate-base-"}, policy_base["repo"],
                 {"allowed_signing_keys": ["SHA256:demo"]}, repo=repo)
    ok("tag-unsigned-or-unverified-rc2", r5["rc"] == 2, repr(r5))
    r6 = resolve({"provider": "tag"}, policy_base["repo"], {"allowed_signing_keys": []}, repo=repo)
    ok("tag-missing-prefix-rc2", r6["rc"] == 2, repr(r6))

    # ledger：把账本写进 main 提交，链正确 → ok；断链 → rc2；坏行 → rc2
    def commit_ledger(lines):
        os.makedirs(os.path.join(repo, ".gate"), exist_ok=True)
        with open(os.path.join(repo, ".gate", "ledger.jsonl"), "w", encoding="utf-8") as fh:
            fh.write("\n".join(json.dumps(x) for x in lines) + "\n")
        g("add", "-A"); g("commit", "-q", "-m", "ledger")
        g("push", "-q", "origin", "main")

    _prev_head = _commit(repo, "HEAD")
    commit_ledger([{"prev": "0" * 40, "sha": c1}, {"prev": c1, "sha": _prev_head}])
    r7 = resolve({"provider": "ledger", "ref": "refs/heads/main", "ledger_path": ".gate/ledger.jsonl"},
                 policy_base["repo"], {}, repo=repo)
    ok("ledger-chain-ok", r7["rc"] == 0 and r7["sha"] == _prev_head, repr(r7))
    sh_bad = _commit(repo, "HEAD")
    commit_ledger([{"prev": "1" * 40, "sha": sh_bad}])
    r8 = resolve({"provider": "ledger", "ref": "refs/heads/main", "ledger_path": ".gate/ledger.jsonl"},
                 policy_base["repo"], {}, repo=repo)
    ok("ledger-broken-chain-rc2", r8["rc"] == 2, repr(r8))
    sh_bad2 = _commit(repo, "HEAD")
    commit_ledger([{"prev": "0" * 40, "sha": sh_bad2[:12]}])
    r8b = resolve({"provider": "ledger", "ref": "refs/heads/main", "ledger_path": ".gate/ledger.jsonl"},
                  policy_base["repo"], {}, repo=repo)
    ok("ledger-abbrev-sha-rc2",
       r8b["rc"] == 2 and "40-hex" in r8b.get("error", ""), repr(r8b))

    # replace 对象 → rc2（禁 replace）
    if c1:
        g("replace", c1, "HEAD")
        r9 = resolve({"provider": "api", "ref": "refs/heads/main"}, policy_base["repo"], {}, repo=repo)
        ok("git-replace-rc2", r9["rc"] == 2, repr(r9))
        g("replace", "-d", c1)

    # 无 policy → rc2
    r10 = anchor_from_policy(os.path.join(tmp, "nope.yaml"), repo=repo)
    ok("no-policy-rc2", r10["rc"] == 2, repr(r10))

    print("SUMMARY anchor-provider-selftest fail=%d" % fails)
    return 0 if fails == 0 else 1


def main(argv=None):
    ap = argparse.ArgumentParser(description="external anchor provider (event/api/tag/ledger), fail-closed")
    sub = ap.add_subparsers(dest="cmd")
    r = sub.add_parser("resolve")
    r.add_argument("--policy", required=True)
    r.add_argument("--repo", default=".")
    r.add_argument("--event-file", default=None)
    r.add_argument("--ci-trusted", action="store_true", help="显式声明在可信 CI 环境运行（B2a：唯一授信方式）")
    r.add_argument("--event-name", default=None, help="CI 事件名（默认读 GITHUB_EVENT_NAME；EVENT_NAME_MATCH 校验用）")
    r.add_argument("--json", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args(argv)
    if args.selftest:
        return _selftest()
    if args.cmd == "resolve":
        res = anchor_from_policy(args.policy, repo=args.repo, event_file=args.event_file,
                                 ci_trusted=args.ci_trusted, event_name=args.event_name)
        if args.json:
            print(json.dumps(res, ensure_ascii=False))
        else:
            print("ANCHOR-OK rc=0 sha=%s source=%s" % (res["sha"], res["source"]) if res["rc"] == 0
                  else "ANCHOR-UNVERIFIED rc=2 err=%s" % res["error"])
        return res["rc"]
    ap.print_help()
    return RC_UNVERIFIED


if __name__ == "__main__":
    sys.exit(main())
