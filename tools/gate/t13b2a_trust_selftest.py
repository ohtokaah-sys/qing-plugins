#!/usr/bin/env python3
"""t13b2a_trust_selftest.py — 迭代13 B2a 夹具：信任判定 / allowed-key 精确 fingerprint / tag provider 成功路径。

覆盖：
- 2-P1-01：GITHUB_ACTIONS=true + GITHUB_EVENT_NAME 环境变量伪造不得授信（默认 local_only/UNVERIFIED）；
  只有显式 ci_trusted=True 才信任。
- 5-N2：显式 ci_trusted=True 不能绕过 event-name 合法性（EVENT_NAME_MATCH 独立不变量）。
- 2-P1-02：allowed_signing_keys 只认完整 40/64 hex fingerprint（VALIDSIG），攻击者 UID 含 allowed 后缀/全文 → 必拒。
- 2-P1-03 / 4-P1-02：anchor_provider tag provider 合法签名 tag → rc0（成功正例）；无签名/错 key → rc2。
"""
import importlib
import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if ROOT not in sys.path:
    sys.path.append(ROOT)

from tools.gate import anchor as A  # noqa: E402
from tools.gate._tagtest import TestSigner  # noqa: E402

AP = importlib.import_module("tools.anchor_provider")

FAILS = []


def ok(name, cond, extra=""):
    print(("PASS " if cond else "FAIL ") + name + ((" " + extra) if extra else ""))
    if not cond:
        FAILS.append(name)


def git(repo, *args):
    r = subprocess.run(["git", "-C", repo, "-c", "user.name=Fixture", "-c", "user.email=f@example.invalid",
                        *args], capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise RuntimeError("git %s failed: %s %s" % (args, r.stdout, r.stderr))
    return r.stdout.strip()


def make_repo(tmp):
    repo = os.path.join(tmp, "repo")
    os.makedirs(repo)
    git(repo, "init", "-q", "-b", "main")
    with open(os.path.join(repo, "a.txt"), "w") as f:
        f.write("1\n")
    git(repo, "add", "a.txt")
    git(repo, "commit", "-q", "-m", "c1")
    c1 = git(repo, "rev-parse", "HEAD")
    with open(os.path.join(repo, "b.txt"), "w") as f:
        f.write("2\n")
    git(repo, "add", "b.txt")
    git(repo, "commit", "-q", "-m", "c2")
    c2 = git(repo, "rev-parse", "HEAD")
    return repo, c1, c2


def with_gnupghome(home):
    old = os.environ.get("GNUPGHOME")
    os.environ["GNUPGHOME"] = home

    class _Ctx:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            if old is None:
                os.environ.pop("GNUPGHOME", None)
            else:
                os.environ["GNUPGHOME"] = old
    return _Ctx()


def main():
    tmp = tempfile.mkdtemp(prefix="t13-b2a-")
    legit = TestSigner()
    attacker = TestSigner(uid="Evil %s <evil@example.invalid>" % legit.fingerprint)
    try:
        repo, c1, c2 = make_repo(tmp)
        pr_ev = {"pull_request": {"base": {"sha": c1, "ref": "main"}, "head": {"sha": c2}}}
        push_ev = {"before": c1, "after": c2, "ref": "refs/heads/main"}

        # 攻击者伪造 CI env（旧实现据此授信）
        old_actions = os.environ.get("GITHUB_ACTIONS")
        old_event_name = os.environ.get("GITHUB_EVENT_NAME")
        os.environ["GITHUB_ACTIONS"] = "true"
        os.environ["GITHUB_EVENT_NAME"] = "pull_request"
        try:
            r = A.resolve_anchor(repo, mode="pr", event=pr_ev)
            ok("anchor-env-forged-pr-rc2", r.rc == 2 and r.reason == "ANCHOR_EVENT_UNTRUSTED", repr(r))
            os.environ["GITHUB_EVENT_NAME"] = "push"
            r = A.resolve_anchor(repo, mode="push-main", event=push_ev)
            ok("anchor-env-forged-push-rc2", r.rc == 2 and r.reason == "ANCHOR_EVENT_UNTRUSTED", repr(r))
            os.environ["GITHUB_EVENT_NAME"] = "pull_request"

            # 显式 ci_trusted=True + 合法事件名 → rc0
            r = A.resolve_anchor(repo, mode="pr", event=pr_ev, ci_trusted=True, event_name="pull_request")
            ok("anchor-pr-explicit-trusted-rc0", r.rc == 0 and r.sha == c1, repr(r))

            # 5-N2：显式 trust 不能绕过事件名不变量
            r = A.resolve_anchor(repo, mode="pr", event=pr_ev, ci_trusted=True, event_name="workflow_dispatch")
            ok("anchor-pr-trusted-bad-event-name-rc2", r.rc == 2 and r.reason == "ANCHOR_EVENT_NAME_MISMATCH", repr(r))
            # B8 原场景：mode=push-main, event_name=workflow_dispatch, --ci-trusted → 修前 rc0，修后 rc2
            r = A.resolve_anchor(repo, mode="push-main", event=push_ev, ci_trusted=True, event_name="workflow_dispatch")
            ok("anchor-push-B8-event-name-rc2", r.rc == 2 and r.reason == "ANCHOR_EVENT_NAME_MISMATCH", repr(r))
            r = A.resolve_anchor(repo, mode="push-main", event=push_ev, ci_trusted=True, event_name="push")
            ok("anchor-push-explicit-trusted-rc0", r.rc == 0 and r.sha == c1, repr(r))
            # 未给 event_name 时读 GITHUB_EVENT_NAME（此处 env=pull_request，push-main 不匹配 → rc2）
            r = A.resolve_anchor(repo, mode="push-main", event=push_ev, ci_trusted=True)
            ok("anchor-push-env-event-name-mismatch-rc2",
               r.rc == 2 and r.reason == "ANCHOR_EVENT_NAME_MISMATCH", repr(r))

            # anchor_provider：event provider 同口径
            evf = os.path.join(tmp, "pr_event.json")
            with open(evf, "w") as f:
                json.dump(pr_ev, f)
            repo_cfg = {"slug": "acme/widget", "remote_url": "/nonexistent/x.git"}
            rp = AP.resolve({"provider": "event"}, repo_cfg, {}, repo=repo, event_file=evf)
            ok("provider-event-env-forged-rc2", rp["rc"] == 2, repr(rp))
            rp = AP.resolve({"provider": "event"}, repo_cfg, {}, repo=repo, event_file=evf, ci_trusted=True)
            ok("provider-event-explicit-trusted-rc0", rp["rc"] == 0 and rp["sha"] == c1, repr(rp))
            rp = AP.resolve({"provider": "event"}, repo_cfg, {}, repo=repo, event_file=evf, ci_trusted=True,
                            event_name="workflow_dispatch")
            ok("provider-event-trusted-bad-event-name-rc2", rp["rc"] == 2, repr(rp))
        finally:
            if old_actions is None:
                os.environ.pop("GITHUB_ACTIONS", None)
            else:
                os.environ["GITHUB_ACTIONS"] = old_actions
            if old_event_name is None:
                os.environ.pop("GITHUB_EVENT_NAME", None)
            else:
                os.environ["GITHUB_EVENT_NAME"] = old_event_name

        # ---------------- tag allowed-key 精确 fingerprint ----------------
        os.environ["GITHUB_EVENT_NAME"] = "release"
        try:
            policy_legit = {"identity": {"allowed_signing_keys": [legit.fingerprint]},
                            "anchor": {"provider": "tag", "tag_prefix": "rel-"}}
            # 合法 key 正例：anchor.py _tag_signed_allowed + release 模式
            with with_gnupghome(legit.home):
                legit.sign_tag(repo, "rel-1.0", c1)
                legit.sign_tag(repo, "rel-2.0", c2)
                ok_sig, why = A._tag_signed_allowed(repo, "rel-2.0", policy_legit)
                ok("anchor-tag-legit-key-allowed", ok_sig, why)
                rel_ev = {"release": {"tag_name": "rel-2.0", "target_commitish": c2}, "ref": "refs/tags/rel-2.0"}
                r = A.resolve_anchor(repo, mode="release", event=rel_ev, ci_trusted=True,
                                     policy_raw=policy_legit, event_name="release")
                ok("anchor-release-legit-signed-rc0", r.rc == 0 and r.sha == c1, repr(r))

            # 攻击者 UID 含 allowed 完整 fp（旧实现 `k in out.upper()` / `k[-16:] in out.upper()` 被骗）
            repo2, d1, d2 = make_repo(tmp + "/atk")
            with with_gnupghome(attacker.home):
                attacker.sign_tag(repo2, "rel-1.0", d1)
                attacker.sign_tag(repo2, "rel-2.0", d2)
                ok_sig, why = A._tag_signed_allowed(repo2, "rel-2.0", policy_legit)
                ok("anchor-tag-uid-suffix-spoof-denied", (not ok_sig) and why == "tag-key-not-allowed", why)
                ok_sig2, _ = A._tag_signed_allowed(repo2, "rel-2.0",
                                                   {"identity": {"allowed_signing_keys": [legit.fingerprint[-16:]]}})
                ok("anchor-tag-partial-allowed-entry-rejected", not ok_sig2)
                rel_ev2 = {"release": {"tag_name": "rel-2.0"}, "ref": "refs/tags/rel-2.0"}
                r = A.resolve_anchor(repo2, mode="release", event=rel_ev2, ci_trusted=True,
                                     policy_raw=policy_legit, event_name="release")
                ok("anchor-release-spoofed-key-rc2", r.rc == 2 and r.reason == "ANCHOR_TAG_UNTRUSTED", repr(r))
                # anchor_provider tag provider：攻击者 UID 含 allowed fp → rc2
                tp = AP.resolve(policy_legit["anchor"], {"slug": "acme/widget"}, policy_legit["identity"], repo=repo2)
                ok("provider-tag-attacker-uid-spoof-rc2", tp["rc"] == 2, repr(tp))

            # anchor_provider tag provider：合法签名 → rc0（2-P1-03/4-P1-02 修前永久 rc2）
            with with_gnupghome(legit.home):
                tp = AP.resolve(policy_legit["anchor"], {"slug": "acme/widget"}, policy_legit["identity"], repo=repo)
                ok("provider-tag-signed-ok-rc0",
                   tp["rc"] == 0 and tp["sha"] in (c1, c2) and tp["source"].startswith("tag:")
                   and "+key:" + legit.fingerprint.upper() in tp["source"], repr(tp))

            # 无签名 tag → rc2（保持）
            repo3, e1, e2 = make_repo(tmp + "/unsigned")
            git(repo3, "tag", "rel-1.0", e1)
            git(repo3, "tag", "rel-2.0", e2)
            with with_gnupghome(legit.home):
                tp = AP.resolve(policy_legit["anchor"], {"slug": "acme/widget"}, policy_legit["identity"], repo=repo3)
                ok("provider-tag-unsigned-rc2", tp["rc"] == 2, repr(tp))
                ok_sig, why = A._tag_signed_allowed(repo3, "rel-2.0", policy_legit)
                ok("anchor-tag-unsigned-denied", (not ok_sig) and why == "tag-unsigned-or-bad-signature", why)
        finally:
            os.environ.pop("GITHUB_EVENT_NAME", None)
    finally:
        legit.close()
        attacker.close()
        shutil.rmtree(tmp, ignore_errors=True)

    print("SUMMARY t13b2a-trust-selftest fail=%d" % len(FAILS))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
