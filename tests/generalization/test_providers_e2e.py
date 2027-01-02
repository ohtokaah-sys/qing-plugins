#!/usr/bin/env python3
"""迭代10-T3-fix：合成仓里的 anchor provider 端到端（event / api / tag / ledger）。

不是 selftest 的进程内 fixture：每个 provider 都建一个临时 git 仓 + release-gate.policy.yaml，
走真实文件 + 真 git 对象，调用 anchor_from_policy() 记录 rc/sha。
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.normpath(os.path.join(HERE, "..", "..", "tools"))
if TOOLS not in sys.path:
    sys.path.append(TOOLS)
import anchor_provider as ap  # noqa: E402

GIT_ENV = dict(os.environ)
GIT_ENV["GIT_NO_REPLACE_OBJECTS"] = "1"
# 迭代10 T7-fix：CI runner 无 global git identity → 子进程显式带合成身份（不依赖本机 git config）
GIT_ENV.setdefault("GIT_AUTHOR_NAME", "CI Bot")
GIT_ENV.setdefault("GIT_AUTHOR_EMAIL", "ci-bot@acme.example")
GIT_ENV.setdefault("GIT_COMMITTER_NAME", "CI Bot")
GIT_ENV.setdefault("GIT_COMMITTER_EMAIL", "ci-bot@acme.example")


def g(repo, *args):
    r = subprocess.run(["git", "-C", repo] + list(args), capture_output=True, text=True, env=GIT_ENV)
    return r.returncode, r.stdout.strip(), r.stderr.strip()


def mk_repo(base, name):
    repo = os.path.join(base, name)
    os.makedirs(repo, exist_ok=True)
    g(repo, "init", "-q", "-b", "main")
    g(repo, "config", "user.email", "ci@acme.example")
    g(repo, "config", "user.name", "ci")
    return repo


def commit(repo, msg):
    g(repo, "add", "-A")
    rc, out, err = g(repo, "commit", "-q", "-m", msg)
    if rc != 0:
        raise RuntimeError("commit failed: %s" % err)
    return g(repo, "rev-parse", "HEAD")[1]


def write_policy(repo, anchor, provider="local-git", slug="acme-a/widget", remote_url=None,
                 allowed_keys=None):
    pol = {
        "version": 1,
        "repo": {"provider": provider, "slug": slug, "protected_refs": ["refs/heads/main"],
                 "remote_url": remote_url},
        "anchor": anchor,
        "identity": {"default": "deny", "allowed_emails": [], "allowed_email_domains": [],
                     "allowed_bot_idents": [], "allowed_sha_exceptions": [],
                     "signed_commits": "off", "allowed_signing_keys": list(allowed_keys or [])},
        "scope": {"auto_discover": True, "include": ["**/*.py"], "exclude": [], "name_aliases": []},
        "ratchet": {"source": "anchor"},
        "verdicts": {"unverified_exit_code": 2},
    }
    open(os.path.join(repo, "release-gate.policy.yaml"), "w", encoding="utf-8").write(
        json.dumps(pol, indent=1))
    return os.path.join(repo, "release-gate.policy.yaml")


def resolve(policy_path, repo, **kw):
    return ap.anchor_from_policy(policy_path, repo=repo, **kw)


def main():
    import tempfile
    base = tempfile.mkdtemp(prefix="t3fix-e2e-")
    out, ok = [], True

    def rec(name, cond, detail):
        nonlocal ok
        ok = ok and cond
        out.append(("PASS " if cond else "FAIL ") + name + " " + detail)
        print(out[-1])

    # 1) event provider：临时 event JSON 的 pull_request.base.sha
    r1 = mk_repo(base, "ev")
    open(os.path.join(r1, "a.py"), "w").write("x = 1\n")
    c1 = commit(r1, "base")
    open(os.path.join(r1, "a.py"), "w").write("x = 2\n")
    c2 = commit(r1, "head")
    ev = os.path.join(base, "event.json")
    json.dump({"pull_request": {"base": {"sha": c1, "ref": "refs/heads/main"},
                                "head": {"sha": c2}}}, open(ev, "w"))
    p1 = write_policy(r1, {"provider": "event", "ref": "refs/heads/main", "tag_prefix": None,
                           "ledger_path": None, "bootstrap_tag": None})
    old_ci = {k: os.environ.get(k) for k in ("GITHUB_EVENT_PATH", "GITHUB_ACTIONS", "GITHUB_EVENT_NAME")}
    os.environ["GITHUB_EVENT_PATH"] = ev
    os.environ["GITHUB_ACTIONS"] = "true"
    os.environ["GITHUB_EVENT_NAME"] = "pull_request"
    r = resolve(p1, r1)
    rec("event-env-forged-rc2", r.get("rc") == 2, repr(r)[:180])
    r = resolve(p1, r1, ci_trusted=True)
    rec("event-pr-base", r.get("rc") == 0 and r.get("sha") == c1, repr(r)[:180])
    json.dump({"pull_request": {"base": {"sha": "0" * 40}}}, open(ev, "w"))
    r = resolve(p1, r1, ci_trusted=True)
    rec("event-zero-rc2", r.get("rc") == 2, repr(r)[:160])
    for k, v in old_ci.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v

    # 2) api provider：local bare(file://) 作为受保护服务端
    r2 = mk_repo(base, "apisrc")
    open(os.path.join(r2, "a.py"), "w").write("x = 1\n")
    commit(r2, "c1")
    origin = os.path.join(base, "origin.git")
    subprocess.run(["git", "init", "-q", "--bare", "-b", "main", origin], check=True)
    g(r2, "remote", "add", "origin", "file://" + origin)
    g(r2, "push", "-q", "origin", "main")
    r2c = os.path.join(base, "apiclone")
    subprocess.run(["git", "clone", "-q", "file://" + origin, r2c], check=True)
    open(os.path.join(r2c, "a.py"), "w").write("x = 2\n")
    tip = commit(r2c, "local-advance")
    p2 = write_policy(r2c, {"provider": "api", "ref": "refs/heads/main", "tag_prefix": None,
                            "ledger_path": None, "bootstrap_tag": None},
                      remote_url="file://" + origin)
    r = resolve(p2, r2c)
    want = subprocess.run(["git", "-C", origin, "rev-parse", "refs/heads/main"],
                          capture_output=True, text=True).stdout.strip()
    rec("api-file-origin", r.get("rc") == 0 and r.get("sha") == want and r.get("sha") != tip,
        repr(r)[:200])
    p2bad = write_policy(r2c, {"provider": "api", "ref": "refs/heads/main", "tag_prefix": None,
                               "ledger_path": None, "bootstrap_tag": None},
                         remote_url="file://" + os.path.join(base, "nonexistent.git"))
    r = resolve(p2bad, r2c)
    rec("api-unreachable-rc2", r.get("rc") == 2, repr(r)[:160])

    # 3) tag provider：有 tag 但无签名 → rc=2（不认未验签 tag）
    r3 = mk_repo(base, "tgsrc")
    open(os.path.join(r3, "a.py"), "w").write("x = 1\n")
    ct = commit(r3, "tagged")
    g(r3, "tag", "rel-1.0")
    p3 = write_policy(r3, {"provider": "tag", "ref": "refs/heads/main", "tag_prefix": "rel-",
                           "ledger_path": None, "bootstrap_tag": None})
    r = resolve(p3, r3)
    rec("tag-unsigned-rc2", r.get("rc") == 2, repr(r)[:160])

    # 3b) tag provider（B2b 7-N04）：签名 tag 走 tools/gate/anchor.py 唯一实现 → rc=0
    root_dir = os.path.normpath(os.path.join(HERE, "..", ".."))
    if root_dir not in sys.path:
        sys.path.append(root_dir)
    from tools.gate._tagtest import TestSigner
    signer = TestSigner()
    old_gh = os.environ.get("GNUPGHOME")
    os.environ["GNUPGHOME"] = signer.home
    try:
        r3b = mk_repo(base, "tgsrc-signed")
        open(os.path.join(r3b, "a.py"), "w").write("x = 1\n")
        ct3 = commit(r3b, "tagged-signed")
        signer.sign_tag(r3b, "rel-1.0", ct3)
        p3b = write_policy(r3b, {"provider": "tag", "ref": "refs/heads/main", "tag_prefix": "rel-",
                                 "ledger_path": None, "bootstrap_tag": None},
                           allowed_keys=[signer.fingerprint])
        r = resolve(p3b, r3b)
        rec("tag-signed-rc0", r.get("rc") == 0 and r.get("sha") == ct3
            and str(r.get("source") or "").startswith("tag:rel-1.0+key:"), repr(r)[:200])
        rec("tag-provider-shared-gate-anchor-impl",
            not hasattr(ap, "_validsig_fps") and not hasattr(ap, "_FP_FULL")
            and ap._gate_anchor().signed_tag_anchor is not None, "")
    finally:
        if old_gh is None:
            os.environ.pop("GNUPGHOME", None)
        else:
            os.environ["GNUPGHOME"] = old_gh
        signer.close()

    # 4) ledger provider：append-only 链（prev→sha）取末条
    r4 = mk_repo(base, "lg")
    open(os.path.join(r4, "a.py"), "w").write("x = 1\n")
    l1 = commit(r4, "c1")
    os.makedirs(os.path.join(r4, ".gate"), exist_ok=True)
    open(os.path.join(r4, "a.py"), "w").write("x = 2\n")
    l2 = commit(r4, "c2")
    with open(os.path.join(r4, ".gate", "ledger.jsonl"), "w", encoding="utf-8") as fh:
        fh.write(json.dumps({"prev": "0" * 40, "sha": l1}) + "\n")
        fh.write(json.dumps({"prev": l1, "sha": l2}) + "\n")
    commit(r4, "ledger")
    origin4 = os.path.join(base, "ledger-origin.git")
    subprocess.run(["git", "init", "-q", "--bare", "-b", "main", origin4], check=True)
    g(r4, "remote", "add", "origin", "file://" + origin4)
    g(r4, "push", "-q", "origin", "main")
    p4 = write_policy(r4, {"provider": "ledger", "ref": "refs/heads/main", "tag_prefix": None,
                           "ledger_path": ".gate/ledger.jsonl", "bootstrap_tag": None},
                      remote_url="file://" + origin4)
    r = resolve(p4, r4)
    rec("ledger-chain-end", r.get("rc") == 0 and r.get("sha") == l2, repr(r)[:180])

    print("SUMMARY providers-e2e ok=%s cases=%d" % (ok, len(out)))
    return 0 if ok else 1


if __name__ == "__main__":
    import pathlib as _pl
    _d = _pl.Path(__file__).resolve().parent
    while not (_d / "tools" / "gate" / "step_result.py").exists() and _d != _d.parent:
        _d = _d.parent
    _tp = str(_d / "tools")
    if _tp not in sys.path:
        sys.path.append(_tp)
    from gate.step_result import emit_step_from_rc
    sys.exit(emit_step_from_rc("generalization", main(), total=1))
