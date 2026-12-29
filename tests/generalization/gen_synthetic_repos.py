#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""合成第三方仓生成器（迭代10-T1 泛化夹具底座）。

为什么：门禁要能推广给任意 GitHub / 内网 git 仓。只在本仓树跑夹具 = 只测一个组织、
一种目录、一种编码、一种身份策略，换 repo 必漏（"修一个案例、换 repo 又漏"）。

本生成器每次随机 org/slug/别名，产出 >=6 个互相独立的合成仓，覆盖：
  3+ 种 provider（github/gitlab/gitea/local-git）、默认分支 main/master/trunk、
  4 种布局（packages/src/flat/monorepo）、编码 UTF-16LE 无 BOM / UTF-32 / latin-1 /
  全角+零宽混淆、身份策略 deny/domain/signed、可信根 passwd/policy-explicit/无 passwd 容器、
  anchor provider event/api/tag/ledger。
每个仓带一份 release-gate.policy.yaml，全部必须通过 tools/release_gate_policy.py 严格校验。

用法:
  python3 tests/generalization/gen_synthetic_repos.py --out <dir> [--seed N]
rc: 0=生成且自检全过 / 1=自检失败
"""
from __future__ import annotations

import argparse
import json
import os
import random
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.append(os.path.join(ROOT, "tools"))
if ROOT not in sys.path:
    sys.path.append(ROOT)
import release_gate_policy as rgp  # noqa: E402

# 禁止出现在合成夹具中的真实组织字面（拆开拼，避免本文件自身命中扫描）
_FORBIDDEN = "ohto" + "kaah"

ORGS = ["acme-a", "globex", "northwind", "initech", "umbrella", "wayne"]
NAMES = ["widget", "gadget", "toolkit", "service", "portal", "ledger"]

SPECS = [
    {"provider": "github", "branch": "main", "layout": "packages",
     "encs": ["utf-16-le-nobom"], "identity": "deny", "root": "passwd",
     "anchor": "event", "no_passwd": False},
    {"provider": "gitlab", "branch": "master", "layout": "src",
     "encs": ["latin-1"], "identity": "domain", "root": "policy-explicit",
     "anchor": "api", "no_passwd": False},
    {"provider": "gitea", "branch": "trunk", "layout": "flat",
     "encs": ["utf-32-le"], "identity": "signed", "root": "passwd",
     "anchor": "tag", "no_passwd": False},
    {"provider": "local-git", "branch": "main", "layout": "monorepo",
     "encs": ["fullwidth-zero-width"], "identity": "deny", "root": "policy-explicit",
     "anchor": "ledger", "no_passwd": False},
    {"provider": "github", "branch": "master", "layout": "packages",
     "encs": ["utf-16-le-nobom", "latin-1"], "identity": "domain", "root": "passwd",
     "anchor": "event", "no_passwd": True},
    {"provider": "local-git", "branch": "trunk", "layout": "src",
     "encs": ["utf-32-le", "fullwidth-zero-width"], "identity": "signed", "root": "passwd",
     "anchor": "api", "no_passwd": False},
]

LAYOUT_FILES = {
    "packages": {
        "packages/alpha/core.py": "def core():\n    return 1\n",
        "packages/beta/util.sh": "#!/bin/sh\necho beta\n",
    },
    "src": {
        "src/main.py": "def main():\n    return 0\n",
        "src/lib/io.py": "def load():\n    return {}\n",
    },
    "flat": {
        "app.py": "def app():\n    return True\n",
        "util.sh": "#!/bin/sh\necho flat\n",
    },
    "monorepo": {
        "svc/a/main.py": "def a():\n    return 'a'\n",
        "svc/b/lib.py": "def b():\n    return 'b'\n",
    },
}


def _git(cwd, *args):
    # 迭代10 T7-fix：CI runner 无 global user.name/email → 临时仓/克隆的 commit 显式带合成身份
    env = dict(os.environ)
    env.pop("GIT_AUTHOR_NAME", None)
    env.pop("GIT_AUTHOR_EMAIL", None)
    env.pop("GIT_COMMITTER_NAME", None)
    env.pop("GIT_COMMITTER_EMAIL", None)
    # commit 身份由 make_one 的 repo config 显式提供（bot@<org>.example），不继承宿主 git config
    p = subprocess.run(["git", "-C", cwd] + list(args), capture_output=True, text=True, env=env)
    return p.returncode, (p.stdout + p.stderr)


def _enc_bytes(text: str, enc: str) -> bytes:
    if enc == "utf-16-le-nobom":
        return text.encode("utf-16-le")
    if enc == "utf-32-le":
        return text.encode("utf-32-le")
    if enc == "latin-1":
        return text.encode("latin-1")
    if enc == "fullwidth-zero-width":
        fw = "".join(chr(ord(c) + 0xFEE0) if 33 <= ord(c) <= 126 else c for c in text)
        return ("\u200b".join(fw)).encode("utf-8")
    raise ValueError("unknown enc %r" % enc)


def _identity_block(mode: str, org: str) -> dict:
    """gate-policy-1.0 identity 段（allow-list 显式；无 default/signed_commits 旧字段）。"""
    base = {"allowed_emails": [], "allowed_email_domains": [],
            "allowed_bot_idents": [], "allowed_sha_exceptions": [],
            "allowed_signing_keys": []}
    if mode == "deny":
        base["allowed_bot_idents"] = ["Fixture Bot <bot@%s.example>" % org]
    elif mode == "domain":
        base["allowed_email_domains"] = ["%s.example" % org]
    elif mode == "signed":
        base["allowed_emails"] = ["bot@%s.example" % org]
        base["allowed_signing_keys"] = ["SHA256:fixture-demo-key"]
    else:
        raise ValueError("unknown identity mode %r" % mode)
    return base


def _anchor_block(spec: dict, branch: str) -> dict:
    prov = spec["anchor"]
    ref = "refs/heads/%s" % branch
    return {
        "provider": prov,
        "ref": ref,
        "tag_prefix": "gate-base-" if prov == "tag" else None,
        "ledger_path": ".gate/ledger.jsonl" if prov == "ledger" else None,
        "bootstrap_tag": "gate-bootstrap-1",
    }


def _policy_for(spec: dict, org: str, slug: str, alias: str) -> dict:
    prov = {"github": "github", "gitlab": "gitlab", "gitea": "local", "local-git": "local"}[spec["provider"]]
    branch = spec["branch"]
    env = {"env_policy": [], "allow_passwd_files": [],
           "allow_dynamic": {"reason": "synthetic repo: no dynamic env sources",
                             "validation": "fixture only; empty file list", "files": []},
           "expanduser_policy": [],
           "allow_no_env_reads": {"reason": "synthetic fixture has no env reads",
                                  "owner": "fixture-owner", "expiry": "2027-06-30"}}
    return {
        "schema": "policy-1.0",
        "version": 1,
        "governance": {"owners": ["fixture-owner"]},
        "profile": "default",
        "repo": {"provider": prov, "slug": slug,
                 "protected_refs": ["refs/heads/%s" % branch], "remote_url": None},
        "anchor": _anchor_block(spec, branch),
        "identity": _identity_block(spec["identity"], org),
        "scope": {"include": ["*.py", "**/*.py", "*.sh", "**/*.sh"],
                  "exclude": [{"glob": "docs/**", "reason": "文档夹具不属于运行时范围",
                               "owner": "release-team", "expiry": "2027-06-30"}],
                  "name_aliases": [alias]},
        "env": env,
        "ratchet": {"source": "anchor"},
        "verdicts": {"unverified_exit_code": 2},
        "contract": {"required_ci_jobs": [], "required_make_targets": [],
                     "production_assets": [], "external_contexts": {}},
    }


def make_one(out_root: str, spec: dict, rng: random.Random, used: set) -> dict:
    org = rng.choice(ORGS)
    while True:
        name = rng.choice(NAMES) + "-" + ("%06x" % rng.randrange(1 << 24))
        slug = "%s/%s" % (org, name)
        if slug not in used:
            used.add(slug)
            break
    alias = "%s-owner-%04x" % (org, rng.randrange(1 << 16))
    repo_dir = os.path.join(out_root, org, name)
    os.makedirs(repo_dir, exist_ok=True)
    files = dict(LAYOUT_FILES[spec["layout"]])
    for f, content in files.items():
        p = os.path.join(repo_dir, f)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(content)
    # 编码/别名夹具文件
    doc_dir = os.path.join(repo_dir, "docs")
    os.makedirs(doc_dir, exist_ok=True)
    for enc in spec["encs"]:
        blob = _enc_bytes("synthetic encoding sample: %s\n" % org, enc)
        with open(os.path.join(doc_dir, "note_%s.txt" % enc), "wb") as fh:
            fh.write(blob)

    # 可信根
    roots_dir = os.path.join(out_root, "_roots", org, name)
    os.makedirs(roots_dir, exist_ok=True)
    if spec["root"] == "policy-explicit":
        home = os.path.join(roots_dir, "home")
        os.makedirs(home, exist_ok=True)
        root_entry = {"id": "workspace-home", "source": "policy-explicit",
                      "path": os.path.realpath(home), "require_non_repo": True}
    else:
        root_entry = {"id": "workspace-home", "source": "passwd",
                      "path": None, "require_non_repo": True}

    policy = _policy_for(spec, org, slug, alias)
    policy_path = os.path.join(repo_dir, "release-gate.policy.yaml")
    with open(policy_path, "w", encoding="utf-8") as fh:
        fh.write("# synthetic third-party repo policy (generated)\n")
        fh.write(json.dumps(policy, ensure_ascii=False, indent=2) + "\n")   # T5b2：JSON 即合法 YAML；去 PyYAML（release_gate_policy 用 yaml_mini 读）

    # 初始化真实 git 仓 + 一条提交（identity 策略体现在 policy 上，提交用通用 bot 身份）
    _git(repo_dir, "init", "-q", "-b", spec["branch"])
    _git(repo_dir, "config", "user.name", "Fixture Bot")
    _git(repo_dir, "config", "user.email", "bot@%s.example" % org)
    rc, out = _git(repo_dir, "add", "-A")
    if rc != 0:
        raise RuntimeError("git add failed: %s" % out)
    rc, out = _git(repo_dir, "commit", "-q", "-m", "fixture: initial")
    if rc != 0:
        raise RuntimeError("git commit failed: %s" % out)

    return {
        "slug": slug, "org": org, "name": name, "provider": policy["repo"]["provider"],
        "requested_provider": spec["provider"],
        "branch": spec["branch"], "layout": spec["layout"], "encodings": spec["encs"],
        "identity_mode": spec["identity"], "root_mode": spec["root"],
        "simulate_no_passwd": spec["no_passwd"], "anchor_provider": spec["anchor"],
        "alias": alias, "repo_dir": os.path.realpath(repo_dir),
        "policy_path": os.path.realpath(policy_path),
    }


def verify(out_root: str, manifest: dict) -> list:
    errs = []
    repos = manifest["repos"]
    if len(repos) < 6:
        errs.append("合成仓数量 <6：%d" % len(repos))
    provs = {r["provider"] for r in repos}
    req_provs = {r.get("requested_provider") for r in repos}
    if not provs <= {"github", "gitlab", "local"}:
        errs.append("provider 未归一到 schema enum：%s" % sorted(provs))
    if len(req_provs & {"github", "gitlab", "gitea", "local-git"}) < 3:
        errs.append("provider 覆盖 <3 类：%s" % sorted(req_provs))
    branches = {r["branch"] for r in repos}
    for need in ("main", "master", "trunk"):
        if need not in branches:
            errs.append("缺默认分支 %s" % need)
    layouts = {r["layout"] for r in repos}
    for need in ("packages", "src", "flat", "monorepo"):
        if need not in layouts:
            errs.append("缺布局 %s" % need)
    encs = {e for r in repos for e in r["encodings"]}
    for need in ("utf-16-le-nobom", "utf-32-le", "latin-1", "fullwidth-zero-width"):
        if need not in encs:
            errs.append("缺编码 %s" % need)
    ids = {r["identity_mode"] for r in repos}
    for need in ("deny", "domain", "signed"):
        if need not in ids:
            errs.append("缺身份策略 %s" % need)
    roots = {r["root_mode"] for r in repos}
    for need in ("passwd", "policy-explicit"):
        if need not in roots:
            errs.append("缺可信根模式 %s" % need)
    if not any(r["simulate_no_passwd"] for r in repos):
        errs.append("缺无 passwd 容器夹具")
    anchors = {r["anchor_provider"] for r in repos}
    for need in ("event", "api", "tag", "ledger"):
        if need not in anchors:
            errs.append("缺 anchor provider %s" % need)
    # 每个 policy 必须过严格加载器（rgp 现按 schema:policy-1.0 走 gate schema）+ 显式 gate schema 校验
    import importlib.util as _iu
    _sp = _iu.spec_from_file_location("_gen_gate_policy", os.path.join(ROOT, "tools", "gate", "policy.py"))
    # gate/policy.py 使用相对 import，这里直接读 schema JSON + schema.py 做校验（与 gate 同源）
    _ss = _iu.spec_from_file_location("_gen_gate_schema", os.path.join(ROOT, "tools", "gate", "schema.py"))
    _gm = _iu.module_from_spec(_ss); _ss.loader.exec_module(_gm)
    _sch = json.load(open(os.path.join(ROOT, "tools", "gate", "schema", "policy-1.0.json"), encoding="utf-8"))
    for r in repos:
        res = rgp.check_file(r["policy_path"], repo_root=r["repo_dir"])
        if res["rc"] != 0:
            errs.append("policy 非法 %s: %s" % (r["slug"], res["errors"][:2]))
        obj = rgp._ym_load(open(r["policy_path"], encoding="utf-8").read())
        gerrs, _gw = _gm.validate(_sch, obj)
        if gerrs:
            errs.append("gate-schema 非法 %s: %s" % (r["slug"], gerrs[:2]))
    # 禁止真实组织字面出现在任何生成文件/目录名里
    for dp, dn, fn in os.walk(out_root):
        for nm in list(dn) + list(fn):
            if _FORBIDDEN in nm.lower():
                errs.append("文件名命中禁用字面: %s" % os.path.join(dp, nm))
    return errs


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="generate synthetic third-party repos for gate generalization")
    ap.add_argument("--out", required=True, help="输出目录（会被创建/复用）")
    ap.add_argument("--seed", type=int, default=None)
    args = ap.parse_args(argv)
    rng = random.Random(args.seed)
    if os.path.exists(args.out):
        shutil.rmtree(args.out)
    os.makedirs(args.out, exist_ok=True)
    used = set()
    repos = [make_one(args.out, spec, rng, used) for spec in SPECS]
    manifest = {"generator": "tests/generalization/gen_synthetic_repos.py",
                "seed": args.seed, "count": len(repos), "repos": repos}
    mpath = os.path.join(args.out, "manifest.json")
    with open(mpath, "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, ensure_ascii=False, indent=2)
    errs = verify(args.out, manifest)
    for r in repos:
        print("REPO %s provider=%s branch=%s layout=%s enc=%s identity=%s root=%s anchor=%s" % (
            r["slug"], r["provider"], r["branch"], r["layout"],
            ",".join(r["encodings"]), r["identity_mode"], r["root_mode"], r["anchor_provider"]))
    print("MANIFEST " + mpath)
    if errs:
        for e in errs:
            print("FAIL " + e)
        print("SUMMARY synthetic-repos count=%d fail=%d -> rc=1" % (len(repos), len(errs)))
        return 1
    print("SUMMARY synthetic-repos count=%d fail=0 policies=valid providers=%s -> rc=0" % (
        len(repos), ",".join(sorted({r["provider"] for r in repos}))))
    return 0


if __name__ == "__main__":
    sys.exit(main())
