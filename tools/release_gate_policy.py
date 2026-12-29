#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""发布门禁策略（policy）严格加载器 —— 泛用、fail-closed（迭代10-T1 底座）。

设计原则（与 repo 无关，不写死任何组织/人/路径）：
  · 所有"不同 repo 的差异"只能出现在 policy 文件里；本加载器不认识任何具体 repo。
  · 缺文件 / 空文档 / 未知键 / 非法枚举 / 危险值 / 空必填集合 / 未过 realpath 的路径
    → rc=2（UNVERIFIED），绝不忽略、绝不当成通过。
  · 只有 rc=0 才表示"策略合法，可以被门禁消费"。rc=2 的输出里带 errors 清单。

CLI：
  python3 tools/release_gate_policy.py check <policy.yaml> [--repo-root <dir>] [--json]
  python3 tools/release_gate_policy.py --template        # 打印最小模板（acme/globex 示例）
  python3 tools/release_gate_policy.py --selftest        # 负例夹具（缺/空/未知键/危险值 → 2）
rc: 0=策略合法 / 2=UNVERIFIED（缺、坏、非法、危险）
"""
from __future__ import annotations

import argparse
import json
import os
import re
import tempfile

RC_OK = 0
RC_UNVERIFIED = 2

TOP_KEYS = ("version", "repo", "anchor", "identity", "scope", "ratchet", "verdicts")
REPO_KEYS = ("provider", "slug", "protected_refs", "remote_url")
_OPTIONAL_KEYS = {"remote_url"}
REPO_PROVIDERS = ("github", "gitlab", "gitea", "local-git", "generic-git")
ANCHOR_KEYS = ("provider", "ref", "tag_prefix", "ledger_path", "bootstrap_tag")
ANCHOR_PROVIDERS = ("event", "api", "tag", "ledger")
IDENTITY_KEYS = ("default", "allowed_emails", "allowed_email_domains", "allowed_bot_idents",
                 "allowed_sha_exceptions", "signed_commits", "allowed_signing_keys")
IDENTITY_DEFAULTS = ("deny", "unverified")
SIGNED_MODES = ("required", "if-present", "off")
SCOPE_KEYS = ("auto_discover", "include", "exclude", "name_aliases")
RATCHET_KEYS = ("source",)
RATCHET_SOURCES = ("anchor", "none")
VERDICT_KEYS = ("unverified_exit_code",)
SHA_EXC_KEYS = ("sha", "reason", "expires")
EXCLUDE_KEYS = ("glob", "reason", "owner")

_SLUG_RX = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_SHA_RX = re.compile(r"^[0-9a-fA-F]{7,40}$")
_FORBIDDEN_NOREPLY = ("users.noreply.github.com", "noreply@github.com")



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

def _is_str(v) -> bool:
    return isinstance(v, str) and v.strip() != ""


def _is_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _is_bool(v) -> bool:
    return isinstance(v, bool)


def _check_keys(obj, allowed, where, errs):
    if not isinstance(obj, dict):
        errs.append("%s: 必须是映射（实际 %s）" % (where, type(obj).__name__))
        return False
    extra = sorted(set(obj.keys()) - set(allowed))
    if extra:
        errs.append("%s: 未知键 %s" % (where, ", ".join(map(str, extra))))
    missing = [k for k in allowed if k not in obj and k not in _OPTIONAL_KEYS]
    if missing:
        errs.append("%s: 缺少键 %s" % (where, ", ".join(missing)))
    return True


def _str_list(v, where, errs, *, min_len=0, allow_empty=False):
    if not isinstance(v, list):
        errs.append("%s: 必须是列表（实际 %s）" % (where, type(v).__name__))
        return
    if not allow_empty and len(v) == 0:
        errs.append("%s: 空集合（不允许）" % where)
        return
    if len(v) < min_len:
        errs.append("%s: 至少需要 %d 项（实际 %d）" % (where, min_len, len(v)))
        return
    for i, x in enumerate(v):
        if not _is_str(x):
            errs.append("%s[%d]: 必须是非空字符串" % (where, i))


def _validate_repo(p, errs):
    if not _check_keys(p, REPO_KEYS, "repo", errs):
        return
    if p.get("provider") not in REPO_PROVIDERS:
        errs.append("repo.provider: 非法枚举 %r（允许 %s）" % (p.get("provider"), "|".join(REPO_PROVIDERS)))
    slug = p.get("slug")
    if not _is_str(slug) or not _SLUG_RX.match(slug or ""):
        errs.append("repo.slug: 必须形如 <owner>/<name>（实际 %r）" % slug)
    refs = p.get("protected_refs")
    _str_list(refs, "repo.protected_refs", errs, min_len=1)
    if isinstance(refs, list):
        for i, r in enumerate(refs):
            if _is_str(r) and not r.startswith("refs/"):
                errs.append("repo.protected_refs[%d]: 必须以 refs/ 开头（实际 %r）" % (i, r))
        uniq = []
        for r in refs:
            if r not in uniq:
                uniq.append(r)
        if len(uniq) != len(refs):
            errs.append("repo.protected_refs: 存在重复项")


def _validate_anchor(p, repo, errs):
    if not _check_keys(p, ANCHOR_KEYS, "anchor", errs):
        return
    prov = p.get("provider")
    if prov not in ANCHOR_PROVIDERS:
        errs.append("anchor.provider: 非法枚举 %r（允许 %s）" % (prov, "|".join(ANCHOR_PROVIDERS)))
    ref = p.get("ref")
    if not _is_str(ref) or not ref.startswith("refs/"):
        errs.append("anchor.ref: 必须是非空 refs/... 引用（实际 %r）" % ref)
    elif isinstance(repo, dict) and isinstance(repo.get("protected_refs"), list):
        if ref not in repo["protected_refs"]:
            errs.append("anchor.ref: %r 不在 repo.protected_refs 里（锚必须来自受保护引用）" % ref)
    if not _is_str(p.get("bootstrap_tag")):
        errs.append("anchor.bootstrap_tag: 首次发布锚不能为空")
    if prov == "tag" and not _is_str(p.get("tag_prefix")):
        errs.append("anchor.tag_prefix: provider=tag 时必填非空")
    if prov == "ledger" and not _is_str(p.get("ledger_path")):
        errs.append("anchor.ledger_path: provider=ledger 时必填非空")
    for k in ("tag_prefix", "ledger_path"):
        v = p.get(k)
        if v is not None and not isinstance(v, str):
            errs.append("anchor.%s: 必须是字符串或 null" % k)


def _looks_like_noreply(s: str) -> bool:
    low = s.strip().lower()
    return any(tok in low for tok in _FORBIDDEN_NOREPLY)


def _validate_identity(p, errs):
    if not _check_keys(p, IDENTITY_KEYS, "identity", errs):
        return
    if p.get("default") not in IDENTITY_DEFAULTS:
        errs.append("identity.default: 非法枚举 %r（允许 %s）" % (p.get("default"), "|".join(IDENTITY_DEFAULTS)))
    emails = p.get("allowed_emails")
    _str_list(emails, "identity.allowed_emails", errs, allow_empty=True)
    if isinstance(emails, list):
        for i, e in enumerate(emails):
            if not _is_str(e):
                continue
            if "*" in e:
                errs.append("identity.allowed_emails[%d]: 危险值 %r（禁通配；须逐个精确邮箱）" % (i, e))
            elif "@" not in e or e.startswith("@") or e.endswith("@"):
                errs.append("identity.allowed_emails[%d]: 不是邮箱形状 %r" % (i, e))
    doms = p.get("allowed_email_domains")
    _str_list(doms, "identity.allowed_email_domains", errs, allow_empty=True)
    if isinstance(doms, list):
        for i, d in enumerate(doms):
            if not _is_str(d):
                continue
            low = d.lower()
            if "*" in low or "@" in low or "/" in low or low.startswith("."):
                errs.append("identity.allowed_email_domains[%d]: 危险域名 %r（禁通配/@/路径）" % (i, d))
            elif _looks_like_noreply(low):
                errs.append("identity.allowed_email_domains[%d]: 危险域名 %r（noreply 后缀不得作授权域）" % (i, d))
    bots = p.get("allowed_bot_idents")
    _str_list(bots, "identity.allowed_bot_idents", errs, allow_empty=True)
    if isinstance(bots, list):
        for i, b in enumerate(bots):
            if _is_str(b) and "*" in b:
                errs.append("identity.allowed_bot_idents[%d]: 危险值 %r（禁通配；须精确 ident）" % (i, b))
    excs = p.get("allowed_sha_exceptions")
    if not isinstance(excs, list):
        errs.append("identity.allowed_sha_exceptions: 必须是列表")
    else:
        for i, it in enumerate(excs):
            if _check_keys(it, SHA_EXC_KEYS, "identity.allowed_sha_exceptions[%d]" % i, errs):
                if not _is_str(it.get("sha")) or not _SHA_RX.match(it.get("sha") or ""):
                    errs.append("identity.allowed_sha_exceptions[%d].sha: 非法 sha" % i)
                if not _is_str(it.get("reason")):
                    errs.append("identity.allowed_sha_exceptions[%d].reason: 必填非空" % i)
                if not _is_str(it.get("expires")):
                    errs.append("identity.allowed_sha_exceptions[%d].expires: 必填非空" % i)
    if p.get("signed_commits") not in SIGNED_MODES:
        errs.append("identity.signed_commits: 非法枚举 %r（允许 %s）" % (p.get("signed_commits"), "|".join(SIGNED_MODES)))
    keys = p.get("allowed_signing_keys")
    if keys is not None:
        _str_list(keys, "identity.allowed_signing_keys", errs, allow_empty=True)


def _validate_scope(p, errs):
    if not _check_keys(p, SCOPE_KEYS, "scope", errs):
        return
    if p.get("auto_discover") is not True:
        errs.append("scope.auto_discover: 必须为 true（范围不得由声明方自选）")
    inc = p.get("include")
    _str_list(inc, "scope.include", errs, min_len=1)
    exc = p.get("exclude")
    if not isinstance(exc, list):
        errs.append("scope.exclude: 必须是列表")
    else:
        for i, it in enumerate(exc):
            where = "scope.exclude[%d]" % i
            if _check_keys(it, EXCLUDE_KEYS, where, errs):
                if not _is_str(it.get("glob")):
                    errs.append(where + ".glob: 必填非空")
                if not _is_str(it.get("reason")):
                    errs.append(where + ".reason: 必填非空（豁免必须带理由）")
                if "owner" in it and it.get("owner") is not None and not isinstance(it.get("owner"), str):
                    errs.append(where + ".owner: 必须是字符串")
    aliases = p.get("name_aliases")
    _str_list(aliases, "scope.name_aliases", errs, allow_empty=True)


def _validate_ratchet(p, errs):
    if not _check_keys(p, RATCHET_KEYS, "ratchet", errs):
        return
    if p.get("source") not in RATCHET_SOURCES:
        errs.append("ratchet.source: 非法枚举 %r（允许 %s）" % (p.get("source"), "|".join(RATCHET_SOURCES)))


def _validate_verdicts(p, errs):
    if not _check_keys(p, VERDICT_KEYS, "verdicts", errs):
        return
    v = p.get("unverified_exit_code")
    if not _is_int(v) or v != RC_UNVERIFIED:
        errs.append("verdicts.unverified_exit_code: 必须为 2（实际 %r）" % (v,))


def _validate_gate_shape(policy) -> list:
    """T12-6b：`schema: policy-1.0` 形态走 gate 单一 schema（tools/gate/schema/policy-1.0.json）。"""
    import importlib.util
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.dirname(here)
    sp = os.path.join(root, "tools", "gate", "schema", "policy-1.0.json")
    mp = os.path.join(root, "tools", "gate", "schema.py")
    try:
        spec = importlib.util.spec_from_file_location("_rgp_gate_schema", mp)
        if spec is None or spec.loader is None:
            return ["gate schema loader unavailable: %s" % mp]
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        schema = json.load(open(sp, encoding="utf-8"))
        errs, _warn = mod.validate(schema, policy)
    except Exception as exc:  # noqa: BLE001  # reason: schema 读/载失败 → fail-closed
        return ["gate schema unavailable: %r" % (exc,)]
    if policy.get("version") != 1:
        errs.append("version: gate policy 仅支持 1（实际 %r）" % (policy.get("version"),))
    return list(errs)


def validate(policy, repo_root=None) -> list:
    """返回 errors 列表（空 = 合法）。任何结构异常都落成 error，不抛。

    两种形态并存（T12-6b 说明）：
      · `schema: policy-1.0` → 新 gate 单一 schema（tools/gate/schema/policy-1.0.json）；
      · 无 `schema` 键 → 旧 release-gate.policy.yaml 形态（默认/签名等旧字段），保持兼容。
    """
    errs: list = []
    if not isinstance(policy, dict) or not policy:
        return ["policy: 顶层必须是非空映射（空文档/空集合不允许）"]
    if policy.get("schema") == "policy-1.0":
        return _validate_gate_shape(policy)
    _check_keys(policy, TOP_KEYS, "policy", errs)
    if not _is_int(policy.get("version")) or policy.get("version") != 1:
        errs.append("version: 必须为 1（实际 %r）" % (policy.get("version"),))
    _validate_repo(policy.get("repo"), errs)
    _validate_anchor(policy.get("anchor"), policy.get("repo"), errs)
    _validate_identity(policy.get("identity"), errs)
    _validate_scope(policy.get("scope"), errs)
    _validate_ratchet(policy.get("ratchet"), errs)
    _validate_verdicts(policy.get("verdicts"), errs)
    return errs


def _load_yaml(path):
    """→ (data, err_code, err_msg)；错误不抛、fail-closed。"""
    if not os.path.isfile(path):
        return None, "POLICY-MISSING", "policy 文件不存在: %s" % path
    text = ""
    read_err = ""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            text = fh.read()
    except OSError as e:
        read_err = str(e)
    if read_err:
        return None, "POLICY-UNREADABLE", "读文件失败: %s" % read_err
    if not text.strip():
        return None, "POLICY-EMPTY", "policy 文件为空文档"
    data = None
    yerr = ""
    try:
        data = _ym_load(text)   # T5a2b：stdlib mini-YAML（原 PyYAML；解析失败仍 POLICY-YAML-ERROR）
    except Exception as e:  # noqa: BLE001 - YAML 解析异常类型随版本
        yerr = str(e)
    if yerr:
        return None, "POLICY-YAML-ERROR", "YAML 解析失败: %s" % yerr
    return data, "", ""


def check_file(path, repo_root=None):
    """→ dict(rc, code, errors, policy_path)"""
    data, code, msg = _load_yaml(path)
    if code:
        return {"rc": RC_UNVERIFIED, "code": code, "errors": [msg], "policy_path": path}
    if not isinstance(data, dict):
        return {"rc": RC_UNVERIFIED, "code": "POLICY-EMPTY", "errors": ["policy 顶层不是映射"], "policy_path": path}
    errs = validate(data, repo_root=repo_root)
    if errs:
        return {"rc": RC_UNVERIFIED, "code": "POLICY-SCHEMA", "errors": errs, "policy_path": path}
    return {"rc": RC_OK, "code": "POLICY-OK", "errors": [], "policy_path": path}


TEMPLATE = """# release-gate.policy.yaml —— 每个仓一份；门禁代码不含任何组织/人/路径
version: 1
repo:
  provider: github                  # github | gitlab | gitea | local-git | generic-git
  slug: acme-a/widget               # 换 org 只改这里
  protected_refs: [refs/heads/main]
anchor:
  provider: event                   # event | api | tag | ledger
  ref: refs/heads/main
  tag_prefix: null                  # provider=tag 时必填（如 gate-base-）
  ledger_path: null                 # provider=ledger 时必填
  bootstrap_tag: gate-bootstrap-1   # 首次发布锚（受签名保护）
identity:
  default: deny                     # deny | unverified
  allowed_emails: []
  allowed_email_domains: [acme.example]
  allowed_bot_idents: []
  allowed_sha_exceptions: []        # {sha, reason, expires}
  signed_commits: if-present        # required | if-present | off
  allowed_signing_keys: []
scope:
  auto_discover: true
  include: ["**/*.py"]
  exclude: []                       # {glob, reason, owner}
  name_aliases: []
ratchet:
  source: anchor                    # anchor | none
verdicts:
  unverified_exit_code: 2
"""


def _selftest() -> int:
    """负例夹具：缺/空/未知键/非法枚举/危险值/空集合/realpath → rc=2；合法模板 → rc=0。"""
    import copy as _copy
    tmp = tempfile.mkdtemp(prefix="rgp-selftest-")
    base = _ym_load(TEMPLATE)   # T5a2b：stdlib mini-YAML（不再需要 PyYAML）
    cases = []

    def mut(fn):
        d = _copy.deepcopy(base)
        fn(d)
        return d

    cases.append(("valid-template", base, 0))
    cases.append(("unknown-key", mut(lambda d: d.update({"bonus": 1})), 2))
    cases.append(("unknown-key-nested", mut(lambda d: d["repo"].update({"x": 1})), 2))
    cases.append(("bad-provider", mut(lambda d: d["repo"].update({"provider": "svn"})), 2))
    cases.append(("empty-protected-refs", mut(lambda d: d["repo"].update({"protected_refs": []})), 2))
    cases.append(("trusted-roots-now-unknown-key", mut(lambda d: d.update({"trusted_roots": []})), 2))
    cases.append(("empty-include", mut(lambda d: d["scope"].update({"include": []})), 2))
    cases.append(("auto-discover-false", mut(lambda d: d["scope"].update({"auto_discover": False})), 2))
    cases.append(("noreply-domain", mut(lambda d: d["identity"].update({"allowed_email_domains": ["users.noreply.github.com"]})), 2))
    cases.append(("wildcard-email", mut(lambda d: d["identity"].update({"allowed_emails": ["*@users.noreply.github.com"]})), 2))
    cases.append(("noreply-exact-email", mut(lambda d: d["identity"].update({"allowed_emails": ["x@users.noreply.github.com"]})), 0))
    cases.append(("bot-exact-ident", mut(lambda d: d["identity"].update({"allowed_bot_idents": ["GitHub <noreply@github.com>"]})), 0))
    cases.append(("bot-wildcard", mut(lambda d: d["identity"].update({"allowed_bot_idents": ["* <noreply@github.com>"]})), 2))
    cases.append(("wildcard-domain", mut(lambda d: d["identity"].update({"allowed_email_domains": ["*.acme.example"]})), 2))
    cases.append(("bad-identity-default", mut(lambda d: d["identity"].update({"default": "allow"})), 2))
    cases.append(("bad-signed-mode", mut(lambda d: d["identity"].update({"signed_commits": "maybe"})), 2))
    cases.append(("empty-anchor-provider", mut(lambda d: d["anchor"].update({"provider": ""})), 2))
    cases.append(("anchor-ref-unprotected", mut(lambda d: d["anchor"].update({"ref": "refs/heads/feature"})), 2))
    cases.append(("bad-verdict-code", mut(lambda d: d["verdicts"].update({"unverified_exit_code": 1})), 2))
    cases.append(("bad-ratchet", mut(lambda d: d["ratchet"].update({"source": "head"})), 2))
    cases.append(("exclude-no-reason", mut(lambda d: d["scope"].update({"exclude": [{"glob": "x/**", "reason": "", "owner": "a"}]})), 2))
    cases.append(("empty-doc", None, 2))

    fails = 0

    def run_case(name, doc, want, *, repo_root=None):
        nonlocal fails
        p = os.path.join(tmp, "p_%s.yaml" % name)
        if doc is None:
            open(p, "w", encoding="utf-8").write("")
        else:
            open(p, "w", encoding="utf-8").write(json.dumps(doc, ensure_ascii=False))
        got = check_file(p, repo_root=repo_root)["rc"]
        ok = (got == want)
        fails += 0 if ok else 1
        print(("PASS " if ok else "FAIL ") + "policy-selftest %s want=%d got=%d" % (name, want, got))

    for name, doc, want in cases:
        run_case(name, doc, want)
    # 缺文件 → 2
    got_missing = check_file(os.path.join(tmp, "nope.yaml"))["rc"]
    ok = got_missing == 2
    fails += 0 if ok else 1
    print(("PASS " if ok else "FAIL ") + "policy-selftest missing-file want=2 got=%d" % got_missing)
    # 未知键必须被点名
    p = os.path.join(tmp, "unk.yaml")
    d = _copy.deepcopy(base)
    d["extra_key"] = True
    open(p, "w", encoding="utf-8").write(json.dumps(d, ensure_ascii=False))
    r = check_file(p)
    ok = r["rc"] == 2 and any("extra_key" in e for e in r["errors"])
    fails += 0 if ok else 1
    print(("PASS " if ok else "FAIL ") + "policy-selftest unknown-key-named rc=%d" % r["rc"])
    total = len(cases) + 3
    print("SUMMARY policy-selftest pass=%d fail=%d of %d" % (total - fails, fails, total))
    return 0 if fails == 0 else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="release gate policy strict loader (fail-closed)")
    sub = ap.add_subparsers(dest="cmd")
    c = sub.add_parser("check")
    c.add_argument("policy")
    c.add_argument("--repo-root", default=None)
    c.add_argument("--json", action="store_true")
    ap.add_argument("--template", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args(argv)
    if args.template:
        print(TEMPLATE, end="")
        return 0
    if args.selftest:
        return _selftest()
    if args.cmd == "check":
        res = check_file(args.policy, repo_root=args.repo_root)
        if args.json:
            print(json.dumps(res, ensure_ascii=False))
        else:
            print("%s %s rc=%d" % (res["code"], args.policy, res["rc"]))
            for e in res["errors"]:
                print("  - " + e)
        return res["rc"]
    ap.print_help()
    return RC_UNVERIFIED


if __name__ == "__main__":
    import sys
    sys.exit(main())
