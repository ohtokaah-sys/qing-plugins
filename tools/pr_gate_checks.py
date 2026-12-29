#!/usr/bin/env python3
"""PR 门禁 P1 机械检查（G4 声明↔实现 / G5 英文首段 / review 门禁载体）。

子命令（每个都有 --selftest 正反例；rc: 0 pass / 1 fail / 2 前置缺失）：
  english  <plugin_dir>         G5：README 首段 + plugin.yaml.description 英文在前（首字符非 CJK）
  claims   <plugin_dir>         G4：README「What it blocks」里点名的规则 id 必须全部存在于 patterns.yaml
  pr-body  <PR_BODY.md>         review：五节标题齐全且每节非空（改动摘要/验证/风险/回滚/自决必问）
  review10 <review_10th.md>     高风险 PR：第十人审查记录必须有结论行（VERDICT: ...）
  reply    <review_reply.md>    reviewer 回复：每条编号 + 至少一个 file:line + 至少一个 RC=

用法示例：
  python3 tools/pr_gate_checks.py english packages/destructive-gate
  python3 tools/pr_gate_checks.py claims packages/destructive-gate
"""
import argparse
import json
import re
import subprocess
import sys
from pathlib import Path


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

def _load_verdict():
    """迭代8-R2a：状态契约单一出口（tools/verdict.py）；按文件路径加载，不依赖 sys.path。"""
    import importlib.util as _iu
    _n = "_qing_verdict"
    if _n in sys.modules:
        return sys.modules[_n]
    _sp = _iu.spec_from_file_location(_n, Path(__file__).resolve().parent / "verdict.py")
    if _sp is None or _sp.loader is None:
        raise ImportError("verdict.py 缺失：状态契约单一出口找不到")
    _m = _iu.module_from_spec(_sp)
    sys.modules[_n] = _m
    _sp.loader.exec_module(_m)
    return _m


_V = _load_verdict()


def _load_evidence():
    """迭代9-R3a：身份谓词单一化 —— 从 tools/evidence.py 加载（同一份 identity_allowed）。"""
    import importlib.util as _iu
    _n = "_qing_evidence"
    if _n in sys.modules:
        return sys.modules[_n]
    _sp = _iu.spec_from_file_location(_n, Path(__file__).resolve().parent / "evidence.py")
    if _sp is None or _sp.loader is None:
        raise ImportError("evidence.py 缺失：身份谓词单一来源找不到")
    _m = _iu.module_from_spec(_sp)
    sys.modules[_n] = _m
    _sp.loader.exec_module(_m)
    return _m


_EVID = _load_evidence()


# 迭代7-R2：输入信任边界表 + 前置条件（R3 元测试断言这两者非空；改判定式前先看这里）。
INPUT_BOUNDARY = {
    "trusted": ["tools/schemas/refs_guard.json", "release-gate.policy.yaml identity 段（allowed_emails/domains/bot_idents/sha_exceptions）",
                "packages/*/README.md 与 patterns.yaml（仓内数据，路径固定）"],
    "untrusted": ["env（不参与判定）", "ref 名（git for-each-ref 输出）", "git log 输出",
                  "plugin_dir / PR_BODY 路径与文本", "review 记录文本"],
    "derived": ["_SYNTHETIC_PR_REF（由 schema 正则编译，非手写）",
                "_refs_list（for-each-ref 后按 schema 排除合成 PR 命名空间）"],
}
PRECONDITIONS = ("git_worktree", "refs_readable", "full_history")

CJK = re.compile(r"[\u4e00-\u9fff]")
RULE_ID = re.compile(r"\b(?!SHA-)[A-Z]{2,}-\d{3}\b")
PR_SECTIONS = ("改动摘要", "验证", "风险", "回滚", "自决")


def _read(p: Path):
    try:
        return p.read_text(encoding="utf-8")
    except OSError:
        return None


def check_english(plugin_dir: Path):
    fails = []
    readme = _read(plugin_dir / "README.md")
    if readme is None:
        return ["缺 README.md"], 2
    # README 的前 600 字符（跳过标题行）不得以中文为主：只看第一段正文
    body_lines = [ln.strip() for ln in readme.splitlines()[:40]]
    prose = [ln for ln in body_lines if ln and not ln.startswith(("#", "-", ">", "```", "|"))]
    first = prose[0] if prose else ""
    if CJK.search(first):
        fails.append(f"README 首段正文是中文开头: {first[:40]!r}")
    man = _read(plugin_dir / "plugin.yaml")
    if man is None:
        return fails + ["缺 plugin.yaml"], 2
    try:
        d = _ym_load(man) or {}
    except Exception as e:  # noqa: BLE001
        return fails + [f"plugin.yaml 解析失败: {e}"], 2
    desc = str(d.get("description") or "")
    if not desc or CJK.search(desc[:20]):
        fails.append("plugin.yaml description 不是英文开头（前 20 字符含 CJK 或为空）")
    return fails, 1 if fails else 0


def check_claims(plugin_dir: Path, catalog: Path | None = None):
    readme = _read(plugin_dir / "README.md")
    if readme is None:
        return ["缺 README.md"], 2
    yml = _read(plugin_dir / "patterns.yaml")
    if yml is None:
        return ["缺 patterns.yaml"], 2
    try:
        pats = (_ym_load(yml) or {}).get("patterns") or []
    except Exception as e:  # noqa: BLE001
        return [f"patterns.yaml 解析失败: {e}"], 2
    known = {str(p.get("id")) for p in pats if isinstance(p, dict)}
    claimed = set(RULE_ID.findall(readme))
    missing = sorted(claimed - known)
    fails = []
    if missing:
        fails.append(f"README 宣称的规则 id 不在 patterns.yaml 实现里: {missing}")
    if not claimed:
        fails.append("README 未点名任何规则 id（无法对账）")
    # 2026-12-24 评审 #2d：claims 扩到 plugin.yaml / catalog 元数据
    man_txt = _read(plugin_dir / "plugin.yaml")
    man = {}
    hooks = None
    if man_txt is None:
        fails.append("缺 plugin.yaml（claims 元数据对账需要）")
    else:
        try:
            man = _ym_load(man_txt) or {}
        except Exception as e:  # noqa: BLE001
            fails.append(f"plugin.yaml 解析失败: {e}")
        desc = str(man.get("description") or "")
        mm = sorted(set(RULE_ID.findall(desc)) - known)
        if mm:
            fails.append(f"plugin.yaml description 宣称的规则 id 不在 patterns.yaml: {mm}")
        hooks = man.get("provides_hooks") or (man.get("capabilities") or {}).get("provides_hooks")
        if not isinstance(hooks, list) or not hooks:
            fails.append("plugin.yaml 缺 provides_hooks（v2 顶层键）或旧 hooks 键")
    if catalog is not None:
        cat_txt = _read(catalog)
        cat = {}
        if cat_txt is None:
            fails.append(f"缺 catalog 文件: {catalog}")
        else:
            try:
                cat = _ym_load(cat_txt) or {}
            except Exception as e:  # noqa: BLE001
                fails.append(f"catalog 解析失败: {e}")
            cv = str(cat.get("version") or "").strip('"')
            pv = str(man.get("version") or "").strip('"')
            if cv != pv:
                fails.append(f"catalog.version({cv}) != plugin.yaml.version({pv})")
            ch = (cat.get("capabilities") or {}).get("provides_hooks")
            if not isinstance(ch, list) or (hooks and set(map(str, ch)) != set(map(str, hooks))):
                fails.append(f"catalog.capabilities.provides_hooks({ch}) != plugin.yaml({hooks})")
            cm = sorted(set(RULE_ID.findall(str(cat.get("description") or ""))) - known)
            if cm:
                fails.append(f"catalog.description 宣称的规则 id 不在 patterns.yaml: {cm}")
    return fails, 1 if fails else 0


def check_pr_body(path: Path):
    txt = _read(path)
    if txt is None:
        return [f"缺 PR_BODY: {path}"], 2
    fails = []
    for sec in PR_SECTIONS:
        m = re.search(r"^#+\s*.*" + re.escape(sec) + r".*$", txt, re.M)
        if not m:
            fails.append(f"缺节：{sec}")
            continue
        after = txt[m.end():]
        nxt = re.search(r"^#+\s", after, re.M)
        content = (after[:nxt.start()] if nxt else after).strip()
        if len(re.sub(r"[\s\-\*\u2713]", "", content)) < 1:
            fails.append(f"节内容为空：{sec}")
    return fails, 1 if fails else 0


def check_review10(path: Path):
    txt = _read(path)
    if txt is None:
        return [f"缺 review_10th: {path}"], 2
    if not re.search(r"VERDICT\s*[:：]\s*\S+", txt):
        return ["缺 VERDICT: 结论行"], 1
    if len(txt.strip()) < 20:
        return ["review_10th 内容过短"], 1
    return [], 0


def check_reply(path: Path):
    txt = _read(path)
    if txt is None:
        return [f"缺回复文件: {path}"], 2
    fails = []
    if not re.search(r"^\s*(?:###?\s*)?\d+[\.\)、]", txt, re.M):
        fails.append("没有编号条目（1. / 2.）")
    if not re.search(r"[\w/\.\-]+\.(?:py|sh|yaml|yml|md):\d+", txt):
        fails.append("没有 file:line")
    if not re.search(r"RC\s*=\s*\d+", txt):
        fails.append("没有 RC= 结果")
    return fails, 1 if fails else 0


# DEPRECATED/P2：旧静态历史例外常量，当前无运行时消费；生效来源是 policy.identity.allowed_sha_exceptions（当前为空）。仅遗留 selftest fixture 引用。
# DEPRECATED/P2：旧静态历史例外常量，当前无运行时消费；生效来源是 policy.identity.allowed_sha_exceptions（当前为空）。仅遗留 selftest fixture 引用。
IDENT_ALLOW_HASHES = {
    "aab117d0fb7d95982bd08d1fb031d97f5bda4d84":
        "历史 merge commit 作者为个人邮箱（未重写历史，见 KNOWN_LIMITS「提交身份」）",
}

# 只精确排除 GitHub 合成的 PR 临时命名空间（迭代7-Q；数据源= tools/schemas/refs_guard.json 迭代7-R2）：
#   refs/pull/<N>/... 与 refs/remotes/[<remote>/]pull/<N>/...
# 不得用子串 "/pull/" 一刀切 —— 真实 heads/tags 如 feature/pull/real、pull/evil、release/pull/1 必须照扫。
def _load_refs_guard() -> tuple[dict, "re.Pattern[str]"]:
    p = Path(__file__).resolve().parent / "schemas" / "refs_guard.json"
    spec = json.loads(p.read_text(encoding="utf-8"))
    pats = list(spec.get("synthetic_pr_ref_regex") or [])
    if not pats:
        raise ValueError("refs_guard.json: synthetic_pr_ref_regex 为空（fail-closed）")
    return spec, re.compile("(?:" + "|".join("(?:%s)" % x for x in pats) + ")")


_REFS_GUARD, _SYNTHETIC_PR_REF = _load_refs_guard()


def _git_worktree_ok(root: Path) -> bool:
    rs = subprocess.run(["git", "-C", str(root), "rev-parse", "--is-inside-work-tree"],
                        capture_output=True, text=True)
    return rs.returncode == 0 and rs.stdout.strip() == "true"


def _is_synthetic_pr_ref(ref: str) -> bool:
    return bool(_SYNTHETIC_PR_REF.match(ref or ""))


def _is_shallow(root: Path) -> bool:
    rs = subprocess.run(["git", "-C", str(root), "rev-parse", "--is-shallow-repository"],
                        capture_output=True, text=True)
    return rs.returncode == 0 and rs.stdout.strip() == "true"


def _is_noreply(ident: str, sha: str = "", root=None) -> bool:
    """迭代10-T4：身份谓词单一 —— 委托 evidence.identity_allowed（内部读 policy.identity）。"""
    return _EVID.identity_allowed(ident, sha, root)


def check_identity(root: Path):
    """S5：提交身份守卫 —— author+committer 必须符合 policy.identity（迭代10-T4 去硬编码）。

    只看 `--no-merges` 会让历史 merge commit 的个人邮箱作者永远看不见（假干净）。
    身份名单唯一来源 = <root>/release-gate.policy.yaml 的 identity 段
    （allowed_emails / allowed_email_domains / allowed_bot_idents / allowed_sha_exceptions）；
    无 policy 或非法 → UNVERIFIED rc=2（不猜、不回退代码常量）。
    """
    import subprocess
    if not _git_worktree_ok(root):
        return ["UNVERIFIED(no-git-worktree)：root 不是 git 工作树（或空目录），身份守卫无法判定"], _V.UNVERIFIED
    _idcfg, _iderr = _EVID.identity_policy(str(root))
    if _idcfg is None:
        return ["UNVERIFIED(identity-policy)：%s（需要 release-gate.policy.yaml 的 identity 段）" % _iderr], _V.UNVERIFIED
    # 迭代8-R2a：浅克隆不再先短路 rc=2 —— 先扫可见范围（看见红就是红），扫完无违规才叠 UNVERIFIED。
    shallow = _is_shallow(root)
    # 迭代9-R2a：合成 PR 排除只认 refs/pull/<N>/(head|merge)（GitHub 自有命名空间）；
    # refs/remotes/<remote>/pull/<N>/(head|merge) 是真实远端跟踪分支（origin/pull/21/head 等）→ 照扫不排除。
    # detached HEAD 不在 for-each-ref 里 —— 单独取 HEAD sha 也加入扫描。
    rp = subprocess.run(["git", "-C", str(root), "for-each-ref", "--format=%(refname)",
                         "refs/heads", "refs/tags", "refs/remotes"], capture_output=True, text=True)
    if rp.returncode != 0:
        return [f"UNVERIFIED(refs-unreadable)：for-each-ref 失败 rc={rp.returncode}"], _V.UNVERIFIED
    refs = [x.strip() for x in rp.stdout.splitlines()
            if x.strip() and not _is_synthetic_pr_ref(x.strip())]
    sym = subprocess.run(["git", "-C", str(root), "symbolic-ref", "-q", "HEAD"], capture_output=True, text=True)
    if sym.returncode != 0:
        hd = subprocess.run(["git", "-C", str(root), "rev-parse", "--verify", "HEAD"], capture_output=True, text=True)
        dsha = hd.stdout.strip() if hd.returncode == 0 else ""
        if dsha and dsha not in refs:
            refs.append(dsha)
    if not refs:
        return ["UNVERIFIED(empty-repo)：0 条 refs（无 heads/tags/remotes），身份守卫无法判定"], _V.UNVERIFIED
    r = subprocess.run(["git", "-C", str(root), "log",
                        "--format=%H%x1f%an <%ae>%x1f%cn <%ce>"] + refs,
                       capture_output=True, text=True)
    if r.returncode != 0:
        return [f"UNVERIFIED(git-log-failed)：git log 失败 rc={r.returncode} {r.stderr.strip()[:120]}"], _V.UNVERIFIED
    rows = [ln for ln in r.stdout.splitlines() if ln.strip()]
    if not rows:
        return ["UNVERIFIED(empty-repo)：0 条提交，身份守卫无法判定"], _V.UNVERIFIED
    fails = []
    for row in rows:
        parts = row.split("\x1f")
        if len(parts) < 3:
            fails.append(f"无法解析行: {row[:60]}")
            continue
        sha, author, committer = parts
        if sha and _EVID.sha_exception_allowed(sha, root):
            continue
        if not _is_noreply(author, sha, root) or not _is_noreply(committer, sha, root):
            fails.append(f"{sha[:10]} author={author} committer={committer} 非 policy 允许身份")
    if fails:
        return fails, _V.FAIL
    if shallow:
        return ["UNVERIFIED/PARTIAL：浅克隆（git rev-parse --is-shallow-repository=true）只含当前边界；"
                "已扫描可见提交 0 违规（可见不绿、历史不全）；请 git fetch --unshallow 后重跑"], _V.UNVERIFIED
    return [], _V.PASS


def selftest():
    import tempfile
    ok = True
    d = Path(tempfile.mkdtemp(prefix="prg-"))

    # english
    pd = d / "en_good"; pd.mkdir()
    (pd / "README.md").write_text("# demo\n\nA pre-execution gate.\n", encoding="utf-8")
    (pd / "plugin.yaml").write_text('name: demo\ndescription: "English first."\n', encoding="utf-8")
    f, rc = check_english(pd)
    print("SELFTEST english good rc=%d %s" % (rc, f)); ok &= rc == 0
    pd2 = d / "en_bad"; pd2.mkdir()
    (pd2 / "README.md").write_text("# demo\n\n这是中文开头。\n", encoding="utf-8")
    (pd2 / "plugin.yaml").write_text('name: demo\ndescription: "中文描述"\n', encoding="utf-8")
    f, rc = check_english(pd2)
    print("SELFTEST english bad rc=%d %s" % (rc, f)); ok &= rc == 1

    # claims
    cd = d / "cl_good"; cd.mkdir()
    (cd / "README.md").write_text("blocks SQL-004 things\n", encoding="utf-8")
    (cd / "patterns.yaml").write_text("patterns:\n  - id: SQL-004\n    desc: x\n", encoding="utf-8")
    (cd / "plugin.yaml").write_text(
        'name: demo\nversion: "1.0"\ndescription: "blocks SQL-004"\ncapabilities:\n  provides_hooks: [pre_tool_call]\n',
        encoding="utf-8")
    f, rc = check_claims(cd)
    print("SELFTEST claims good rc=%d %s" % (rc, f)); ok &= rc == 0
    cd2 = d / "cl_bad"; cd2.mkdir()
    (cd2 / "README.md").write_text("blocks SQL-999 things\n", encoding="utf-8")
    (cd2 / "patterns.yaml").write_text("patterns:\n  - id: SQL-004\n    desc: x\n", encoding="utf-8")
    (cd2 / "plugin.yaml").write_text(
        'name: demo\nversion: "1.0"\ndescription: "blocks SQL-004"\ncapabilities:\n  provides_hooks: [pre_tool_call]\n',
        encoding="utf-8")
    f, rc = check_claims(cd2)
    print("SELFTEST claims bad rc=%d %s" % (rc, f)); ok &= rc == 1

    # pr body
    pb = d / "PR_BODY.md"
    pb.write_text("## 改动摘要\n加了闸\n## 验证\nmake test rc0\n## 风险\n低\n## 回滚\ngit revert\n## 自决/必问\n改实现=自决\n", encoding="utf-8")
    f, rc = check_pr_body(pb)
    print("SELFTEST pr-body good rc=%d %s" % (rc, f)); ok &= rc == 0
    pb2 = d / "PR_BODY_BAD.md"
    pb2.write_text("## 改动摘要\n\n## 验证\n", encoding="utf-8")
    f, rc = check_pr_body(pb2)
    print("SELFTEST pr-body bad rc=%d %s" % (rc, f)); ok &= rc == 1

    # review10 / reply
    r10 = d / "review_10th.md"
    r10.write_text("审了 diff，重点看自批准路径。\nVERDICT: PASS with nits\n", encoding="utf-8")
    f, rc = check_review10(r10)
    print("SELFTEST review10 good rc=%d %s" % (rc, f)); ok &= rc == 0
    rp = d / "reply.md"
    rp.write_text("1. 已删令牌 — state/handoff.py:20 — RC=0\n", encoding="utf-8")
    f, rc = check_reply(rp)
    print("SELFTEST reply good rc=%d %s" % (rc, f)); ok &= rc == 0
    rp2 = d / "reply_bad.md"
    rp2.write_text("都修了，请再看\n", encoding="utf-8")
    f, rc = check_reply(rp2)
    print("SELFTEST reply bad rc=%d %s" % (rc, f)); ok &= rc == 1

    # identity guard（S5）：noreply 绿 / 个人邮箱红 / **merge 提交带个人邮箱作者也必须红**
    import subprocess as _sp
    def _git(repo, *args):
        return _sp.run(["git", "-C", str(repo)] + list(args), capture_output=True, text=True)

    def _wpol(repo, emails=("ci-bot@acme.example",), domains=(), bots=("GitHub <noreply@github.com>",),
              exc=(("aab117d0fb7d95982bd08d1fb031d97f5bda4d84", "fixture historical merge", "2099-12-31"),)):
        """迭代10-T4：身份只在 policy 里 —— 给合成仓写一份合法 release-gate.policy.yaml 并 stage。"""
        _pol = {
            "version": 1,
            "repo": {"provider": "local-git", "slug": "acme-a/widget",
                     "protected_refs": ["refs/heads/main"], "remote_url": None},
            "anchor": {"provider": "event", "ref": "refs/heads/main", "tag_prefix": None,
                       "ledger_path": None, "bootstrap_tag": "v0"},
            "identity": {"default": "deny", "allowed_emails": list(emails),
                         "allowed_email_domains": list(domains), "allowed_bot_idents": list(bots),
                         "allowed_sha_exceptions": [{"sha": s, "reason": r, "expires": e} for s, r, e in exc],
                         "signed_commits": "off", "allowed_signing_keys": []},
            "scope": {"auto_discover": True, "include": ["**/*.py"], "exclude": [], "name_aliases": []},
            "ratchet": {"source": "anchor"},
            "verdicts": {"unverified_exit_code": 2},
        }
        (Path(repo) / "release-gate.policy.yaml").write_text(json.dumps(_pol, indent=1), encoding="utf-8")
        _git(repo, "add", "release-gate.policy.yaml")

    gd = d / "ident_good"; gd.mkdir()
    _git(gd, "init", "-q", "-b", "main")
    _wpol(gd)
    (gd / "a.txt").write_text("x\n", encoding="utf-8")
    _git(gd, "add", "a.txt")
    _git(gd, "-c", "user.name=ci-bot", "-c", "user.email=ci-bot@acme.example",
         "commit", "-qm", "good")
    f, rc = check_identity(gd)
    print("SELFTEST identity noreply-good rc=%d %s" % (rc, f)); ok &= rc == 0
    # 模拟 GitHub 的 PR 临时 merge 引用：gmail 作者，只挂在 refs/pull/21/merge ⇒ 必须仍 PASS
    _git(gd, "checkout", "-q", "-b", "pull-tmp")
    (gd / "p.txt").write_text("p\n", encoding="utf-8")
    _git(gd, "add", "p.txt")
    _git(gd, "-c", "user.name=pr-merge-bot", "-c", "user.email=pr-merge@example.com", "commit", "-qm", "pr merge")
    psha = _git(gd, "rev-parse", "HEAD").stdout.strip()
    _git(gd, "checkout", "-q", "main")
    _git(gd, "update-ref", "refs/pull/21/merge", psha)
    _git(gd, "branch", "-q", "-D", "pull-tmp")
    f, rc = check_identity(gd)
    print("SELFTEST identity pull-ref-excluded rc=%d %s" % (rc, f)); ok &= rc == 0
    # 迭代9-R2a：refs/remotes/<remote>/pull/<N>/(head|merge) 是真实远端跟踪分支 → 照扫，挂 gmail 必 FAIL
    _git(gd, "update-ref", "refs/remotes/origin/pull/21/merge", psha)
    f, rc = check_identity(gd)
    print("SELFTEST identity remote-pull-merge-bad rc=%d %s" % (rc, f)); ok &= rc == 1
    _git(gd, "update-ref", "-d", "refs/remotes/origin/pull/21/merge")
    # 迭代9-R2a：CI 把 PR 临时 merge 检成 detached HEAD —— 也纳入扫描 → 挂 gmail 必 FAIL
    _git(gd, "checkout", "-q", "--detach", psha)
    f, rc = check_identity(gd)
    _git(gd, "checkout", "-q", "main")
    print("SELFTEST identity detached-head-bad rc=%d %s" % (rc, f)); ok &= rc == 1
    bd = d / "ident_bad"; bd.mkdir()
    _git(bd, "init", "-q", "-b", "main")
    _wpol(bd)
    (bd / "a.txt").write_text("x\n", encoding="utf-8")
    _git(bd, "add", "a.txt")
    _git(bd, "-c", "user.name=outsider", "-c", "user.email=outside@example.com", "commit", "-qm", "gmail")
    f, rc = check_identity(bd)
    print("SELFTEST identity gmail-bad rc=%d %s" % (rc, f)); ok &= rc == 1
    md = d / "ident_merge_bad"; md.mkdir()
    _git(md, "init", "-q", "-b", "main")
    _wpol(md)
    (md / "a.txt").write_text("x\n", encoding="utf-8")
    _git(md, "add", "a.txt")
    _git(md, "-c", "user.name=ci-bot", "-c", "user.email=ci-bot@acme.example",
         "commit", "-qm", "base")
    _git(md, "checkout", "-q", "-b", "feat")
    (md / "b.txt").write_text("y\n", encoding="utf-8")
    _git(md, "add", "b.txt")
    _git(md, "-c", "user.name=ci-bot", "-c", "user.email=ci-bot@acme.example",
         "commit", "-qm", "feat")
    _git(md, "checkout", "-q", "main")
    _git(md, "merge", "--no-ff", "--no-edit", "-q", "feat",
         "-c", "user.name=outsider", "-c", "user.email=outside@example.com")
    # merge 提交的 author 取的是当前 repo config；单命令 -c 只在 commit 生效，这里补写 config
    _git(md, "config", "user.email", "outside@example.com"); _git(md, "config", "user.name", "outsider")
    _git(md, "checkout", "-q", "feat")
    (md / "c.txt").write_text("z\n", encoding="utf-8"); _git(md, "add", "c.txt")
    _git(md, "commit", "-qm", "feat2")
    _git(md, "checkout", "-q", "main")
    _git(md, "merge", "--no-ff", "--no-edit", "-q", "feat")
    f, rc = check_identity(md)
    print("SELFTEST identity merge-gmail-bad rc=%d %s" % (rc, f)); ok &= rc == 1

    # 迭代7-Q 负向夹具：真实分支名含 /pull/ 不得被当合成 PR ref 跳过
    fb = d / "ident_real_pull_branch"; fb.mkdir()
    _git(fb, "init", "-q", "-b", "main")
    _wpol(fb)
    (fb / "a.txt").write_text("x\n", encoding="utf-8"); _git(fb, "add", "a.txt")
    _git(fb, "-c", "user.name=ci-bot", "-c", "user.email=ci-bot@acme.example",
         "commit", "-qm", "base")
    _git(fb, "checkout", "-q", "-b", "feature/pull/real")
    (fb / "b.txt").write_text("y\n", encoding="utf-8"); _git(fb, "add", "b.txt")
    _git(fb, "-c", "user.name=outsider", "-c", "user.email=outside@example.com",
         "commit", "-qm", "gmail on feature/pull/real")
    _git(fb, "checkout", "-q", "main")
    f, rc = check_identity(fb)
    print("SELFTEST identity real-feature-pull-branch-bad rc=%d %s" % (rc, f)); ok &= rc == 1
    _git(fb, "checkout", "-q", "-b", "pull/evil")
    (fb / "c.txt").write_text("z\n", encoding="utf-8"); _git(fb, "add", "c.txt")
    _git(fb, "-c", "user.name=outsider", "-c", "user.email=outside@example.com",
         "commit", "-qm", "gmail on pull/evil")
    _git(fb, "checkout", "-q", "main")
    f, rc = check_identity(fb)
    print("SELFTEST identity real-pull-evil-branch-bad rc=%d %s" % (rc, f)); ok &= rc == 1
    # 合成 PR 命名空间（refs/pull/* 与 refs/remotes/*/pull/*）仍不误红
    gd2 = d / "ident_synth_pr_only"; gd2.mkdir()
    _git(gd2, "init", "-q", "-b", "main")
    _wpol(gd2)
    (gd2 / "a.txt").write_text("x\n", encoding="utf-8"); _git(gd2, "add", "a.txt")
    _git(gd2, "-c", "user.name=ci-bot", "-c", "user.email=ci-bot@acme.example",
         "commit", "-qm", "base")
    _git(gd2, "checkout", "-q", "-b", "tmp")
    (gd2 / "p.txt").write_text("p\n", encoding="utf-8"); _git(gd2, "add", "p.txt")
    _git(gd2, "-c", "user.name=pr-merge-bot", "-c", "user.email=pr-merge@example.com",
         "commit", "-qm", "pr merge")
    psha2 = _git(gd2, "rev-parse", "HEAD").stdout.strip()
    _git(gd2, "checkout", "-q", "main"); _git(gd2, "branch", "-q", "-D", "tmp")
    _git(gd2, "update-ref", "refs/pull/21/merge", psha2)
    f, rc = check_identity(gd2)
    print("SELFTEST identity synth-pr-still-green rc=%d %s" % (rc, f)); ok &= rc == 0
    # 迭代9-R2a：远端命名空间里的 pull 形状不再算合成 → 挂 gmail 必 FAIL
    _git(gd2, "update-ref", "refs/remotes/origin/pull/21/head", psha2)
    f, rc = check_identity(gd2)
    print("SELFTEST identity remote-pull-head-bad rc=%d %s" % (rc, f)); ok &= rc == 1

    # 迭代7-Q：--depth 1 浅克隆不得假绿（rc=2 + UNVERIFIED/PARTIAL）
    sh_src = d / "sh_src"; sh_src.mkdir()
    _git(sh_src, "init", "-q", "-b", "main")
    _wpol(sh_src)
    (sh_src / "a.txt").write_text("1\n", encoding="utf-8"); _git(sh_src, "add", "a.txt")
    _git(sh_src, "-c", "user.name=ci-bot", "-c", "user.email=ci-bot@acme.example",
         "commit", "-qm", "c1")
    (sh_src / "a.txt").write_text("2\n", encoding="utf-8")
    _git(sh_src, "-c", "user.name=ci-bot", "-c", "user.email=ci-bot@acme.example",
         "commit", "-qam", "c2")
    sh_dst = d / "sh_clone"
    cl = _sp.run(["git", "clone", "-q", "--depth", "1", "file://" + str(sh_src), str(sh_dst)],
                 capture_output=True, text=True)
    f, rc = check_identity(sh_dst)
    txt = " ".join(f)
    print("SELFTEST identity shallow-unverified rc=%d %s" % (rc, f))
    ok &= (cl.returncode == 0 and rc == 2 and "UNVERIFIED" in txt and "PARTIAL" in txt)

    # 迭代8-R2a：真实远端分支形似 pull/<N>/<kind> 与 refs/remotes/pull/main 都要照扫（不得被合成 ref 跳过）
    rp2 = d / "ident_remote_pull_real"; rp2.mkdir()
    _git(rp2, "init", "-q", "-b", "main")
    _wpol(rp2)
    (rp2 / "a.txt").write_text("x\n", encoding="utf-8"); _git(rp2, "add", "a.txt")
    _git(rp2, "-c", "user.name=ci-bot", "-c", "user.email=ci-bot@acme.example",
         "commit", "-qm", "base")
    _git(rp2, "checkout", "-q", "-b", "tmp")
    (rp2 / "b.txt").write_text("y\n", encoding="utf-8"); _git(rp2, "add", "b.txt")
    _git(rp2, "-c", "user.name=outsider", "-c", "user.email=outside@example.com", "commit", "-qm", "gmail")
    rsha = _git(rp2, "rev-parse", "HEAD").stdout.strip()
    _git(rp2, "checkout", "-q", "main"); _git(rp2, "branch", "-q", "-D", "tmp")
    _git(rp2, "update-ref", "refs/remotes/origin/pull/real", rsha)
    f, rc = check_identity(rp2)
    print("SELFTEST identity real-remote-pull-bad rc=%d %s" % (rc, f)); ok &= rc == 1
    _git(rp2, "update-ref", "-d", "refs/remotes/origin/pull/real")
    _git(rp2, "update-ref", "refs/remotes/pull/main", rsha)
    f, rc = check_identity(rp2)
    print("SELFTEST identity remote-pull-main-bad rc=%d %s" % (rc, f)); ok &= rc == 1

    # 迭代8-R2a 洗红：浅克隆 HEAD 上是 gmail 提交 ⇒ 必须 FAIL rc=1 且输出含违规行（不得被 rc=2 掩盖）
    sh_bad_src = d / "sh_bad_src"; sh_bad_src.mkdir()
    _git(sh_bad_src, "init", "-q", "-b", "main")
    _wpol(sh_bad_src)
    (sh_bad_src / "a.txt").write_text("1\n", encoding="utf-8"); _git(sh_bad_src, "add", "a.txt")
    _git(sh_bad_src, "-c", "user.name=outsider", "-c", "user.email=outside@example.com",
         "commit", "-qm", "gmail-head")
    sh_bad_dst = d / "sh_bad_clone"
    cl2 = _sp.run(["git", "clone", "-q", "--depth", "1", "file://" + str(sh_bad_src), str(sh_bad_dst)],
                  capture_output=True, text=True)
    f, rc = check_identity(sh_bad_dst)
    txt2 = " ".join(f)
    print("SELFTEST identity shallow-gmail-bad rc=%d %s" % (rc, f))
    ok &= (cl2.returncode == 0 and rc == 1 and ("outside@example.com" in txt2 or "gmail" in txt2))

    # 非 git / 空仓 ⇒ UNVERIFIED rc=2（不是 rc=1 冒充）
    # 注意：TMPDIR 在 ~/.hermes 下（那是 git 仓），会向上找到 .git → 必须放 /tmp
    ng = Path(tempfile.mkdtemp(prefix="pgc-nongit-", dir="/tmp"))
    f, rc = check_identity(ng)
    print("SELFTEST identity non-git-unverified rc=%d %s" % (rc, f))
    ok &= (rc == 2 and "UNVERIFIED" in " ".join(f))
    er = d / "empty_repo"; er.mkdir(); _git(er, "init", "-q", "-b", "main")
    f, rc = check_identity(er)
    print("SELFTEST identity empty-repo-unverified rc=%d %s" % (rc, f))
    ok &= (rc == 2 and "UNVERIFIED" in " ".join(f))

    # 迭代10-T4：身份谓词单一 + 来自 policy.identity —— 任意 *@users.noreply.github.com 不再放行；
    # evidence.identity_allowed 与 pr_gate 的 _is_noreply 同输入同结论（root=gd 的 fixture policy：
    # allowed_emails=[ci-bot@acme.example], allowed_bot_idents=[GitHub <noreply@github.com>], 例外 1 笔）
    _id_allow = "aab117d0fb7d95982bd08d1fb031d97f5bda4d84"
    _id_cases = [("ci-bot <ci-bot@acme.example>", "", True),
                 ("GitHub <noreply@github.com>", "", True),
                 ("bot <12345+bot@users.noreply.github.com>", "", False),
                 ("outsider <random987@users.noreply.github.com>", "", False),
                 ("outsider <outside@example.com>", "", False),
                 ("outsider <outside@example.com>", _id_allow, True),
                 ("", "", False)]
    same = all(_EVID.identity_allowed(i, s, gd) == _is_noreply(i, s, gd) == want
               for i, s, want in _id_cases)
    print("SELFTEST identity-predicate-single %s" % (same,))
    ok &= same

    # 状态契约聚合：FAIL > UNVERIFIED > PASS
    vm = (_V.max_severity(0, 2), _V.max_severity(0, 1, 2), _V.max_severity(0, 0))
    print("SELFTEST verdict max_severity %s" % (vm,))
    ok &= (vm == (2, 1, 0))

    print("PRGATE SELFTEST " + ("ALL PASS" if ok else "FAIL"))
    return 0 if ok else 1


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", nargs="?")
    ap.add_argument("path", nargs="?")
    ap.add_argument("extra", nargs="?")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest or a.cmd is None:
        return selftest()
    p = Path(a.path)
    if a.cmd == "claims":
        fails, rc = check_claims(p, Path(a.extra) if a.extra else None)
    else:
        fn = {"english": check_english, "pr-body": check_pr_body,
              "review10": check_review10, "reply": check_reply,
              "identity": check_identity}.get(a.cmd)
        if fn is None:
            print("未知子命令: " + str(a.cmd), file=sys.stderr); return 2
        fails, rc = fn(p)
    for x in fails:
        print("FAIL " + x)
    print("PRGATE_%s %s rc=%d" % (a.cmd.upper(), "PASS" if rc == 0 else "FAIL", rc))
    return rc


if __name__ == "__main__":
    sys.exit(main())
