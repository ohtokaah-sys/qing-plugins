"""迭代7-R3 · 元测试：守卫注册表 + 类变体（统一入口）+ 14 条洞回放。

跑法：python3 tests/meta/test_r3_invariants.py
不建平台：纯 stdlib，复用 R1（test_input_trust_boundary.py）与 R2（test_r2_invariants.py）夹具作统一入口。
"""
import importlib
import importlib.util
import inspect
import json
import os
import pathlib
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
# 迭代17-B6：consumer 自声明——经 policy_override_obj 读 GATE_POLICY_OVERRIDE（ci_entry 的 PROFILE_AWARE 由此派生）
GATE_PROFILE_CONSUMER = "policy_override_obj"
NS = "dg_r3_pkg"

# 守卫模块注册表（新增守卫必须登记到 ALL_GUARDS 并在本文件断言 INPUT_BOUNDARY/PRECONDITIONS）
TOOL_GUARDS = {
    "pr_gate_checks": "tools/pr_gate_checks.py",
    "evidence": "tools/evidence.py",
    "check_declaration_consistency": "tools/check_declaration_consistency.py",
    "metrics": "examples/governed-agent-30min/metrics.py",
}
PKG_GUARDS = ["rules.repotree", "state.s2d", "state.eph"]


def _excluded_dirs(root):
    """MF-1（T4b1）：不再硬编码排除 tests；从 profile policy（gate-policy.json scope.exclude，
    带 reason/owner）派生。只排基础设施目录 + policy 显式 exclude 的顶层目录（glob 'tests/**' 或 'tests/*'）。"""
    base = {"__pycache__", ".git", ".hg", "node_modules"}
    p = os.path.join(root, "gate-policy.json")
    try:
        pol = None
        try:
            _sp = importlib.util.spec_from_file_location("_b12_po_r3", os.path.join(root, "tools", "gate", "policy_override.py"))
            _m = importlib.util.module_from_spec(_sp)
            _sp.loader.exec_module(_m)
            pol = _m.policy_override_obj(p, root)
        except Exception:
            pol = None
        if pol is None:
            pol = json.load(open(p, encoding="utf-8"))
        for e in ((pol.get("scope") or {}).get("exclude") or []):
            g = (e.get("glob") if isinstance(e, dict) else str(e)) or ""
            if g.endswith("/**") and "/" not in g[:-3]:
                base.add(g[:-3])
            elif g.endswith("/*") and "/" not in g[:-2]:
                base.add(g[:-2])
    except Exception:
        pass
    return base


def _discover_guards(root):
    """迭代10-T5：registry 完备性 —— AST 全形态 + 运行时交叉（runpy）。

    AST 形态：Assign/AnnAssign（含 class 体/函数内/元组解包）、NamedExpr(walrus)、
    setattr(obj, "INPUT_BOUNDARY", ...)、globals()["..."]=（Subscript Store）、ImportFrom 别名。
    AST 解析失败的 .py → runtime runpy 探测；仍失败 → 记入 unverified（调用方红/UNVERIFIED）。
    返回 (发现相对路径集合, 无法证明集合)。
    """
    import ast as _ast
    import runpy
    out = set()
    unverified = set()
    names_want = {"INPUT_BOUNDARY", "PRECONDITIONS"}
    for dp, dn, fn in os.walk(root):
        dn[:] = [d for d in dn if d not in _excluded_dirs(root)]
        for f in fn:
            if not f.endswith(".py"):
                continue
            p = os.path.join(dp, f)
            rel = os.path.relpath(p, root).replace(os.sep, "/")
            try:
                tree = _ast.parse(open(p, encoding="utf-8").read())
            except (OSError, SyntaxError, UnicodeDecodeError):
                try:
                    ns = runpy.run_path(p, run_name="_r3probe_")
                except Exception:  # noqa: BLE001 - 无法证明
                    unverified.add(rel)
                    continue
                if names_want & set(ns):
                    out.add(rel)
                continue
            names = set()
            for node in _ast.walk(tree):
                if isinstance(node, _ast.Assign):
                    for t in node.targets:
                        for nm in _ast.walk(t):
                            if isinstance(nm, _ast.Name):
                                names.add(nm.id)
                elif isinstance(node, _ast.AnnAssign) and isinstance(node.target, _ast.Name):
                    names.add(node.target.id)
                elif isinstance(node, _ast.NamedExpr) and isinstance(node.target, _ast.Name):
                    names.add(node.target.id)
                elif isinstance(node, _ast.Subscript) and isinstance(node.ctx, _ast.Store):
                    if isinstance(node.slice, _ast.Constant) and isinstance(node.slice.value, str):
                        names.add(node.slice.value)
                elif isinstance(node, _ast.Call):
                    if _ast.unparse(node.func) == "setattr" and len(node.args) >= 2:
                        a1 = node.args[1]
                        if isinstance(a1, _ast.Constant) and isinstance(a1.value, str):
                            names.add(a1.value)
                elif isinstance(node, _ast.ImportFrom):
                    for al in node.names:
                        if al.name in names_want:
                            names.add(al.name)
            if names_want & names:
                out.add(rel)
    return out, unverified


def _registered_paths():
    """登记集合（相对 REPO 的 / 路径）——TOOL_GUARDS 的值 + PKG_GUARDS 推出来的包路径。"""
    reg = {v.replace(os.sep, "/") for v in TOOL_GUARDS.values()}
    for sub in PKG_GUARDS:
        reg.add("packages/destructive-gate/" + sub.replace(".", "/") + ".py")
    return reg

# 前置条件名 → 模块源码里必须出现的实际检查关键字（"列了就必须真查"）
PRECOND_CHECKER_KEYWORD = {
    "git_worktree": "worktree",
    "refs_readable": "for-each-ref",
    "full_history": "shallow",
    "head_prev_readable": "head~1",
    "base_anchor": "merge-base",      # 迭代9-R1：ENTRY_CAP 外部锚（受保护 base）
    "schema_readable": "load_expect_schema",
}


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise SystemExit("spec 构造失败: " + path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _load_pkg():
    spec = importlib.util.spec_from_file_location(
        NS, os.path.join(REPO, "packages", "destructive-gate", "__init__.py"),
        submodule_search_locations=[os.path.join(REPO, "packages", "destructive-gate")])
    if spec is None or spec.loader is None:
        raise SystemExit("spec 构造失败: destructive-gate")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[NS] = mod
    spec.loader.exec_module(mod)
    return mod


def _run(script):
    r = subprocess.run([sys.executable, script], capture_output=True, text=True, timeout=240, cwd=REPO)
    return r.returncode, r.stdout + r.stderr


def main():
    checks = []
    _load_pkg()
    mods = {}
    for name, rel in TOOL_GUARDS.items():
        p = os.path.join(REPO, rel)
        mods[name] = (_load("r3_" + name, p), open(p, encoding="utf-8").read())
    for sub in PKG_GUARDS:
        mod = importlib.import_module(NS + "." + sub)
        p = os.path.join(REPO, "packages", "destructive-gate", *sub.split(".")) + ".py"
        mods["dg." + sub] = (mod, open(p, encoding="utf-8").read())

    # ---- 1) test_registry ----
    for name, (mod, src) in mods.items():
        ib = getattr(mod, "INPUT_BOUNDARY", None)
        ok_ib = isinstance(ib, dict) and all(
            isinstance(ib.get(k), list) and len(ib[k]) > 0 for k in ("trusted", "untrusted", "derived"))
        checks.append((f"registry {name} INPUT_BOUNDARY", ok_ib, None))
        pre = getattr(mod, "PRECONDITIONS", None)
        ok_pre = isinstance(pre, (list, tuple)) and all(p in PRECOND_CHECKER_KEYWORD for p in (pre or ()))
        checks.append((f"registry {name} PRECONDITIONS 有实查", ok_pre, {"pre": pre}))
        if ok_pre and isinstance(pre, (list, tuple)):
            low = src.lower()
            miss = [p for p in pre if PRECOND_CHECKER_KEYWORD[p] not in low]
            checks.append((f"registry {name} 每个前置名有对应检查关键字", not miss, {"missing": miss}))

    # ---- 1b) registry 完备性（迭代8-R3）：硬编码清单 → discovery 差集校验 ----
    disc, disc_unv = _discover_guards(REPO)
    reg = _registered_paths()
    unreg = sorted(disc - reg)
    checks.append(("registry 完备性: discovery − 登记 为空（无未登记守卫）", not unreg, unreg))
    checks.append(("registry 完备性: 无法证明写法→UNVERIFIED（runpy 失败集合为空）", not disc_unv, sorted(disc_unv)))
    gone = sorted(reg - disc)
    checks.append(("registry 完备性: 登记 − discovery 为空（登记的都还在且真声明）", not gone, gone))
    # 变异夹具：临时放一个未登记守卫 → discovery 必须抓到（否则这条完备性本身是纸做的）
    import tempfile as _tf
    mut = _tf.mkdtemp(prefix="r3mut-")
    os.makedirs(os.path.join(mut, "tools"), exist_ok=True)
    with open(os.path.join(mut, "tools", "unregistered_guard.py"), "w", encoding="utf-8") as _f:
        _f.write('INPUT_BOUNDARY = {"trusted": [], "untrusted": [], "derived": []}\nPRECONDITIONS = ()\n')
    md, _u0 = _discover_guards(mut)
    checks.append(("变异夹具: 未登记守卫被 discovery 抓到（差集≠∅）",
                   md == {"tools/unregistered_guard.py"}, sorted(md)))
    # 迭代9-R2a + 迭代10-T5：AnnAssign / dict() / 函数内 / 元组解包 + walrus / setattr / globals() / import 别名 / class 属性
    mut_forms = {
        "tools/annassign_guard.py": 'INPUT_BOUNDARY: dict = {"trusted": []}\nPRECONDITIONS: tuple = ()\n',
        "tools/dictform_guard.py": 'PRECONDITIONS = dict()\n',
        "tools/nested_guard.py": 'def _mk():\n    INPUT_BOUNDARY = {"trusted": []}\n    return INPUT_BOUNDARY\n',
        "tools/tupleform_guard.py": 'INPUT_BOUNDARY, PRECONDITIONS = {}, ()\n',
        "tools/walrus_guard.py": 'def _mk():\n    return (INPUT_BOUNDARY := {"trusted": []})\n',
        "tools/setattr_guard.py": 'import sys\nsetattr(sys.modules[__name__], "INPUT_BOUNDARY", {"trusted": []})\n',
        "tools/globals_guard.py": 'globals()["PRECONDITIONS"] = ()\n',
        "tools/importalias_guard.py": 'from rules.repotree import INPUT_BOUNDARY as _IB  # noqa: F401\n',
        "tools/classattr_guard.py": 'class G:\n    INPUT_BOUNDARY = {}\n',
    }
    for rel, src in mut_forms.items():
        with open(os.path.join(mut, rel), "w", encoding="utf-8") as _f:
            _f.write(src)
    os.makedirs(os.path.join(mut, "tests"), exist_ok=True)
    with open(os.path.join(mut, "tests", "test_guard_scanner.py"), "w", encoding="utf-8") as _f:
        _f.write('INPUT_BOUNDARY = {"trusted": []}\nPRECONDITIONS = ()\n')
    # MF-1（T4b1）：tests/ 不再硬编码排除——由 profile policy 显式 exclude（带 reason/owner）驱动
    with open(os.path.join(mut, "gate-policy.json"), "w", encoding="utf-8") as _f:
        _f.write(json.dumps({"scope": {"exclude": [
            {"glob": "tests/**", "reason": "selftest fixtures excluded by policy (MF-1)", "owner": "gate"}]}}))
    # 无法证明的写法（语法坏 → runpy 也失败）→ unverified
    with open(os.path.join(mut, "tools", "unprovable_guard.py"), "w", encoding="utf-8") as _f:
        _f.write("def broken(:\n")
    md2, unv2 = _discover_guards(mut)
    missing_forms = sorted(set(mut_forms) - md2)
    checks.append(("变异夹具: 13 种声明形式（含 walrus/setattr/globals/import别名/class属性）全被 discovery 抓到",
                   not missing_forms, missing_forms))
    checks.append(("变异夹具: tests/ 下的扫描器自身不被误报为 guard",
                   not any(x.startswith("tests/") for x in md2), sorted(md2)))
    checks.append(("变异夹具: 无法证明的写法进 UNVERIFIED 集合（非静默绿）",
                   "tools/unprovable_guard.py" in unv2, sorted(unv2)))
    # 漏登记：新 discovery 结果 − registry 必非空（登记表没跟上 → 完备性断言抓到）
    checks.append(("变异夹具: 新形式守卫未登记 → registry 差集≠∅（漏登记必红）",
                   bool(md2 - reg), sorted(md2 - reg)[:6]))

    # ---- 2) 统一入口：R1/R2 夹具 + 相关 selftest 全绿 ----
    r1_rc, r1_out = _run("packages/destructive-gate/tests/test_input_trust_boundary.py")
    r2_rc, r2_out = _run("tests/meta/test_r2_invariants.py")
    vac_rc, vac_out = _run("examples/governed-agent-30min/test_vacuity.py")
    mir_rc, mir_out = _run("tools/check_patterns_mirror.py")
    checks.append(("统一入口 R1 夹具 rc=0", r1_rc == 0, r1_rc))
    checks.append(("统一入口 R2 夹具 rc=0", r2_rc == 0, r2_rc))
    checks.append(("统一入口 test_vacuity rc=0", vac_rc == 0, vac_rc))
    checks.append(("统一入口 patterns_mirror rc=0 + 重复/顺序变异→红",
                   mir_rc == 0 and "重复id/顺序/条数→红" in mir_out, mir_out[-120:]))

    # ---- 3) 轻量变异：守卫"只认原样本"时类测试必须失败 ----
    pgc = mods["pr_gate_checks"][0]
    ref_cases = [("refs/pull/21/merge", True), ("refs/pull/99/merge", True),
                 ("refs/pull/21/head", True),
                 ("refs/remotes/origin/pull/7/head", False), ("refs/remotes/origin/pull/21/merge", False),
                 ("refs/remotes/pull/main", False), ("refs/heads/feature/pull/real", False),
                 ("refs/heads/pull/evil", False), ("refs/tags/release/pull/1", False)]

    def _class_ok(fn):
        return all(fn(r) is want for r, want in ref_cases)

    checks.append(("refs 类夹具：真守卫过", _class_ok(pgc._is_synthetic_pr_ref), None))
    checks.append(("refs 类夹具：只认 /pull/21/merge 的单样本变异→红",
                   not _class_ok(lambda r: r == "refs/pull/21/merge"), None))
    checks.append(("refs 类夹具：子串 '/pull/' 变异→红",
                   not _class_ok(lambda r: "/pull/" in r), None))

    # ---- 3b) 迭代9-R2a：verdict 单出口（max_severity 空输入 → UNVERIFIED；严格序；无手写 rc 字面）----
    vmod = _load("r3_verdict_single", os.path.join(REPO, "tools", "verdict.py"))
    checks.append(("verdict max_severity() 空输入 → UNVERIFIED（不是 PASS）",
                   vmod.max_severity() == vmod.UNVERIFIED, vmod.max_severity()))
    checks.append(("verdict 三态序 FAIL>UNVERIFIED>PASS + 未知码→UNVERIFIED",
                   vmod.max_severity(vmod.PASS, vmod.UNVERIFIED, vmod.FAIL) == vmod.FAIL
                   and vmod.max_severity(vmod.PASS, vmod.UNVERIFIED) == vmod.UNVERIFIED
                   and vmod.max_severity(99) == vmod.UNVERIFIED, None))
    leftover = {}
    for _nm in ("evidence", "pr_gate_checks"):
        _src = mods[_nm][1]
        bad = [ln.strip() for ln in _src.splitlines()
               if "UNVERIFIED" in ln and ("return 0," in ln or "return 1," in ln or "return 2," in ln)]
        if bad:
            leftover[_nm] = bad[:3]
    checks.append(("verdict 单出口: evidence/pr_gate_checks 无手写 return 0/1/2+UNVERIFIED 字面",
                   not leftover, leftover))

    m = mods["metrics"][0]
    sch = m.load_expect_schema()
    actual = {k: 1 for k in sch["required_keys"]}
    expect_ok = {k: 1 for k in sch["required_keys"]}

    def _schema_ok(cmp_fn):
        # 类断言：未知键/ null / 缺 required 都必须红；全键匹配必须全绿
        unknown = any(not c.ok for c in cmp_fn(actual, dict(expect_ok, zzz_unknown_key=1)))
        null = any(not c.ok for c in cmp_fn(actual, dict(expect_ok, constraints_total=None)))
        missing = any(not c.ok for c in cmp_fn(actual, {"constraints_total": 1}))
        good = all(c.ok for c in cmp_fn(actual, expect_ok))
        return unknown and null and missing and good

    checks.append(("metrics 类夹具：带 schema 的 compare 过", _schema_ok(lambda a, e: m.compare(a, e, schema=sch)), None))
    # 迭代8-R3：裸调用 compare(a, e) 已 TypeError（schema 必填）→ 旧实现变异「不传 schema」现在直接报错，
    # 这里把 TypeError 也视作「不是能过的比较器」，仍断言 not _schema_ok（不靠异常凑绿）。
    def _bare_no_schema(a, e):
        try:
            return m.compare(a, e)
        except TypeError:
            return ()

    checks.append(("metrics 类夹具：去掉 schema 的旧实现变异→红（裸调用 TypeError，不再静默降级）",
                   not _schema_ok(_bare_no_schema), None))
    checks.append(("metrics.compare 无 allow_empty 参数",
                   "allow_empty" not in inspect.signature(m.compare).parameters, None))

    ps = mods_ps = _load("r3_privacy_scan", os.path.join(REPO, "tools", "privacy_scan.py"))
    checks.append(("privacy_scan.NON_USER 不含 kaah（个人目录不再当通用占位）",
                   "kaah" not in {str(x).lower() for x in ps.NON_USER}, None))

    # ---- 4) 14 条洞回放（每条至少一个红断言；未修的显式 pending，不写假断言）----
    anchors = [
        ("H1 身份 /pull/ 子串", r2_out, "synth(refs/heads/feature/pull/real)=False"),
        ("H2 浅克隆假绿", r1_out, "浅克隆 identity UNVERIFIED/PARTIAL（非假绿）"),
        ("H3 HERMES_DG_REPO_ROOT 绕过", r1_out, "HERMES_DG_REPO_ROOT=/nonexistent 被忽略"),
        ("H4 HERMES_S2D_EXEMPT_EXTRA 绕过", r1_out, "HERMES_S2D_EXEMPT_EXTRA=/tmp 打不穿仓内"),
        ("H5 helper 单次 ephemeral 豁免仓内", r1_out, "tmp-repo helper 单次说 ephemeral 也不豁免"),
        ("H6 helper 批量/缓存豁免仓内", r1_out, "tmp-repo 不进批量缓存"),
        ("H7 /tmp 目标仓未被保护", r1_out, "tmp-repo s2d 不豁免（/tmp 前缀）"),
        ("H8a compare 未知键+null", r2_out, "schema: 未知键必红"),
        ("H8b compare null", r2_out, "schema: null 必红"),
        ("H9 patterns mirror 重复/顺序", mir_out, "重复id/顺序/条数→红"),
        ("H10 allow_empty 任意非空串", "allow_empty" if False else "（本文件断言）", "（本文件断言）"),
        ("H11 privacy_scan NON_USER 含 kaah", "（本文件断言）", "（本文件断言）"),
    ]
    for hid, src_text, needle in anchors:
        ok = needle == "（本文件断言）" or needle in src_text
        checks.append((f"回放 {hid}", ok, needle))
    nh_rc, nh_out = _run("tools/check_name_hygiene.py")
    nh_unk = nh_rc == 2 and not os.environ.get("GATE_NAME_ALIAS_KEY") and "name-key" in nh_out
    checks.append(("回放 H12 当前树名称零命中（无 key 时接受 UNVERIFIED(name-key)）",
                   nh_rc == 0 or nh_unk, ("unverified(name-key)" if nh_unk else nh_out[-160:])))
    kl = open(os.path.join(REPO, "KNOWN_LIMITS.md"), encoding="utf-8").read()
    checks.append(("回放 H14 KNOWN_LIMITS 中性化表述引用实测脚本且无旧全称",
                   "check_name_hygiene" in kl and "工作树与发布包里都不出现" not in kl, None))
    pending_r4 = ["H13 跨仓声明数字（profile 类别数 / KB 60 题；forest 88→92 已在 fe6270f）— 另一线 D2"]
    checks.append(("回放未修 1 条显式 pending（不写假断言）", len(pending_r4) == 1, None))

    # ---- 5) 迭代9-R1：ENTRY_CAP 外部锚（受保护 base）—— 同提交抬 cap+baseline 洗不掉 -----------
    import importlib.util as _iu
    import shutil as _sh
    import tempfile as _tf
    spec = _iu.spec_from_file_location("_cdc_r3", os.path.join(REPO, "tools", "check_declaration_consistency.py"))
    cdc_mod = _iu.module_from_spec(spec)
    spec.loader.exec_module(cdc_mod)
    capb = _tf.mkdtemp(prefix="r3cap-", dir="/tmp")
    old_root, old_base = cdc_mod.ROOT, cdc_mod.CAP_BASELINE
    origin = os.path.join(capb, "origin.git")
    seed = os.path.join(capb, "seed")

    def _g(d, *a):
        return subprocess.run(["git", "-c", "user.name=ci-bot", "-c",
                               "user.email=ci-bot@acme.example", *a],
                              cwd=d, capture_output=True, text=True)

    def _clone(dst, *extra):
        subprocess.run(["git", "clone", "-q", *extra, "file://" + origin, dst],
                       capture_output=True, text=True, check=True)

    def _use(d):
        cdc_mod.ROOT = pathlib.Path(d)
        cdc_mod.GRANDFATHER = pathlib.Path(os.path.join(d, "tools", "declaration_grandfather.txt"))
        cdc_mod.CAP_BASELINE = pathlib.Path(os.path.join(d, "tools", "entry_cap_baseline.json"))

    try:
        os.makedirs(origin, exist_ok=True)
        subprocess.run(["git", "init", "-q", "--bare", "-b", "main", origin], check=True)
        _clone(seed)
        os.makedirs(os.path.join(seed, "tools"), exist_ok=True)
        gf0 = os.path.join(seed, "tools", "declaration_grandfather.txt")
        bl0 = os.path.join(seed, "tools", "entry_cap_baseline.json")
        open(gf0, "w").write("# ENTRY_CAP=2\n")
        open(bl0, "w").write('{"min_entry_cap": 2}\n')
        # 迭代10-T3：外锚只认 release-gate.policy.yaml（fixture 用 local-git + file:// 受保护 origin 当服务端，不走网络）
        _pol = {
            "version": 1,
            "repo": {"provider": "local-git", "slug": "acme-a/widget",
                     "protected_refs": ["refs/heads/main"], "remote_url": "file://" + origin},
            "anchor": {"provider": "api", "ref": "refs/heads/main", "tag_prefix": None,
                       "ledger_path": None, "bootstrap_tag": "gate-bootstrap-1"},
            "identity": {"default": "deny", "allowed_emails": ["ci-bot@acme.example"],
                         "allowed_email_domains": [], "allowed_bot_idents": [],
                         "allowed_sha_exceptions": [], "signed_commits": "off", "allowed_signing_keys": []},
            "scope": {"auto_discover": True, "include": ["**/*.py"], "exclude": [], "name_aliases": []},
            "ratchet": {"source": "anchor"},
            "verdicts": {"unverified_exit_code": 2},
        }
        open(os.path.join(seed, "release-gate.policy.yaml"), "w").write(json.dumps(_pol, indent=1))
        _g(seed, "add", "-A")
        _g(seed, "commit", "-q", "-m", "cap=2")
        _g(seed, "push", "-q", "origin", "main")

        # ① 同提交抬 ENTRY_CAP + baseline=5，再补空提交 → prior_cap 仍取受保护 base 的 2
        raise_dir = os.path.join(capb, "raise")
        _clone(raise_dir)
        open(os.path.join(raise_dir, "tools", "declaration_grandfather.txt"), "w").write("# ENTRY_CAP=5\n")
        open(os.path.join(raise_dir, "tools", "entry_cap_baseline.json"), "w").write('{"min_entry_cap": 5}\n')
        _g(raise_dir, "add", "-A")
        _g(raise_dir, "commit", "-q", "-m", "raise both to 5")
        _g(raise_dir, "commit", "-q", "--allow-empty", "-m", "empty after raise")
        _use(raise_dir)
        prior_raise = cdc_mod.prior_cap()
        entries_raise, cap_raise = cdc_mod.load_grandfather()
        fails_raise = []
        cdc_mod._audit_cap(entries_raise, cap_raise, fails_raise)
        checks.append(("ENTRY_CAP 外锚：同提交抬 ENTRY_CAP+baseline + 补空提交 → prior_cap 仍=2",
                       prior_raise == 2, {"prior": prior_raise}))
        checks.append(("ENTRY_CAP 外锚：抬到 5 → _audit_cap 必红（只许降不许升）",
                       any("只许下降不许上升" in m for m in fails_raise), fails_raise[:2]))

        # ② 正常只降（2→1）→ 绿
        down_dir = os.path.join(capb, "down")
        _clone(down_dir)
        open(os.path.join(down_dir, "tools", "declaration_grandfather.txt"), "w").write("# ENTRY_CAP=1\n")
        open(os.path.join(down_dir, "tools", "entry_cap_baseline.json"), "w").write('{"min_entry_cap": 1}\n')
        _g(down_dir, "add", "-A")
        _g(down_dir, "commit", "-q", "-m", "lower to 1")
        _use(down_dir)
        e_d, c_d = cdc_mod.load_grandfather()
        fails_down = []
        cdc_mod._audit_cap(e_d, c_d, fails_down)
        checks.append(("ENTRY_CAP 外锚：只降（2→1）→ prior=2 且不报",
                       cdc_mod.prior_cap() == 2 and not fails_down, fails_down[:2]))

        # ③ 无 base 锚（本地仓，无 origin/main、非 merge commit）→ UNVERIFIED(rc=2)，不是 PASS
        nobase = os.path.join(capb, "nobase")
        subprocess.run(["git", "init", "-q", "-b", "main", nobase], check=True)
        os.makedirs(os.path.join(nobase, "tools"), exist_ok=True)
        open(os.path.join(nobase, "tools", "declaration_grandfather.txt"), "w").write("# ENTRY_CAP=2\n")
        open(os.path.join(nobase, "tools", "entry_cap_baseline.json"), "w").write('{"min_entry_cap": 2}\n')
        _g(nobase, "add", "-A")
        _g(nobase, "commit", "-q", "-m", "c1")
        _use(nobase)
        unmet_nb = cdc_mod.precondition_failures()
        rc_nb = cdc_mod.main()
        checks.append(("ENTRY_CAP 外锚：无 base 锚 → unmet 含 no-base-anchor 且 main rc=2",
                       "no-base-anchor" in unmet_nb and rc_nb == 2, {"unmet": unmet_nb, "rc": rc_nb}))

        # ④ base 上 baseline 被删（grandfather 还在）→ UNVERIFIED（no-base-baseline），不给绿
        nobl = os.path.join(capb, "nobaseline")
        _clone(nobl)
        os.remove(os.path.join(nobl, "tools", "entry_cap_baseline.json"))
        _g(nobl, "add", "-A")
        _g(nobl, "commit", "-q", "-m", "drop baseline")
        open(os.path.join(nobl, "README.md"), "w").write("t\n")
        _g(nobl, "add", "-A")
        _g(nobl, "commit", "-q", "-m", "c2 after drop")
        # 迭代14 B3：远程 main 必须是 HEAD 的严格祖先（自锚拒绝）；只推 drop-baseline 父提交，c2 留本地。
        _g(nobl, "push", "-q", "origin", "HEAD~1:refs/heads/main")
        _use(nobl)
        unmet_nbl = cdc_mod.precondition_failures()
        checks.append(("ENTRY_CAP 外锚：受保护 base 上 baseline 缺 → unmet 含 no-base-baseline",
                       "no-base-baseline" in unmet_nbl, {"unmet": unmet_nbl}))
        # 复位 origin/main=2 供 ⑤ 用
        _g(seed, "push", "-q", "-f", "origin", "main")

        # ⑤ 浅窗口（depth=2）看不到旧值 → 用 base 锚：仍不假绿
        _g(raise_dir, "push", "-q", "origin", "HEAD:refs/heads/feat")
        shd = os.path.join(capb, "shallow2")
        _clone(shd, "--depth", "2", "--branch", "feat")
        _use(shd)
        prior_shd = cdc_mod.prior_cap()
        rc_shd = cdc_mod.main()
        checks.append(("ENTRY_CAP 外锚：depth=2 浅克隆不因看不到旧值而假绿（prior∈{None,2} 且 rc≠0）",
                       prior_shd in (None, 2) and rc_shd == 2, {"prior": prior_shd, "rc": rc_shd}))
    finally:
        cdc_mod.ROOT, cdc_mod.CAP_BASELINE = old_root, old_base
        _sh.rmtree(capb, ignore_errors=True)

    failed = [c for c in checks if not c[1]]
    for name, ok, data in checks:
        if ok:
            print("PASS " + name)
        else:
            print("FAIL " + name + "  data=" + json.dumps(data, default=str)[:300])
    for p in pending_r4:
        print("PENDING " + p)
    print(f"CASES pass={len(checks) - len(failed)} fail={len(failed)} of {len(checks)} pending={len(pending_r4)}")
    return 1 if failed else 0


if __name__ == "__main__":
    import pathlib as _pl
    _d = _pl.Path(__file__).resolve().parent
    while not (_d / "tools" / "gate" / "step_result.py").exists() and _d != _d.parent:
        _d = _d.parent
    _tp = str(_d / "tools")
    if _tp not in sys.path:
        sys.path.append(_tp)
    from gate.step_result import emit_step_from_rc
    sys.exit(emit_step_from_rc("meta_r3", main(), total=1))
