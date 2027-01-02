#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CI 单入口：一条命令 = 老 `make ci` 的同一套检查（入口本身纯标准库，Windows/PowerShell 侧也能跑；
第 5 步 scripts/adopt_smoke.py 要调 bash，属唯一例外，见文末「提示」）。

为什么有它：`make ci` 只能在装了 make 的机器上用。把整条链收进一个 Python 入口后，
「跑全套检查」这件事就不再依赖 make（bash 只剩第 5 步一处，缺了会红不会静默跳过），
退出码语义与 `make ci` 保持一致（0=全绿，非 0=有失败）。

链上九步（顺序 = 老 make ci 的顺序，privacy_scan 单列是为了拿到它自己的机读结果）：
  1. ci_checks.py                            结构与规则层（含仓级隐私两条）
  2. privacy_scan.py                         隐私扫描（与 1 里的两条互为对照，重复但有独立结论）
  3. gen_baseline.py --check                 测试基线一致性
  4. tests/ci/test_ci_checks_degenerate.py   退化夹具（守卫真的会红吗）
     tests/ci/test_ci_entry_contract.py      入口契约（--list 裸名 / --help 带步→命令 / --json 的 stderr 为空）
  5. scripts/adopt_smoke.py                  外部最短路径冒烟 + 退化
  6. tests/git_meta/test_descriptive_reference.py  描述性引用的元数据（文案里的数 vs git 事实）
  7. tests/cross_engine/run.py               claims 覆盖（认领的条数 vs 实测能覆盖的条数）
  8. demo/demo.py + demo/_mutant.py          demo 必须全绿，变异体必须被抓到（后者期望 rc=1）
  9. examples/governed-agent-30min/run.py    30 分钟切片（四场景表 + expect.json 比对；目录移走即红）

第 6-8 步对应原先「目录在仓里、但没有任何闸跑它」的那三处（`tests/git_meta/`、`tests/cross_engine/`、
`demo/`）：移走它们，`make ci` 原先照样 18/18 全绿 —— 三个目录的守卫等于纸做的。现在各占一条记录，
移走即红（子进程起不来 ⇒ 该步记 fail）。

用法：
  python3 tools/ci_entry.py                      # 等价 make ci：人读，末行 SUMMARY
  python3 tools/ci_entry.py --json               # 机读：stdout 整份是 JSON（rc 在 JSON 里）
  python3 tools/ci_entry.py --only privacy_scan  # 只跑指定步骤（逗号分隔可多选）：未选的记 skip，
                                                # skip 不导致 rc 非 0（rc 由 fail/unverified 决定），JSON 带 partial=true
  python3 tools/ci_entry.py --list               # 列步骤名

--json 结构（固定）：
  {"checks":[{"name","status","detail"}], "summary":{"pass","fail","skip","unverified","total"},
   "rc":N, "partial":true|false, "unverified":N, "anchor":SHA_or_"", "head":SHA_or_""}
  status 取值只有小写四态 pass|fail|skip|unverified；出现集合外的值（含大写 "PASS"）⇒ stderr 报「非法 status」
  且进程非 0（不认识的状态不许静默传进 JSON —— 下游按 status 计数时会被吞掉，正是假绿的来源）。
  partial=true 表示这次是部分执行（--only）：未选步骤各记一条 skip，skip 不导致非 0。
  anchor/head（迭代15-B2）：anchor=顶层解析的 base 锚（无则 ""），head=`git rev-parse HEAD`（无则 ""）；
  ci_contract 对声明式 unverified 用它们做锚/head 绑定（缺锚/伪造锚/错 head → 红）。
  末行 SUMMARY 只在文本模式打：JSON 模式下 stdout 必须整份可解析（下游 `json.load` 直接吃），
  一行人读尾巴会让它当场 ValueError。两者数字同源（同一份 records），不会一处说 12 一处说 13。

退出码（四态，与 make ci 旧口径不同）：0=无 fail 且无 unverified（含只有 skip 的部分执行）｜
  1=有 fail｜2=有 unverified 且无 fail（含 no-key 契约）/ 参数错误（--only 未知步骤）/ 子检查器给出非法 status
提示：本入口本身是纯标准库，但链上第 5 步 scripts/adopt_smoke.py 需要 bash（调 quickstart/check.sh），
      缺 bash 时该步记 fail（RC≠0），不静默跳过；Windows 走 Git-Bash / WSL。
"""
import argparse
import hashlib
import json
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
PY = sys.executable or "python3"

# (步骤名, 命令表, 该步骤支持 --json 吗)
# 命令表两种写法：list[str] = 单条命令（期望 rc=0）；list[(argv, 期望rc)] = 多条按序跑，
# 任何一条的实际 rc ≠ 它的期望 rc ⇒ 整步 fail（demo 用第二种，见下）。
STEPS = (
    ("ci_checks", ["tools/ci_checks.py"], True),
    ("privacy_scan", ["tools/privacy_scan.py"], True),
    ("baseline_check", ["tools/gen_baseline.py", "--check"], False),
    # ci 自身的两条夹具：①退化态必须红 ②入口契约（--list/--help/--json stderr）
    ("degenerate", [(["tests/ci/test_ci_checks_degenerate.py"], 0),
                    (["tests/ci/test_ci_entry_contract.py"], 0)], False),
    ("adopt_smoke", ["scripts/adopt_smoke.py"], False),
    ("git_meta", ["tests/git_meta/test_descriptive_reference.py"], False),
    ("cross_engine", ["tests/cross_engine/run.py"], False),
    # demo.py 演「拦/放/边界」三条，必须全绿；_mutant.py 把判据改坏后必须被抓到 ——
    # 期望 rc=1。变异抓不住（rc=0）要记红，否则「demo 证明门禁会红」这句话没人验。
    ("demo", [(["demo/demo.py"], 0), (["demo/_mutant.py"], 1)], False),
    # 迭代8-R3 接线：meta 元测试（registry 完备性/类变体/统一入口）与名称卫生守卫进默认链；
    # 它们红时 ci_entry 必须非 0（迭代7 时这两条 0 引用：红了 ci_entry 仍 23/23 —— 纸做的）。
    ("meta_r3", ["tests/meta/test_r3_invariants.py"], False),
    ("name_hygiene", ["tools/check_name_hygiene.py"], False),
    # 迭代9-R3b：声明数字生成化 —— KNOWN_LIMITS 别名计数生成块与现算对账（手改文档/新提交含别名 → 红）
    ("declarations", ["tools/gen_declarations.py", "--check"], False),
    # 迭代9-R3c：攻击面枚举表完整性 + 棘轮（env 覆盖 / fixture 存在 / md 一致；手改或漏格 → 红）
    ("attack_surface", ["tools/attack_surface_check.py", "--check"], False),
    # T12-3 A：manifest/lock 校验与 gate selftest 全量进默认链（不再只手跑）；selftest 每模块超时见 runner
    ("manifest_check", ["-m", "tools.gate.manifest", "--check"], False),
    # R12-P1-10：trustroot AST 闸进入默认链（不再存在零调用方的「死门禁」）
    ("trustroot_gate", ["tools/trustroot_gate.py"], False),
    ("gate_selftests", ["tools/run_gate_selftests.py"], False),
    # T12-5：CI 凭据边界静态审计 + 候选无 key / 基控制面 keyed 合成夹具（不读真实 secret）
    ("ci_boundary", ["tests/ci/test_t12_5_ci_boundary.py"], False),
    # 30 分钟切片（examples/governed-agent-30min）：--check 对 expect.json；
    # --selftest-paths 断言运行期只读仓内文件（脱离宿主的机械证据）。
    # 目录被移走 ⇒ 子进程起不来 ⇒ 本步记 fail（不是「目录在仓里没人跑」）。
    # 迭代10-T6 接线：T4/T5 新测试进默认链（不再孤立脚本）：三态出口 / 合成仓 provider e2e /
    # 合成仓 scope+名称卫生 e2e / 攻击电池（controls 绿 + 0 VULN；含 anchor/identity/scope/registry/name 族）
    ("generalization",
     [(["tests/meta/test_t4_ci_tristate.py"], 0),
      (["tests/generalization/test_providers_e2e.py"], 0),
      (["tests/generalization/test_scope_e2e.py"], 0)], False),
    ("attack_battery", ["tests/generalization/attack_battery.py", "--tree", ".", "--gate"], False),
    ("portability_literals", ["tools/check_portability_literals.py"], False),
    ("governed-demo",
     [(["examples/governed-agent-30min/run.py", "--check"], 0),
      (["examples/governed-agent-30min/run.py", "--selftest-paths"], 0),
      # S2 VACUITY 下限夹具（空 expect / 0 记录必须红，正常全绿）
      (["examples/governed-agent-30min/test_vacuity.py"], 0)], False),
)

# 可点名的扩展步骤（不在默认链里）：`test` = 老 `make test` 的那四段，实现只在
# tools/ci_test_segments.py（Makefile 的 test 目标也转发到它，判据只有一份）。
# 为什么不进默认链：链上第 3 步 gen_baseline --check 自己就要跑两遍这四段（两口径），
# test 若也在默认链，一次 make ci 就会把四段回归跑三遍 —— 检查链会从「结构检查」变成全量回归。
# 要用就点名：python3 tools/ci_entry.py --only test（tools/gen_baseline.py 就是这么调的）。
EXTRA_STEPS = (
    ("test", ["tools/ci_test_segments.py"], False),
)
ALL_STEPS = STEPS + EXTRA_STEPS
TAG = {"pass": "PASS", "fail": "FAIL", "skip": "SKIP", "unverified": "UNVERIFIED"}
# 迭代10-T4：三态贯穿到最外层 —— rc 0/2/1 对应 pass/unverified/fail（UNVERIFIED 不再折进 fail 或 skip）
LEGAL_STATUS = ("pass", "fail", "skip", "unverified")


_RUN_ENV = None   # B10：--profile 物化 override 后传给认得 profile 的消费者子进程（其余步骤不注入）


def _gate_tools_dir():
    """迭代16-B3：把 tools/ 挂上 sys.path（复用既有 anchor_provider 的注入方式）。"""
    td = str(ROOT / "tools")
    if td not in sys.path:
        sys.path.append(td)
    return td


def _step_timeout(step_name):
    """迭代16-B3：步级超时预算只从 tools/gate/timeouts.py 单源取（本文件不写字面量）。"""
    _gate_tools_dir()
    from gate import timeouts as _TO
    return _TO.ci_step_timeout_s(step_name)


def _run(argv, timeout_s):
    """迭代16-B3：外层步级超时 + 独立进程组回收（孙子进程一起 killpg）。

    预算来自 timeouts.ci_step_timeout_s（单源）；返回 run_with_group_kill 的结构化结果
    {rc,out,err,timed_out,spawn_error}，超时/起不来由调用方按三态契约落 status/rc。
    """
    _gate_tools_dir()
    from gate.proc import run_with_group_kill
    return run_with_group_kill([PY] + argv, str(ROOT), _RUN_ENV, timeout_s)


# B10/B12：主链步骤分档（只列与 policy 有关步骤）
# B12：9 步补接线（privacy_scan/declarations/attack_surface/trustroot_gate/gate_selftests/
#      portability_literals/meta_r3 + 原 3 步）。generalization/attack_battery 是夹具仓 test runner，
#      不读被审仓 policy（无消费点），不属于 profile-dependent，不应用 --profile 覆盖、也不应记
#      profile-unconsumed；保留在 PROFILE_DEPENDENT 会造成假残余（R15-b12 主控修正）。
# 迭代16-B3 起从「实际消费点」派生，但当时 PROFILE_AWARE = PROFILE_DEPENDENT 恒等 → 差值恒为空、
# profile-unconsumed 分支是死代码（eval1-G1 / eval2-F16-02 / eval4-N-02）。
# 迭代17-B6：改成 ①消费者自己声明 ②按「声明 + 源码接线」双证据派生，可证伪：
#   ① 读被审仓 policy 的入口脚本在模块顶层写 GATE_PROFILE_CONSUMER = "<它调用的 override 接线入口>"，
#      入口须 ∈ PROFILE_WIRED_ENTRY_SYMBOLS（compile_policy / load_merged_policy / policy_override_obj
#      ——这三个函数会读 GATE_POLICY_OVERRIDE 环境变量）。
#   ② ci_entry 从 ALL_STEPS 命令表抽每步入口脚本（.py 路径；-m pkg.mod → pkg/mod.py），扫声明得
#      PROFILE_DEPENDENT（声明了=读 policy）；PROFILE_AWARE = 声明了 且 入口在接线名单 且 源码里真有
#      `<入口>(` 调用。摘掉 consumer 的接线调用 ⇒ 该步掉出 PROFILE_AWARE ⇒ 差值非空 ⇒ --profile 时记
#      <step>.profile-unconsumed unverified、顶层 rc=2（主链级用例
#      tests/ci/test_ci_entry_contract.py::profile_wiring_removal_turns_red）。
#   ③ gate_selftests 不再是消费方：runner 默认给 selftest 子进程清 ambient GATE_POLICY_OVERRIDE
#      （run_gate_selftests._child_env / PROFILE_OVERRIDE_OPT_IN=()），--profile 覆盖到不了 selftest；
#      原先登记的 tools/gate/compiled_policy.py 只是库文件、不是该步的消费点 ⇒ 不进 PROFILE_DEPENDENT
#      （不注入 override，行为与 B12 等效），也不记 profile-unconsumed。语义：selftest 恒 hermetic 跑夹具。
PROFILE_WIRED_ENTRY_SYMBOLS = ("compile_policy", "load_merged_policy", "policy_override_obj")


def _step_entry_scripts(argv):
    """每步入口脚本绝对路径：支持 list[str]（单条命令）与 list[(argv, rc)]（多条）两种命令表写法；
    `-m pkg.mod` 解析成 pkg/mod.py。"""
    if argv and isinstance(argv[0], (list, tuple)):
        cmds = [item[0] for item in argv if isinstance(item, (list, tuple)) and item]
    else:
        cmds = [argv]
    paths = []
    for cmd in cmds:
        toks = list(cmd) if isinstance(cmd, (list, tuple)) else [cmd]
        for i, tok in enumerate(toks):
            if tok == "-m" and i + 1 < len(toks):
                paths.append(str(ROOT / (str(toks[i + 1]).replace(".", "/") + ".py")))
            elif isinstance(tok, str) and tok.endswith(".py"):
                paths.append(str(ROOT / tok))
    return paths


def _profile_consumer_decl(script):
    """入口脚本的消费者自声明：顶层 `GATE_PROFILE_CONSUMER = "<接线入口>"` → (入口名, 源码)。"""
    try:
        src = pathlib.Path(script).read_text(encoding="utf-8")
    except OSError:
        return None
    for ln in src.splitlines():
        st = ln.strip()
        if st.startswith("GATE_PROFILE_CONSUMER") and "=" in st:
            sym = st.split("=", 1)[1].strip().strip("'\"")
            if sym.isidentifier():
                return sym, src
    return None


def _derive_profile_steps():
    """从 ALL_STEPS 命令表 + 消费者自声明派生 (dependent, aware)，不手抄名单。"""
    dependent, aware = [], []
    for step, argv, *_rest in ALL_STEPS:
        decl = None
        for sp in _step_entry_scripts(argv):
            decl = _profile_consumer_decl(sp)
            if decl:
                break
        if not decl:
            continue
        dependent.append(step)
        sym, src = decl
        if sym in PROFILE_WIRED_ENTRY_SYMBOLS and (sym + "(") in src:
            aware.append(step)
    return tuple(dependent), tuple(aware)


PROFILE_DEPENDENT, PROFILE_AWARE = _derive_profile_steps()
# 消费点文件表（派生结果留档；主链判定只认 PROFILE_DEPENDENT / PROFILE_AWARE）
PROFILE_CONSUMPTION_POINTS = {
    step: os.path.relpath((_step_entry_scripts(argv) or [str(ROOT)])[0], str(ROOT))
    for step, argv, *_rest in ALL_STEPS
    if step in PROFILE_DEPENDENT
}


def _profile_unconsumed(name):
    """B10：--profile 生效时「读 policy 却没接 override」的步骤 → unverified（rc→2），不静默。"""
    return name in PROFILE_DEPENDENT and name not in PROFILE_AWARE


def _prepare_profile_override(profile):
    """B10：--profile DIR|名 → 校验 overlay + 物化已合并 policy JSON 到临时文件。
    返回 (path, "") 或 (None, 原因)。任何不合法都显式报错（不静默退默认 policy）。"""
    import tempfile
    root = str(ROOT)
    env = dict(os.environ)
    env["PYTHONPATH"] = root + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    code = """
import json
from tools.gate import profile as pm
from tools.gate import compiled_policy as cp
from tools.gate import policy as pol
ovp = pm.resolve_overlay_file(%r, %r, None)
if not ovp:
    print(json.dumps({'err': '找不到 profile overlay：%%s（--profile 需为含 policy_overlay.json 的目录或 profile 名）' %% (%r,)}))
else:
    try:
        pm.parse_overlay_bytes(open(ovp, 'rb').read())
        obj = dict(cp.compile_policy(repo_root=%r, profile=%r))
        errs, _w = pol.validate_obj(obj)
        if errs:
            print(json.dumps({'err': 'profile 合并后 policy schema 校验失败：' + '; '.join(errs[:3])}))
        else:
            print(json.dumps({'obj': obj}, ensure_ascii=False))
    except Exception as e:
        print(json.dumps({'err': 'profile overlay 校验/合并失败：%%s' %% (e,)}))
""" % (root, profile, profile, root, profile)
    try:
        r = subprocess.run([PY, "-c", code], cwd=root, capture_output=True, text=True, env=env, timeout=60)
        data = json.loads(r.stdout.strip().splitlines()[-1]) if r.stdout.strip() else {}
    except Exception as exc:  # noqa: BLE001  # reason: 解析/子进程失败一律 fail-closed
        return None, "profile 解析失败：%r" % (exc,)
    if data.get("err") or "obj" not in data:
        return None, data.get("err") or (r.stderr.strip()[-300:] or "profile 解析失败")
    td = tempfile.mkdtemp(prefix="ci-profile-")
    path = os.path.join(td, "policy.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data["obj"], f, ensure_ascii=False, indent=1)
    return path, ""


def _tail(text):
    lines = [ln for ln in (text or "").splitlines() if ln.strip()]
    return lines[-1] if lines else ""


def _structured_detail(text):
    """迭代16-S2：优先保留结构化 SUMMARY 行（分类计数全在里头），没有才退回尾行。"""
    # 迭代19-R19-B3：机读结果行不进 human detail（人类文本/SUMMARY 优先）
    lines = [ln.strip() for ln in (text or "").splitlines()
             if ln.strip() and not ln.strip().startswith("GATE_STEP_RESULT ")]
    if not lines:
        return ""
    sums = []
    for ln in lines:
        if ln.startswith("SUMMARY ") and ln not in sums:
            sums.append(ln)
    return " | ".join(sums) if sums else lines[-1]


def _augment_unverified_detail(detail, data):
    """迭代16-S2：把子检查器 JSON 里的结构化 unverified reason_code 带进 detail，
    ci_contract 才能按精确 reason 判声明式 unverified（不让 human_names=off 被其它
    unverified 原因借壳通过，也不丢分类）。"""
    extras = []
    dims = data.get("dimensions")
    if isinstance(dims, dict):
        for _k, v in sorted(dims.items()):
            if isinstance(v, dict) and v.get("status") == "unverified":
                extras.append("reason_code=%s" % (v.get("reason_code") or "UNVERIFIED_DIMENSIONS"))
    cov = data.get("coverage")
    if isinstance(cov, dict) and cov.get("reason_code"):
        extras.append("reason_code=%s" % cov.get("reason_code"))
    for e in extras:
        if e not in detail:
            detail = (detail + " | " + e) if detail else e
    return detail


def _structured_unverified(data):
    """迭代19-B6（eval8 N-04）：把子检查器 --json 的结构化 unverified 凭据原样抬进记录。

    消费侧（ci_contract）对 privacy-human-names-off 只认这份结构化凭据，不再 regex detail 文本；
    没有 dimensions/coverage 结构化数据的子检查器返回 None（消费侧仍走旧文本判据）。"""
    if not isinstance(data, dict):
        return None
    st = {}
    dims = data.get("dimensions")
    if isinstance(dims, dict):
        st["dimensions"] = {
            str(k): {"status": v.get("status"), "reason_code": v.get("reason_code")}
            for k, v in dims.items() if isinstance(v, dict)
        }
    cov = data.get("coverage")
    if isinstance(cov, dict):
        keys = ("status", "reason_code", "skipped_count", "scanned_files",
                "tracked_files", "accounted_files", "empty_set")
        st["coverage"] = {k: cov.get(k) for k in keys}
    if isinstance(data.get("unverified_dimensions"), list):
        st["unverified_dimensions"] = [str(x) for x in data["unverified_dimensions"]]
    if not st.get("dimensions") and not st.get("coverage"):
        return None
    return st


def _head_sha():
    """本仓 HEAD sha（迭代15-B2：写进 --json 供 ci_contract 做锚/head 绑定）；无 git/失败 → 非 40hex 哨兵。"""
    try:
        p = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"],
                           capture_output=True, text=True, timeout=30)
    except Exception:  # noqa: BLE001  # reason: 无 git → 哨兵（契约侧按非 40hex 拒，fail-closed）
        return "unknown-head"
    if p.returncode != 0:
        return "unknown-head"
    return p.stdout.strip().lower()


def _jsonable(name, argv, timeout_s):
    """跑支持 --json 的检查器，把它的 checks 抬进来；它吐不出合法 JSON 就是红，不许当通过。

    status 只认小写 pass|fail|skip：集合外的值（含大写 "PASS"）记一条 fail 并让整步 rc=2，
    同时往 stderr 报「非法 status」——不认识的状态原样抬进 JSON，下游按 status 计数时会静默吞掉。
    """
    p = _run(argv + ["--json"], timeout_s)
    if p["spawn_error"]:
        return ([{"name": name, "status": "fail",
                  "detail": "起不来：%s" % str(p["spawn_error"])[:200]}], 1)
    if p["timed_out"]:
        return ([{"name": name, "status": "unverified",
                  "detail": "外层步级超时 >%ds（进程组已回收；按 UNVERIFIED 记，不折绿）" % timeout_s}], 2)
    try:
        data = json.loads(_tail(p["out"]))
    except ValueError:
        why = _tail(p["err"]) or "stdout 最后一行不是 JSON"
        return ([{"name": name, "status": "fail",
                  "detail": "子检查器没吐可解析 JSON（rc=%d）：%s" % (p["rc"], why[:200])}],
                p["rc"] or 1)
    records, illegal = [], []
    for c in data.get("checks") or []:
        item = str(c.get("name") or name)
        raw = str(c.get("status") or "")
        if raw not in LEGAL_STATUS:
            illegal.append("%s=%r" % (item, raw))
            records.append({"name": item, "status": "fail",
                            "detail": "非法 status %r（只允许 %s）：%s"
                                      % (raw, "|".join(LEGAL_STATUS), str(c.get("detail") or "")[:150])})
            continue
        detail = str(c.get("detail") or "")
        if raw == "unverified":
            detail = _augment_unverified_detail(detail, data)
        rec = {"name": item, "status": raw, "detail": detail}
        if raw == "unverified":
            st = _structured_unverified(data)
            if st is not None:
                rec["unverified_struct"] = st
        records.append(rec)
    if not records:
        records = [{"name": name, "status": "fail",
                    "detail": "子检查器给了空 checks：0 项检查不算通过"}]
    if data.get("rc") != p["rc"]:
        records.append({"name": name + ".rc-mismatch", "status": "fail",
                        "detail": "JSON rc=%s 与进程 rc=%d 不一致" % (data.get("rc"), p["rc"])})
    if illegal:
        print("ERROR 非法 status：%s（只允许小写 %s，大小写敏感）"
              % (", ".join(illegal), "|".join(LEGAL_STATUS)), file=sys.stderr)
        return records, 2
    return records, p["rc"]


def _cmds(step_argv):
    """把命令表规范化成 [(argv, 期望rc), …]：裸 list[str] = 单条命令、期望 rc=0。"""
    if step_argv and isinstance(step_argv[0], tuple):
        return [(list(a), w) for a, w in step_argv]
    return [(list(step_argv), 0)]


def _fmt(step_argv):
    """人读的命令串（--help 与 [i/n] 步骤头共用），多命令用 ' ; ' 连。"""
    return " ; ".join("<python> " + " ".join(a) + ("" if w == 0 else "（期望 rc=%d）" % w)
                      for a, w in _cmds(step_argv))


# R17-B3：plain 权威步骤的完成标记 —— rc=0 但输出不含标记（空跑/os._exit 空壳/假绿）→ unverified，不得 pass。
# 迭代17-R17-Fix4（预审 P1-1）：每个 plain 权威步骤都必须有「完成标记」——
# 只用 rc=0 判断会放过 os._exit(0)/提前退出（零输出也算 pass）。marker 均取自各步真实输出里的收尾行。
# 注意：无 key 时 name_hygiene/declarations 返回 rc=2（UNVERIFIED(name-key)），走 rc 判定为 unverified，
# 不会走到 marker 检查，不会误伤；marker 只在 rc=0 路径上生效。
_PLAIN_REQUIRED_MARKERS = {
    "baseline_check": ("[baseline] OK",),
    "degenerate": ("SUMMARY degenerate pass=", "SUMMARY pass="),
    "adopt_smoke": ("SUMMARY adopt_smoke ok",),
    "git_meta": ("SUMMARY test_descriptive_reference",),
    "cross_engine": ("SUMMARY cross_engine",),
    "demo": ("SUMMARY demo pass=",),
    "meta_r3": ("CASES pass=",),
    "name_hygiene": ("OK name-hygiene",),
    "declarations": ("OK declarations 生成块一致",),
    "attack_surface": ("OK attack-surface rows=",),
    "manifest_check": ("MANIFEST-CHECK OK",),
    "trustroot_gate": ("ENV-READ-OK",),
    "gate_selftests": ("SUMMARY selftests",),
    "ci_boundary": ("SUMMARY t12_5",),
    "generalization": ("SUMMARY t4_ci_tristate", "SUMMARY providers-e2e", "SUMMARY scope-e2e"),
    "attack_battery": ("SUMMARY battery",),
    "portability_literals": ("OK portability-literals",),
    "governed-demo": ("SUMMARY slice ok", "COMPOSE OK", "CASES pass="),
    "test": ("SUMMARY make-test PASS",),
}

# 迭代19-R19-B3 / F18-01：plain 步骤机读结果契约（不再只看「预定义 marker 字符串出现过」）。
_STEP_RESULT_PREFIX = "GATE_STEP_RESULT "
_STEP_RESULT_SCHEMA = "gate-step-result-1"
_STEP_RESULT_FIELDS = ("schema", "step", "total", "pass", "fail", "unverified",
                       "rc", "status", "complete", "digest")


def _step_contract_problem(step, out, actual_rc):
    """校验一条 plain 命令是否输出合法的机读结果行；返回问题串或 ""（空串=契约成立）。

    每条 plain 命令必须输出唯一一行 `GATE_STEP_RESULT {json}`（由 tools/gate/step_result.py 发射）：
      schema/step 匹配、complete is True；total/pass/fail/unverified/rc 非负 int 且
      pass+fail+unverified==total；rc 字段==实际 rc；digest=sha256(canonical JSON) 可复算；
      status 与 rc/计数自洽（pass⇒rc==0&fail==0&total>0；unverified⇒rc==2&fail==0；
      fail⇒rc!=0 或 fail>0）。
    只打印旧 marker 的 stub（无结果行）、零输出、缺字段、计数不自洽 → 返回问题串 → _plain 判 fail。
    """
    lines = [ln.strip() for ln in (out or "").splitlines()
             if ln.strip().startswith(_STEP_RESULT_PREFIX)]
    if not lines:
        return "缺机读结果行 GATE_STEP_RESULT（仅打印 marker 不计通过）"
    if len(lines) > 1:
        return "机读结果行重复（%d 行）" % len(lines)
    try:
        payload = json.loads(lines[0][len(_STEP_RESULT_PREFIX):])
    except ValueError as exc:
        return "机读结果行不可解析：%r" % (exc,)
    if not isinstance(payload, dict):
        return "机读结果不是 JSON 对象"
    missing = [k for k in _STEP_RESULT_FIELDS if k not in payload]
    if missing:
        return "机读结果缺字段：%s" % ",".join(missing)
    if payload.get("schema") != _STEP_RESULT_SCHEMA:
        return "机读结果 schema 不符"
    if payload.get("step") != step:
        return "机读结果 step=%r 与当前步骤 %r 不符" % (payload.get("step"), step)
    if payload.get("complete") is not True:
        return "机读结果 complete!=true"
    for k in ("total", "pass", "fail", "unverified", "rc"):
        v = payload.get(k)
        if isinstance(v, bool) or not isinstance(v, int) or v < 0:
            return "机读结果 %s 非非负整数" % k
    if payload["pass"] + payload["fail"] + payload["unverified"] != payload["total"]:
        return "机读结果计数不自洽 pass+fail+unverified!=total"
    if payload.get("rc") != actual_rc:
        return "机读结果 rc=%r != 实际 rc=%d" % (payload.get("rc"), actual_rc)
    body = {k: v for k, v in payload.items() if k != "digest"}
    want = hashlib.sha256(json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest()
    if payload.get("digest") != want:
        return "机读结果 digest 复算不符"
    st = payload.get("status")
    if st == "pass":
        if actual_rc != 0 or payload["fail"] != 0 or payload["total"] <= 0:
            return "机读结果 status=pass 与 rc/计数不自洽"
    elif st == "unverified":
        if actual_rc != 2 or payload["fail"] != 0:
            return "机读结果 status=unverified 与 rc/计数不自洽"
    elif st == "fail":
        if actual_rc == 0 and payload["fail"] == 0:
            return "机读结果 status=fail 与 rc/计数不自洽"
    else:
        return "机读结果 status=%r 非法" % (st,)
    return ""


def _plain(name, argv, echo, timeout_s):
    """不吐 JSON 的步骤：文本原样转出，整步算一条，detail 取最后一行。

    命令表按 _cmds 规范化后逐条跑：任何一条实际 rc ≠ 期望 rc ⇒ 整步 fail。
    期望 rc≠0 的命令（demo 的变异体）在实际 rc 符合时补一行「符合」进输出——
    否则读日志的人只看到「rc=1」会以为步骤挂了。外层步级超时（迭代16-B3）⇒ 整步 unverified rc=2。
    """
    chunks, bad = [], None
    contract_problems = []
    for one, want in _cmds(argv):
        p = _run(one, timeout_s)
        if p["spawn_error"]:
            if bad is None:
                bad = ("%s 起不来：%s" % (" ".join(one), str(p["spawn_error"])[:150]), 1)
            continue
        if p["timed_out"]:
            bad = ("%s 外层步级超时 >%ds（进程组已回收）" % (" ".join(one), timeout_s), 2)
            chunks.append("TIMEOUT >%ds %s" % (timeout_s, " ".join(one)))
            break
        out = (p["out"] or "") + (p["err"] or "")
        if out:
            chunks.append(out.rstrip())
        if p["rc"] != want:
            if bad is None:
                bad = ("%s rc=%d（期望 %d）" % (" ".join(one), p["rc"], want),
                       p["rc"] or 1)
        else:
            prob = _step_contract_problem(name, out, p["rc"])
            if prob:
                contract_problems.append("%s → %s" % (" ".join(one), prob))
        if p["rc"] == want and want != 0:
            chunks.append("（%s 期望 rc=%d，实际 %d：符合预期）"
                          % (" ".join(one), want, p["rc"]))
    text = "\n".join(chunks)
    if echo and text:
        print(text)
    detail = _structured_detail(text) or "（无输出）"
    if bad:
        # 迭代10-T4：步骤 rc=2 = UNVERIFIED（无法核）≠ FAIL（真违规）
        st = "unverified" if bad[1] == 2 else "fail"
        return [{"name": name, "status": st,
                 "detail": "%s | %s" % (bad[0], detail[:400])}], bad[1]
    missing = [m for m in _PLAIN_REQUIRED_MARKERS.get(name, ()) if m not in text]
    if missing:
        return [{"name": name, "status": "unverified",
                 "detail": "rc=0 但输出缺完成标记 %s（疑似空跑/提前退出） | %s"
                           % (", ".join(missing), detail[:400])}], 2
    if contract_problems:
        return [{"name": name, "status": "fail",
                 "detail": "plain 机读结果契约不成立（迭代19-R19-B3）：%s | %s"
                           % ("; ".join(contract_problems)[:300], detail[:300])}], 1
    return [{"name": name, "status": "pass", "detail": "rc=0 | %s" % detail[:400]}], 0


_TRUST_ENV = "GATE_CI_TRUSTED"     # 显式信任开关：仅可信 CI workflow 步骤设 "1"（等价 CLI --ci-trusted）；读取用字面量（attack_surface env 发现需 literal）


def _ci_trusted_explicit(flag=False):
    """B2b 7-N04 / B2a 2-P1-01：信任只来显式入口——CLI --ci-trusted 或 GATE_CI_TRUSTED=1（仅精确等值 '1'）。
    env GITHUB_ACTIONS / GITHUB_EVENT_NAME 只是环境提示（路由 event 路径并 fail-closed），绝不授信。"""
    if flag is True:
        return True
    return os.environ.get("GATE_CI_TRUSTED") == "1"


def _resolve_anchor_once(ci_trusted=False, event_name=None):
    """迭代10-T3-fix：顶层只解析一次 policy anchor（event 负载优先 / api 单次），返回 (sha, src_or_err)。
    B2b 7-N04：信任/事件名/tag 解析统一走 tools/gate/anchor.py（经 anchor_provider 委托）；本地默认不授信。"""
    try:
        _td = str(ROOT / "tools")
        if _td not in sys.path:
            sys.path.append(_td)
        import anchor_provider as ap
        _trusted = _ci_trusted_explicit(ci_trusted)
        if _trusted or os.environ.get("GITHUB_ACTIONS") == "true":
            # T12-4 B：CI 内一律只认 event 锚（不回落 api/ledger 本地链）。
            # 伪造 GITHUB_ACTIONS 但无显式信任 → ci_trusted=False → anchor_provider 判 local-untrusted → rc2。
            _pol = ap.load_policy(str(ROOT / "release-gate.policy.yaml")) or {}
            _cfg = dict(_pol.get("anchor") or {})
            _cfg["provider"] = "event"
            res = ap.resolve(_cfg, _pol.get("repo") or {}, _pol.get("identity") or {}, repo=str(ROOT),
                             event_file=os.environ.get("GITHUB_EVENT_PATH"),
                             ci_trusted=_trusted, event_name=event_name)
        elif event_name is None:
            res = ap.anchor_from_policy(str(ROOT / "release-gate.policy.yaml"), repo=str(ROOT))
        else:
            res = ap.anchor_from_policy(str(ROOT / "release-gate.policy.yaml"), repo=str(ROOT),
                                        ci_trusted=False, event_name=event_name)
        if res.get("rc") == 0 and res.get("sha"):
            return res["sha"], (res.get("source") or "policy-anchor")
        return "", str(res.get("error") or "no-anchor")
    except Exception as exc:  # noqa: BLE001 - 解析失败不阻断其它步骤；需要锚的子项自会 UNVERIFIED
        return "", "anchor-resolver-error:%r" % (exc,)


def _anchor_sha_ok(anchor_sha):
    """迭代14-B4/B3残余：anchor sha 有效性（40hex 存在 + 非自锚 + 为 HEAD 祖先）；异常一律 False（fail-closed）。"""
    if not anchor_sha:
        return False
    try:
        head = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"],
                              capture_output=True, text=True, timeout=30).stdout.strip()
    except Exception:  # noqa: BLE001
        return False
    if not head or anchor_sha == head:
        return False
    try:
        anc = subprocess.run(["git", "-C", str(ROOT), "merge-base", "--is-ancestor", anchor_sha, head],
                             capture_output=True, text=True, timeout=30)
    except Exception:  # noqa: BLE001
        return False
    return anc.returncode == 0


_ANCHOR_STEPS = ("ci_checks", "attack_surface")


def _anchor_unverified_record(anchor_info):
    """T12-4f/Q65-P1-01：顶层锚解析为 UNVERIFIED 时必须计入 unverified 记录，不能只打一行日志。"""
    return {"name": "anchor", "status": "unverified",
            "detail": "anchor 解析 UNVERIFIED（依赖锚步骤无法核）：%s" % (anchor_info or "no-anchor")}


def _inject_anchor(name, step_argv, sha):
    """把顶层解析出的 anchor sha 以显式 `--anchor-sha` 传给需要外锚的步骤（不改其它步骤的命令）。"""
    if not sha or name not in _ANCHOR_STEPS:
        return step_argv
    if step_argv and isinstance(step_argv[0], (list, tuple)):
        return [(list(a) + ["--anchor-sha", sha], w) for a, w in step_argv]
    return list(step_argv) + ["--anchor-sha", sha]


def main(argv):
    step_help = ["步骤与命令（`--list` 只打步名，一步一行、无装饰；说明都在这里，机读别去解析 --list）：",
                 "  默认链（= make ci，顺序即执行顺序）："]
    step_help += ["    %-13s %s" % (s[0], _fmt(s[1])) for s in STEPS]
    step_help.append("  可点名、不在默认链里（跑全量回归太重，链上第 3 步自己会跑两遍）：")
    step_help += ["    %-13s %s" % (s[0], _fmt(s[1])) for s in EXTRA_STEPS]
    step_help.append("  例：python3 tools/ci_entry.py --only $(python3 tools/ci_entry.py --list)"
                     "   # 每个步名都能喂 --only")
    ap = argparse.ArgumentParser(
        description="CI 单入口（等价 make ci；入口纯 Python，第 5 步需 bash）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="\n".join(step_help))
    ap.add_argument("--json", action="store_true", help="机读输出：stdout 整份是 JSON，带 rc/partial，不含任何人读尾巴；成功路径 stderr 必须为空")
    ap.add_argument("--only", action="append", nargs="+", default=[], metavar="NAME",
                    help="只跑指定步骤（可逗号多选，也可重复给 --only，也能直接接 --list 的多行输出）："
                         "未选的记 skip 且不让 rc 非 0（rc 只由 fail 决定），JSON 带 partial=true")
    ap.add_argument("--repo", default=None, metavar="PATH",
                    help="T7c2 黑盒：对任意仓跑新 gate 子集（tools.gate.blackbox；默认本仓行为不变）")
    ap.add_argument("--profile", default=None, metavar="DIR",
                    help="T7c2 黑盒：profile 目录（含 policy_overlay.json）或名；缺省用 policy.profile")
    ap.add_argument("--list", action="store_true",
                    help="列步骤名后退出：一行一个，无装饰（默认链 + 可点名的 test）；步→命令见本页末尾")
    ap.add_argument("--ci-trusted", action="store_true",
                    help="B2b 7-N04：显式声明跑在可信 CI（等价 workflow 步骤 env GATE_CI_TRUSTED=1）才授信 event 锚；本地默认不授信")
    ap.add_argument("--event-name", default=None, metavar="NAME",
                    help="可信 CI 事件名（缺省读 GITHUB_EVENT_NAME；只是事件名输入，本身不授信）")
    args = ap.parse_args(argv)
    if getattr(args, "repo", None):
        _root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        if _root not in sys.path:
            sys.path.insert(0, _root)
        from tools.gate import blackbox as _bb
        bb_argv = ["--repo", args.repo]
        if args.profile:
            bb_argv += ["--profile", args.profile]
        if args.json:
            bb_argv.append("--json")
        return _bb.main(bb_argv)

    names = [s[0] for s in STEPS]              # 默认链（= make ci），顺序即输出顺序
    all_names = [s[0] for s in ALL_STEPS]      # 含扩展步骤（--only 点名用）
    if args.list:
        for n in all_names:
            print(n)
        return 0
    picked = [x.strip() for chunk in args.only for word in chunk
              for x in word.split(",") if x.strip()]
    unknown = [x for x in picked if x not in all_names]
    if unknown:
        print("ERROR 未知步骤 %s；可选：%s" % (unknown, ", ".join(all_names)), file=sys.stderr)
        return 2
    selected = picked or names
    text = not args.json

    chosen = [s[0] for s in ALL_STEPS if s[0] in selected]
    # B10：--profile 在主链不再静默忽略——合法则物化合并 policy 经 GATE_POLICY_OVERRIDE 下传给消费者；
    # 不合法 rc2 显式拒绝；读 policy 但没接 override 的步骤记 unverified（rc→2），不静默。
    global _RUN_ENV
    profile_override, profile_label = None, ""
    if args.profile:
        profile_override, perr = _prepare_profile_override(args.profile)
        if perr:
            print("ERROR --profile %s：%s" % (args.profile, perr), file=sys.stderr)
            return 2
        profile_label = str(args.profile)
    anchor_sha, anchor_info = _resolve_anchor_once(ci_trusted=args.ci_trusted, event_name=args.event_name)
    if text:
        print("anchor: %s (%s)" % (anchor_sha or "UNVERIFIED", anchor_info))
    records, rc = [], 0
    # 迭代14-B4/B3残余：只要顶层 anchor 解析失败/未授信（无 sha）且选了任意步骤，就必须记
    # anchor-unverified 进 records（顶层至少 rc2）——不再只看是否选了 _ANCHOR_STEPS：
    # 否则 `--only manifest_check` 自锚时仍能 rc=0 假绿。
    # R14 收窄：只对需要外锚/声明基线的步骤记录 anchor-unverified；`--only test` 等不依赖锚的步骤
    # （gen_baseline/evidence 基线对照会跑它）不应因本地 HEAD==remote main 的自锚拒绝被拖红。
    if (not _anchor_sha_ok(anchor_sha)) and any(n in selected for n in tuple(_ANCHOR_STEPS) + ("manifest_check",)):
        _arec = _anchor_unverified_record(anchor_info)
        records.append(_arec)
        if text:
            print("UNVERIFIED anchor | " + _arec["detail"])
    for name, step_argv, jsonable in ALL_STEPS:
        if name not in selected:
            # 没跑就不编造它内部的检查名：整步记一条 skip，看得见「这项没验」。
            # 扩展步骤（test）没被点名时整条不出现 —— 默认链的检查条数不因它变动。
            if name in names:
                records.append({"name": name, "status": "skip", "detail": "未选中（--only）"})
            continue
        if text:
            print("== [%d/%d] %s: %s ==" % (chosen.index(name) + 1, len(chosen), name,
                                            _fmt(step_argv)))
        step_argv = _inject_anchor(name, step_argv, anchor_sha)
        _RUN_ENV = dict(os.environ, GATE_POLICY_OVERRIDE=profile_override) if (profile_override and name in PROFILE_AWARE) else None
        _step_timeout_s = _step_timeout(name)   # 迭代16-B3：步级预算 from timeouts.py 单源
        try:
            got, step_rc = (_jsonable(name, step_argv, _step_timeout_s) if jsonable
                            else _plain(name, step_argv, text, _step_timeout_s))
        except OSError as exc:
            got, step_rc = [{"name": name, "status": "fail", "detail": "起不来：%s" % exc}], 2
        finally:
            _RUN_ENV = None
        if profile_override and _profile_unconsumed(name):
            got.append({"name": name + ".profile-unconsumed", "status": "unverified",
                        "detail": "B10 残余：该步骤读 policy 但未接 GATE_POLICY_OVERRIDE 统一入口，--profile 覆盖对它未生效"})
        if step_rc != 0 and not any(c["status"] in ("fail", "unverified") for c in got):
            if step_rc == 2:
                got.append({"name": name + ".step-rc", "status": "unverified",
                            "detail": "步骤 rc=2（UNVERIFIED）且子检查没写出说明：按「无法核」记，不折成 fail"})
            else:
                got.append({"name": name + ".step-rc", "status": "fail",
                            "detail": "步骤 rc=%d 却没有任何 fail 记录" % step_rc})
        if text and jsonable:
            for c in got:
                print(TAG.get(c["status"], "FAIL") + " " + c["name"]
                      + (" | " + c["detail"] if c["detail"] else ""))
        records.extend(got)
        if step_rc != 0 and rc == 0:
            rc = step_rc

    # 出口统一校验：记录不论来自子进程 --json、原生步骤还是 _plain，一律过 LEGAL_STATUS。
    # _plain 的 status 是入口自己写的，看着不可能非法——变异测试（把 "pass" 改成 "PASS"）证明
    # 没有这层校验时非法值照样进 JSON 且 rc=0：假绿正是从这种「自己人不用验」的位置进来的。
    illegal = ["%s=%r" % (r["name"], r["status"]) for r in records
               if r["status"] not in LEGAL_STATUS]
    if illegal:
        print("ERROR 非法 status：%s（只允许小写 %s，大小写敏感；本仓不做纠正，直接拒绝）"
              % (", ".join(illegal), "|".join(sorted(LEGAL_STATUS))), file=sys.stderr)
        return 2

    summary = {k: sum(1 for r in records if r["status"] == k)
               for k in ("pass", "fail", "skip", "unverified")}
    summary["total"] = len(records)
    partial = set(selected) != set(names)
    # 迭代10-T4 三态出口：有 fail → 1；否则有 unverified → 2；全 pass（可含 skip）→ 0
    rc = 1 if summary["fail"] else (2 if summary["unverified"] else 0)
    if args.json:
        _out = {"checks": records, "summary": summary, "rc": rc,
                "partial": partial, "unverified": summary["unverified"],
                "anchor": anchor_sha or "", "head": _head_sha()}
        if profile_label:
            _out["profile"] = profile_label
        print(json.dumps(_out, ensure_ascii=False))
    else:
        if partial:
            print("NOTE 部分执行（--only）：未选步骤记 skip，skip 不导致非 0；JSON 模式下带 partial=true")
        print("SUMMARY pass=%d fail=%d unverified=%d skip=%d of %d checks"
              % (summary["pass"], summary["fail"], summary["unverified"],
                 summary["skip"], summary["total"]))
        if profile_label:
            print("profile=%s steps_using_override=%s steps_unverified=%s"
                  % (profile_label,
                     ",".join(n for n in PROFILE_AWARE if n in chosen) or "none",
                     ",".join(n for n in PROFILE_DEPENDENT if n in chosen and n not in PROFILE_AWARE) or "none"))
    if profile_override:
        try:
            os.unlink(profile_override)
            os.rmdir(os.path.dirname(profile_override))
        except OSError:
            pass
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
