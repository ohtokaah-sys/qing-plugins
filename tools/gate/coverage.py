"""coverage.py — 覆盖基础（anchored scan；stdlib only）。

从 base policy 的 scope.include/exclude + 目标 commit 树计算：
  files_in_scope / files_parsed / files_unparsed / unsupported(ext->n) / discovered(env, home, dynamic)
语义（empty_is_not_pass / no-adapter 不许绿）：
  - scope 解析后 0 文件 → UNVERIFIED(empty-scope) rc=2
  - scope 内出现无 adapter 的扩展名（.sh/.js/.go…）→ UNVERIFIED(no-adapter-for:<ext>,<n>) rc=2
  - 无法解析的文件（SyntaxError/读失败）→ UNVERIFIED(files-unparsed) rc=2
  - policy.scope.name_aliases 为空（profile 声明应非空）→ UNVERIFIED(empty-name-aliases) rc=2
  - 全过 → PASS rc=0

用法（repo 根目录）：
  python3 -m tools.gate.coverage --repo . --base <base_sha> --target <target_sha> [--policy gate-policy.json]
"""
import argparse
import ast
import fnmatch
import json
import os
import re
import subprocess
import sys

from . import anchor as anchor_mod
from . import context as context_mod
from .scope import glob_match, in_scope
from .verdict import PASS, UNVERIFIED, ERROR

PY_EXT = ".py"
ADAPTERS = {".py": "python_ast", ".sh": "shell_regex", ".bash": "shell_regex", ".zsh": "shell_regex"}   # T7a：shell 词法级 adapter

ENV_CALLS = {"getenv"}
HOME_CALLS = {"expanduser", "expandvars", "getpwuid", "getuser", "getlogin"}


# glob_match / in_scope 统一由 tools.gate.scope 提供（与旧 attack_surface_check._glob_match 同语义）


def list_all_files(repo, sha):
    r = anchor_mod._git(repo, ["ls-tree", "-r", "-z", "--name-only", sha])
    if r.returncode != 0:
        return []
    return [p for p in (r.stdout or "").split("\0") if p]


def _const_str(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _name_of(f):
    if isinstance(f, ast.Attribute):
        return f.attr
    if isinstance(f, ast.Name):
        return f.id
    return None


def _add_env(node, env, state):
    k = _const_str(node.args[0]) if node.args else None
    if k is not None:
        env.add(k)
    else:
        state["dynamic"] += 1


def _call_reads(node, env, state):
    f = node.func
    name = _name_of(f)
    if (name == "get" and isinstance(f, ast.Attribute) and isinstance(f.value, ast.Attribute)
            and f.value.attr == "environ"):
        _add_env(node, env, state)
        return
    if name in ENV_CALLS:
        _add_env(node, env, state)
    if name in HOME_CALLS:
        state["home"] += 1


def _script_reads(node, env, state):
    if not isinstance(node, ast.Subscript):
        return
    v = node.value
    if not (isinstance(v, ast.Attribute) and v.attr == "environ"):
        return
    k = _const_str(node.slice)
    if k is not None:
        env.add(k)
    else:
        state["dynamic"] += 1


def _str_is_home(s):
    return s == "~" or s.startswith(("~/", "/home/", "/etc/passwd", "/root"))


def scan_python(src):
    """Python AST adapter：返回 dict(env=[...], dynamic=n, home=n, parsed=True) 或 parsed=False。"""
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return {"parsed": False}
    env, state = set(), {"dynamic": 0, "home": 0}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            _call_reads(node, env, state)
        elif isinstance(node, ast.Subscript):
            _script_reads(node, env, state)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and _str_is_home(node.value):
            state["home"] += 1
    return {"parsed": True, "env": sorted(env), "dynamic": state["dynamic"], "home": state["home"]}


_SH_ID = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_SH_SPECIAL = {"0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "?", "$", "@", "#", "*", "!", "-", "_"}
_SH_WS = " \t\n;|&("


def _sh_skip_balanced(src, i, open_ch, close_ch):
    depth = 1
    while i < len(src) and depth:
        c = src[i]
        if c in ("'", '"'):
            j = src.find(c, i + 1)
            i = len(src) if j < 0 else j + 1
            continue
        if c == open_ch:
            depth += 1
        elif c == close_ch:
            depth -= 1
        i += 1
    return i


def _sh_read_brace(src, i, env, st, depth):
    j = src.find("}", i + 1)
    inner = src[i + 1:] if j < 0 else src[i + 1:j]
    if inner.startswith("!"):
        st["dynamic"] += 1          # T8-fix2b F09：${!NAME} 间接展开，名字不可静态确定 → dynamic（不猜名）
        return len(src) if j < 0 else j + 1
    if inner.startswith("#"):
        m0 = _SH_ID.match(inner[1:])
        if m0 and m0.group(0) not in _SH_SPECIAL:
            env.add(m0.group(0))    # T8-fix2b F09：${#HOME} 读取该变量 → env 读
        return len(src) if j < 0 else j + 1
    m = _SH_ID.match(inner)
    name = m.group(0) if m else ""
    if name and name not in _SH_SPECIAL:
        env.add(name)
    _sh_scan_fragment(inner[len(name):] if name else inner, env, st, depth + 1)
    return len(src) if j < 0 else j + 1


def _sh_dollar(src, i, env, st, depth=0):
    """i 指向 `$` 之后；处理 $VAR / ${VAR:-x} / $(...) / 特殊变量。返回新下标。"""
    if i >= len(src):
        return i
    c = src[i]
    if c in "((`":
        st["dynamic"] += 1
        if c == "`":
            j = src.find("`", i + 1)
            return len(src) if j < 0 else j + 1
        return _sh_skip_balanced(src, i + 1, "(", ")")
    if c == "{":
        return _sh_read_brace(src, i, env, st, depth)
    if c.isdigit():
        while i < len(src) and src[i].isdigit():
            i += 1
        return i
    m = _SH_ID.match(src, i)
    if not m:
        return i + 1
    if m.group(0) not in _SH_SPECIAL:
        env.add(m.group(0))
    return m.end()


def _sh_scan_fragment(frag, env, st, depth=0):
    """只扫裸片段里的 $ 读（用于 ${VAR:-$OTHER} 默认值）；不做引号解析。"""
    i = 0
    while depth < 4 and i < len(frag):
        if frag[i] == "\\":
            i += 2
            continue
        if frag[i] == "$":
            i = _sh_dollar(frag, i + 1, env, st, depth)
            continue
        i += 1


def _sh_scan_dquote(src, i, env, st):
    """i 指向开引号 `"` 之后；返回闭引号之后下标。"""
    while i < len(src):
        c = src[i]
        if c == "\\":
            i += 2
            continue
        if c == '"':
            return i + 1
        if c == "$":
            i = _sh_dollar(src, i + 1, env, st)
            continue
        i += 1
    return i


def _sh_skip_eval(src, i):
    while i < len(src) and src[i] not in "\n;|":
        i += 1
    return i


def _sh_printenv(src, i, env, st):
    """T8-fix2b F09：printenv NAME... → env 读；printenv（无参，打印全部）→ dynamic。返回新下标。"""
    j = i + len("printenv")
    saw = False
    n = len(src)
    while j < n and src[j] not in "\n;|&)":
        while j < n and src[j] in " \t":
            j += 1
        k = j
        while k < n and src[k] not in " \t\n;|&)":
            k += 1
        tok = src[j:k].strip("'\"")
        if tok.startswith("-"):
            j = k
            continue
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", tok or ""):
            env.add(tok)
            saw = True
        j = k
    if not saw:
        st["dynamic"] += 1
    return j


def _sh_printenv_at(src, j, env, st):
    """T8-fix3：从 'printenv' 之后的下标继续解析参数（供 /usr/bin/printenv、command printenv 复用）。"""
    return _sh_printenv("printenv" + src[j:], 0, env, st) - len("printenv") + j


def _sh_quote_step(src, i, env, st):
    """引号/注释/反引号起点；命中返回新下标，否则 None。"""
    c = src[i]
    if c == "\\":
        return min(i + 2, len(src))
    if c == "'":
        j = src.find("'", i + 1)
        return len(src) if j < 0 else j + 1
    if c == '"':
        return _sh_scan_dquote(src, i + 1, env, st)
    if c == "#" and (i == 0 or src[i - 1] in " \t\n;|&("):
        j = src.find("\n", i)
        return len(src) if j < 0 else j
    if c == "`":
        st["dynamic"] += 1
        j = src.find("`", i + 1)
        return len(src) if j < 0 else j + 1
    return None


def _sh_word_at(src, i, word, next_ok):
    """T8-fix3：src[i:] 是否以独立词 word 开头（前界空白/行首，后界 next_ok 或文末）；返回词后下标或 None。"""
    if not src.startswith(word, i):
        return None
    if i > 0 and src[i - 1] not in _SH_WS:
        return None
    e = i + len(word)
    if e >= len(src) or src[e] in next_ok:
        return e
    return None


def _sh_cmd_step(src, i, env, st):
    """T8-fix3：命令词级 env/dynamic 识别（printenv 各形态 / env / eval）；命中返回 (新下标, home_delta)。"""
    e = _sh_word_at(src, i, "printenv", " \t\n;|&)")
    if e is not None:
        return _sh_printenv(src, i, env, st), 0
    e = _sh_word_at(src, i, "/usr/bin/printenv", " \t\n;|&)")
    if e is not None:
        return _sh_printenv_at(src, e, env, st), 0
    e = _sh_word_at(src, i, "command", " \t")
    if e is not None:
        j = e
        while j < len(src) and src[j] in " \t":
            j += 1
        e2 = _sh_word_at(src, j, "printenv", " \t\n;|&)")
        if e2 is not None:
            return _sh_printenv_at(src, e2, env, st), 0
    e = _sh_word_at(src, i, "env", " \t\n;|&)")
    if e is not None:
        st["dynamic"] += 1
        return e, 0
    e = _sh_word_at(src, i, "eval", " \t")
    if e is not None:
        st["dynamic"] += 1
        return _sh_skip_eval(src, e), 0
    return None


def _sh_step(src, i, env, st):
    """处理特殊起点；返回 (新下标, home_delta)；None 表示普通字符前进 1。"""
    ni = _sh_quote_step(src, i, env, st)
    if ni is not None:
        return ni, 0
    if src[i] == "$":
        return _sh_dollar(src, i + 1, env, st), 0
    n = len(src)
    if src.startswith(("~/", "/home/", "/root"), i):
        return i + 1, 1
    return _sh_cmd_step(src, i, env, st)


def scan_shell(src):
    """T7a shell adapter（词法级；不执行）：
    - 单引号内 / 注释（词首#到行尾）里的 $VAR 不算读；
    - 双引号内、裸 $VAR、${VAR} 算读；${VAR:-default} 取 VAR（默认值里的 $X 也算读）；
    - 赋值左侧 VAR=/export VAR= 本身不是读（无 $ 前缀自然不计）；local VAR/位置参数/$?/$$ 排除；
    - $(...)、反引号、eval（跳过其参数到行尾/;）记 dynamic，不猜名字；~/ /home/ /root 计 home。
    """
    env, st = set(), {"dynamic": 0}
    home, i, n = 0, 0, len(src)
    while i < n:
        r = _sh_step(src, i, env, st)
        if r is None:
            i += 1
        else:
            i, dh = r
            home += dh
    return {"parsed": True, "env": sorted(env), "dynamic": st["dynamic"], "home": home}


def _no_env_decl_ok(decl, today=None):
    """T4b4c N6：allow_no_env_reads 治理——reason/owner 去空白非空；UTC 日期；≤366 天有效期。"""
    import datetime
    if not isinstance(decl, dict):
        return False
    reason, owner = decl.get("reason"), decl.get("owner")
    if not isinstance(reason, str) or not reason.strip():
        return False
    if not isinstance(owner, str) or len(owner.strip()) < 2:
        return False
    try:
        ed = datetime.datetime.strptime(str(decl.get("expiry")), "%Y-%m-%d").date()
    except ValueError:
        return False
    today = today or datetime.datetime.now(datetime.timezone.utc).date()
    if ed < today or (ed - today).days > 366:
        return False
    return True


# T5c4：去掉 tests/meta/probe.py 哨兵——policy.scope.exclude 的 tests/** 是"测试夹具不在运行时攻击面"的
# 明确声明；tests/meta 属控制面，其保护由 context.CONTROL_DIRS + 控制面审批/control_diff 承担（不靠本哨兵），
# 其余受保护哨兵（tools/Makefile/workflows/ledger/quality 组）保留。夹具见 t5c4_selftest。
PROTECTED_PROBES = ("tools/gate/probe.py", ".github/workflows/ci.yml",
                    ".github/workflows/probe.yml", "Makefile", "GNUmakefile", "approvals/ledger.jsonl",
                    "profile/probe.json", "tools/quality_checks.py", "tools/quality_baseline.json",
                    "tools/quality_thresholds.json", "tools/threshold_audit.py")


def _read_blob_text(repo, target_sha, rel):
    b = anchor_mod.blob(repo, target_sha, rel)
    if b is None:
        return None, rel + ":unreadable"
    try:
        return b.decode("utf-8"), None
    except UnicodeDecodeError:
        return None, rel + ":decode"


def _scan_files(repo, target_sha, files):
    parsed, unparsed = 0, []
    unsupported = {}
    env_all, dyn_all, home_all = set(), 0, 0
    for rel in files:
        ext = os.path.splitext(rel)[1].lower()
        if ext not in ADAPTERS:
            key = ext or "<noext>"
            unsupported[key] = unsupported.get(key, 0) + 1
            continue
        src, err = _read_blob_text(repo, target_sha, rel)
        if src is None:
            unparsed.append(err or (rel + ":unreadable"))
            continue
        res = scan_python(src) if ext == ".py" else scan_shell(src)
        if not res.get("parsed"):
            unparsed.append(rel + ":syntax")
            continue
        parsed += 1
        env_all.update(res["env"])
        dyn_all += res["dynamic"]
        home_all += res["home"]
    return {"parsed": parsed, "unparsed": unparsed, "unsupported": unsupported,
            "env_all": env_all, "dyn_all": dyn_all, "home_all": home_all}


def _empty_env_reason(policy_obj, files, parsed, env_all, dyn_all, waiver):
    """T4b4c N5/N6：空 env 判据只看真实 env/dynamic 读 → (waiver_updated, reason|None)。"""
    if not (files and parsed > 0 and not env_all and dyn_all == 0):
        return waiver, None
    decl = (policy_obj.get("env") or {}).get("allow_no_env_reads")
    if _no_env_decl_ok(decl) and isinstance(decl, dict):
        waiver = {"waiver_used": True, "owner": decl.get("owner"), "expiry": decl.get("expiry"),
                  "policy_digest": None}
        return waiver, None
    if isinstance(decl, dict):
        waiver = {"waiver_used": False, "owner": decl.get("owner"), "expiry": decl.get("expiry"),
                  "policy_digest": None, "rejected": True}
    reason = ("no-env-reads: parsed=%d with 0 env/dynamic reads and no valid env.allow_no_env_reads"
              "(non-blank reason/owner + UTC expiry within 366d)" % parsed)
    return waiver, reason


def _exclude_validity(scope):
    """T8-fix2b F08：exclude 条目 expiry 强制（缺/坏/过期 → 条目不生效 + reason；UTC 日期）。"""
    valid, problems = [], []
    today = _dt.date.today() if False else None
    from datetime import datetime, timezone
    today = datetime.now(timezone.utc).date()
    for e in (scope.get("exclude") or []):
        if not isinstance(e, dict) or not e.get("glob"):
            problems.append("exclude-invalid-entry: %r" % (e,))
            continue
        exp = e.get("expiry")
        if not isinstance(exp, str) or not exp.strip():
            problems.append("exclude-missing-expiry: %s" % e.get("glob"))
            continue
        try:
            d = datetime.strptime(exp.strip(), "%Y-%m-%d").date()
        except ValueError:
            problems.append("exclude-bad-expiry: %s=%s" % (e.get("glob"), exp))
            continue
        if d < today:
            problems.append("exclude-expired: %s expiry=%s(<%s)" % (e.get("glob"), exp, today.isoformat()))
            continue
        valid.append(e)
    return valid, problems


def _protected_excluded_reasons(scope):
    out = []
    for e in (scope.get("exclude") or []):
        g = e.get("glob") if isinstance(e, dict) else str(e)
        if not g:
            continue
        for probe in PROTECTED_PROBES:
            if glob_match(probe, g):
                out.append("protected-path-excluded: exclude %r hits protected path %r" % (g, probe))
                break
    return out


def compute(repo, target_sha, policy_obj):
    """→ dict（含 files_in_scope/files_parsed/files_unparsed/unsupported/discovered/verdict{rc,status,reasons}）"""
    scope = (policy_obj or {}).get("scope") or {}
    _excl_valid, _excl_problems = _exclude_validity(scope)
    scope_eval = {"include": scope.get("include") or [], "exclude": _excl_valid}
    aliases = scope.get("name_aliases") or []
    all_files = list_all_files(repo, target_sha)
    files = [p for p in all_files if in_scope(p, scope_eval)]
    s = _scan_files(repo, target_sha, files)

    reasons = list(_excl_problems)
    if len(files) == 0:
        reasons.append("empty-scope: 0 files matched policy.scope (include/exclude)")
    if s["unsupported"]:
        reasons.append("no-adapter-for:" + ",".join("%s,%d" % (k, v) for k, v in sorted(s["unsupported"].items())))
    if s["unparsed"]:
        reasons.append("files-unparsed:%d:%s" % (len(s["unparsed"]), ";".join(s["unparsed"][:5])))
    waiver, env_reason = _empty_env_reason(policy_obj, files, s["parsed"], s["env_all"], s["dyn_all"],
                                           {"waiver_used": False, "owner": None, "expiry": None, "policy_digest": None})
    if env_reason:
        reasons.append(env_reason)
    if not aliases:
        reasons.append("empty-name-aliases (empty_is_not_pass)")
    reasons.extend(_protected_excluded_reasons(scope_eval))

    status = UNVERIFIED if reasons else PASS
    return {
        "target_sha": target_sha,
        "files_total": len(all_files),
        "files_in_scope": len(files),
        "files_parsed": s["parsed"],
        "files_unparsed": len(s["unparsed"]),
        "unparsed": s["unparsed"][:20],
        "unsupported": s["unsupported"],
        "discovered": {"env": sorted(s["env_all"]), "dynamic": s["dyn_all"], "home_sites": s["home_all"]},
        "name_aliases": len(aliases),
        "waiver": waiver,
        "verdict": {"rc": 2 if reasons else 0, "status": status, "reasons": reasons},
    }


def compute_anchored(repo, base_sha, target_sha, policy_path="gate-policy.json", gate_dir="tools/gate"):
    """从 base 快照读 policy（+schema 校验），再对 target 树算覆盖。"""
    base_files = anchor_mod.list_tree(repo, base_sha, gate_dir)
    policy_path = context_mod._resolve_policy_path_at(repo, base_sha, policy_path)
    pblob = anchor_mod.blob(repo, base_sha, policy_path)
    sentry = base_files.get("schema/policy-1.0.json")
    sblob = sentry.get("data") if isinstance(sentry, dict) else sentry
    _ovb = None   # T12-6b：base 处 overlay 路径由 base policy.profile 推导（无 profile 字面）
    try:
        _nm = context_mod._decode_policy_blob(pblob, policy_path).get("profile") if pblob is not None else None
        if isinstance(_nm, str) and _nm:
            _ovb = anchor_mod.blob(repo, base_sha, os.path.join("profile", _nm, "policy_overlay.json"))
    except Exception:  # noqa: BLE001  # reason: 坏 policy 由 _load_policy_from_blobs 报
        _ovb = None
    pol, rc, errs = context_mod._load_policy_from_blobs(pblob, sblob, overlay_blob=_ovb, policy_path=policy_path)
    if rc != 0:
        return {"verdict": {"rc": rc, "status": ERROR if rc == 3 else UNVERIFIED, "reasons": errs}}
    out = compute(repo, target_sha, pol.raw)
    out["policy_digest"] = pol.policy_digest
    wv = out.get("waiver")
    if isinstance(wv, dict):
        wv["policy_digest"] = pol.policy_digest
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python3 -m tools.gate.coverage")
    ap.add_argument("--repo", default=".")
    ap.add_argument("--base", required=True)
    ap.add_argument("--target", default=None)
    ap.add_argument("--policy", default="gate-policy.json")
    ap.add_argument("--gate-dir", default="tools/gate")
    args = ap.parse_args(argv)
    target = args.target or anchor_mod.rev_parse(args.repo, "HEAD")
    out = compute_anchored(args.repo, args.base, target, args.policy, args.gate_dir)
    print(json.dumps(out, ensure_ascii=False, indent=1))
    return out["verdict"]["rc"]


if __name__ == "__main__":
    sys.exit(main())
