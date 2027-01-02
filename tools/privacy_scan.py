#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""隐私扫描器（仓内正式入口，仅标准库）。

通用规则只认「形态」（VENDOR/SECRET/PATH/HOST/IP），源码不写真实姓名/主机名/家目录；
具体人名走 `--terms`（私有清单，不进仓）或 env PRIVACY_PERSON_RX。

生产者契约（迭代15-B1）：
  - `--root` 不存在/非目录/不可读 ⇒ rc=2 UNVERIFIED（reason_code=ROOT_NOT_FOUND/ROOT_NOT_DIR/ROOT_UNREADABLE）
  - SCANNED=0（空树/空文件集合）⇒ rc=2 UNVERIFIED（reason_code=EMPTY_COVERAGE）；
    仅 `--allow-empty-coverage` 显式放宽
  - 人名维度 off ⇒ `PRIVACY-HUMAN-NAMES: unverified` + JSON `dimensions.human_names{status:unverified,reason_code}`；
    不打印「人名 0 命中」——没查不等于干净；`--require-terms` 没清单 rc=4
  - 维度 unverified 进顶层 verdict（迭代16-B4）：无命中但任一步维度/覆盖 unverified ⇒ rc=2
    （checks.status=unverified, summary.pass=0/unverified=1），不再折成 rc0 pass；有命中仍 rc=1
  - 覆盖（迭代16-B4）：扫描面 = git tracked 全量文件（无 git 时退回工作树），不再按扩展名白名单漏；
    字节码走 bytecode 维度；其余不可解码/二进制/缺失文件显式列 `SKIPPED/<reason>` + JSON coverage.skipped_files；
    SCANNED + skipped + bytecode 必须等于 tracked 数，不等 ⇒ coverage unverified COVERAGE_MISMATCH
  - skipped>0（迭代19-R19-B2）：有文件没扫（二进制/不可解码/缺失）⇒ coverage unverified
    reason_code=SKIPPED_FILES ⇒ 顶层 rc=2 verdict=unverified（有命中仍 rc=1 fail）；
    人名维度开/关都不得因为跳过文件而 rc0 pass；--allow-empty-coverage 不放宽 skipped
  - 空 tracked 仓（迭代19-R19-B2）：仓根 + git 空 index ⇒ tracked=[]（不再回退扫 untracked）
    ⇒ SCANNED=0 ⇒ EMPTY_COVERAGE rc=2 unverified

用法：`python3 tools/privacy_scan.py [--root DIR] [--terms FILE] [--require-terms]
[--allow-empty-coverage] [--json] [--selftest]`；`--json` stdout 只有一行 JSON
（checks/summary/rc + 结构化 coverage/dimensions）。
退出码：0 干净｜1 有命中｜2 参数/正则非法或 UNVERIFIED｜4 要 terms 却没给
"""

import argparse
import contextlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# 迭代17-B6：consumer 自声明——经 policy_override_obj 读 GATE_POLICY_OVERRIDE（ci_entry 的 PROFILE_AWARE 由此派生）
GATE_PROFILE_CONSUMER = "policy_override_obj"
SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "node_modules",
             ".mypy_cache", ".pytest_cache"}
BYTECODE_EXTS = (".pyc", ".pyo", ".pyd")   # 迭代16-B4：扩展名白名单已废止（只扫文本扩展名=漏 .gitignore/Makefile/setup.cfg 等）
PERSON_ENV = "PRIVACY_PERSON_RX"
TERMS_ENV = "PRIVACY_TERMS"          # evidence.py 用它把私有清单递进来（不落仓）
SELFTEST_HOME_USER_ENV = "PRIVACY_SELFTEST_HOME_USER"   # 迭代14-B2：真实家目录名只从 env 注入，不写公开字面

# ---------------------------------------------------------------- 通用规则
# 白名单只放「身份字符串本身」这两条精确值；不认裸用户名（/home/<本机用户>/ 仍算命中）。
# 匹配前先把这个字面量遮掉——遮的是这串字，不是整行，所以同一行上的别的泄漏照样报。
_ALLOW_CACHE = None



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

def _allow_literals(root=None):
    """迭代10-T6：白名单字面不再写死部署名 —— 从 release-gate.policy.yaml 推导
    （repo.slug owner + identity.allowed_emails 的本地部分）。无 policy → 仅通用 noreply 域名。
    """
    global _ALLOW_CACHE
    if root is None and _ALLOW_CACHE is not None:
        return _ALLOW_CACHE
    out = ["@users.noreply.github.com"]
    base = root or ROOT
    p = os.path.join(base, "release-gate.policy.yaml")
    try:
        try:
            from tools.gate.policy_override import policy_override_obj
        except Exception:  # noqa: BLE001  # reason: 顶层包不可见时按 tools 目录直载
            import importlib.util as _iu
            _sp = _iu.spec_from_file_location("_b12_po", os.path.join(os.path.dirname(os.path.abspath(__file__)), "gate", "policy_override.py"))
            _m = _iu.module_from_spec(_sp)
            _sp.loader.exec_module(_m)
            policy_override_obj = _m.policy_override_obj
        d = policy_override_obj(p, base)
        if d is None:
            d = _ym_load(open(p, encoding="utf-8").read()) or {}   # T5a2b：stdlib mini-YAML
        slug = str((d.get("repo") or {}).get("slug") or "")
        owner = slug.split("/", 1)[0].strip() if "/" in slug else ""
        if owner:
            out.append(owner)
        for e in ((d.get("identity") or {}).get("allowed_emails") or []):
            loc = str(e).split("@", 1)[0].strip()
            if loc:
                out.append(loc)
    except Exception:  # noqa: BLE001  # reason: 可选/缺失 → 通用口径（不多遮，宁可多报）
        pass
    tup = tuple(out)
    if root is None:
        _ALLOW_CACHE = tup
    return tup


def _terms_allow():
    return _allow_literals()

# 家目录根后面那一段如果落在这些「标准目录名 / 通用占位」里，就不当用户名：
# ~/.hermes、~/hermes-local、/home/user（占位）、~/Documents 之类。
NON_USER = {
    "user", "users", "public", "shared", "share",
    "documents", "desktop", "downloads", "library", "applications",
    "pictures", "music", "movies", "videos",
    "hermes-local", "projects", "src", "code", "repos", "repo",
    "work", "workspace", "data", "docs", "notes", "tmp", "temp",
    "bin", "opt", "etc", "var", "usr", "lib", "local", "sbin",
    "home", "root", "media", "mnt", "run", "proc", "sys", "dev",
}

# 家目录根：/home/<u>、/Users/<u>、C:\Users\<u>
# - 尖括号占位（/home/<user>）不会被匹配：用户名段必须以字母数字开头。
# - 迭代16-B4：`~/<seg>` 分支移除——`~` 本身已是家目录缩写，后面那段是家目录里的文件/目录名
#   （`~/x.sh`、`~/kaah`、`~/kaah/y`），不是用户名；旧版「要求段后还有 `/`」让 `~/kaah` 与
#   `~/kaah/y` 一漏一报、自相矛盾。绝对家目录形式（/home/<u> 等）才是泄露用户名的地方。
HOME_RX = re.compile(
    r"(?<![\w.\-])"
    r"(?:(?:/home|/Users|[A-Za-z]:[\\/]{1,2}[Uu]sers)[\\/]+)"
    r"(?P<user>[A-Za-z0-9][\w.\-]*)"
)

# 主机名：gem<N>（大小写不敏感）+ 内网/私有后缀域名。具体名不在源码里，靠 --terms 兜。
# 尾界写成 (?![A-Za-z0-9\-])：下划线不算「词内续写」——主机名常以标识符前缀出现
# （主机名_IP / 主机名_HOST 这类常量名），若把 `_` 当续写字符，整条就会被漏掉；
# 而 `gem<N>abc` 这种「主机号后直接跟字母」的形态仍不命中（那不是本机名的写法）。
HOST_RX = re.compile(
    r"(?<![\w.\-])(?:gem\d{1,3}(?![A-Za-z0-9\-])"
    r"|[\w\-]{1,32}\.(?:internal|corp|intranet|intra|lan|localdomain|home\.arpa)(?![\w.\-]))",
    re.I,
)

# RFC1918 私网。文档网段（192.0.2.0/24、198.51.100.0/24、203.0.113.0/24）不算内网泄漏。
IP_RX = re.compile(
    r"(?<![\w.])(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|192\.168\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?![\w.])"
)

# 供应商词表：公开树里不写字面（扫描器要扫自己，写了就永远自命中）。
# 每个词用 "/" 断开，运行时 replace 掉 "/" 还原成原 alternation（与旧版行为逐字等价）。
_VENDOR_ALT = ("deep/seek|q/wen|dash/scope|bai/lian|volc/engine|dou/bao|zhi/pu"
               "|glm/-4|glm/-5|silicon/flow|model/scope|mini/max|ideo/gram|fun/-asr")

RULES = {
    "VENDOR": re.compile(r"\b(" + _VENDOR_ALT.replace("/", "") + r")\b", re.I),
    "SECRET": re.compile(
        r"(sk-[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----)"),
    "PATH": HOME_RX,
    "HOST": HOST_RX,
    "IP": IP_RX,
}

# ---------------------------------------------------------------- 自检/A-B 合成值
# 假用户名、合成主机号、私网样例、假密钥：都不是真实值，只用于证明规则不是空转。
# 迭代14-B2：扫描器不再把自己排除——本文件被自扫描时这些合成值必须 0 命中（selftest self-scanned 断言）。
PROBE_USER = "probeuser"
PROBE_PATH = os.path.join("/home", PROBE_USER, "notes.md")   # 运行时拼：源码无字面路径，自扫 0 命中
PROBE_HOST = "gem%d" % 99                                    # 运行时格式化：源码无本机名形态
PROBE_IP = ".".join(["10", "11", "12", "13"])
_SK = "s" + "k"                     # 拆开拼，避免静态扫描把「假密钥形态」当硬编码凭据
PROBE_SECRET = _SK + "-" + "A" * 24
PROBE_NAME = "\u5f20\u4e09"          # 占位姓名（非真人）
PROBE_BENIGN = "fix: adjust matrix loader ordering"


def _mask(line):
    """迭代16-B4：只按「含 @ 的完整邮箱形态」遮字面。

    旧版把 allowed_emails 的本地部分（如裸 token）当子串全局替换，导致 `/home/<本地部分>/x`
    被遮成 `/home/····/x` 而悄悄不报 PATH——那是把白名单从「精确邮件」放宽成了「任意位置子串」。
    裸 token 不再做任何全局遮罩：`/home/<user>` 一律照旧按 PATH 命中（真实家目录必须命中）；
    deployment_literals.json 是「core 不得出现的部署字面表」，不是隐私豁免表，不得拿来做白名单。
    """
    for lit in _allow_literals():
        if "@" in lit and lit in line:
            line = line.replace(lit, "\u00b7" * len(lit))
    return line


def _rule_hits(line):
    """单行按 RULES 逐条判，返回 [(类别, 命中片段)]。"""
    out = []
    for cat, rx in RULES.items():
        m = rx.search(line)
        if not m:
            continue
        if cat == "PATH":
            user = (m.groupdict().get("user") or "").lower()
            if user in NON_USER:
                continue
        out.append((cat, m.group(0)))
    return out


QUOTED_RX = re.compile(r"""(?:"([^"\\\n]*)"|'([^'\\\n]*)')""")


def concat_joins(line):
    """拆串还原：把 `"/home/" + "ohtok"` 这类字面量拼接拼回整体，供规则再判一次。

    只做**静态**还原（源码/文本里看得见的引号字面量）；运行时拼出来的串（env、读文件、
    格式化占位）本函数不覆盖，evidence.py 会在结论里明说这条盲区，不冒充 0 命中。
    """
    if "+" not in line:
        return []
    parts = [m.group(1) if m.group(1) is not None else m.group(2)
             for m in QUOTED_RX.finditer(line)]
    if len(parts) < 2:
        return []
    joins = ["".join(parts)]
    joins.extend(parts[i] + parts[i + 1] for i in range(len(parts) - 1))
    return joins


def line_hits(line, person_rx=None):
    """一行文本命中的类别：[(类别, 命中片段)]。

    evidence.py 复用它查提交信息——扫描器和证据包共用一套规则，避免两处漂移。
    直接判不中时，再对「拆串还原」出来的候选串判一次（命中片段前缀「拆串还原：」）。
    """
    line = _mask(line)
    out = _rule_hits(line)
    if not out:
        for joined in concat_joins(line):
            got = _rule_hits(joined)
            if got:
                out.extend((cat, "拆串还原：" + tok) for cat, tok in got)
                break
    if person_rx is not None:
        m = person_rx.search(line)
        if m:
            out.append(("PERSON", m.group(0)))
    return out


def scan_file(path, root, person_rx=None):
    hits = []
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except (UnicodeDecodeError, OSError):
        return hits
    rel = os.path.relpath(path, root)
    for lineno, line in enumerate(text.splitlines(), 1):
        for cat, tok in line_hits(line, person_rx):
            hits.append((cat, rel, lineno, tok))
    return hits


def tracked_files(root):
    """git 跟踪文件清单；不在 git 仓（或本目录不是仓根）返回 None。

    只认「仓根恰好是本目录」：本目录若是别的仓的子目录，`git ls-files` 会成功但返回
    0 条——那是空集合，不是「没有字节码」。宁可降级成 n.a.，也不要拿 0 条冒充查过了。
    迭代19-R19-B2（eval2 F18-02）：仓根 + 空 index ⇒ 返回 []（**空集合不是 None**）。
    以前返回 None 会让 _iter_candidates 退回工作树遍历、把 untracked 文件当成「覆盖了」，
    假绿。现在空 tracked 由主流程按 EMPTY_COVERAGE rc=2 unverified 出声（除非显式
    --allow-empty-coverage），untracked 不再被算进覆盖。
    """
    try:
        top = subprocess.run(["git", "rev-parse", "--show-toplevel"], cwd=root,
                             capture_output=True)
        if top.returncode != 0:
            return None
        if os.path.realpath(top.stdout.decode("utf-8", "replace").strip()) \
                != os.path.realpath(root):
            return None
        r = subprocess.run(["git", "ls-files", "-z"], cwd=root, capture_output=True)
    except OSError:
        return None
    if r.returncode != 0:
        return None
    files = [p for p in r.stdout.decode("utf-8", "replace").split("\0") if p]
    return files


def bytecode_hits(paths, root):
    """跟踪的字节码文件即命中；无 git 时退回扫工作树（跳过 SKIP_DIRS）。"""
    if paths is not None:
        return [p for p in paths if p.lower().endswith(BYTECODE_EXTS)]
    found = []
    for dp, dn, fns in os.walk(root):
        dn[:] = [d for d in dn if d not in SKIP_DIRS]
        found.extend(os.path.join(dp, fn) for fn in fns
                     if fn.lower().endswith(BYTECODE_EXTS))
    return found


def _decode_text(path):
    """迭代16-B4：(text, None) 或 (None, reason)。二进制/NUL/非 UTF-8 一律给出显式 reason，不静默跳过。"""
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
    except OSError:
        return None, "UNREADABLE"
    if b"\x00" in raw:
        return None, "BINARY"
    try:
        return raw.decode("utf-8"), None
    except UnicodeDecodeError:
        return None, "NON_UTF8"


def _iter_candidates(root, tracked):
    """迭代16-B4：有 git 清单则扫 tracked 全量（不再按扩展名白名单）；无 git 退回工作树遍历。"""
    if tracked is not None:
        for rel in tracked:
            yield rel, os.path.join(root, rel)
        return
    for dp, dn, fns in os.walk(root):
        dn[:] = [d for d in dn if d not in SKIP_DIRS]
        for fn in sorted(fns):
            full = os.path.join(dp, fn)
            yield os.path.relpath(full, root).replace(os.sep, "/"), full


def run_scan(root, person_rx=None):
    """扫整棵树：返回 (hits, scanned, tracked, bytecode, skipped)。

    迭代16-B4：扫描面 = tracked 全量文件（无 git 时工作树）；字节码归 bytecode 维度；
    其余不可解码/二进制/缺失文件进 skipped=[(rel, reason)]，由输出显式列出（SKIPPED/<reason>）。
    扫描器不再排除自身（迭代14-B2）。
    """
    hits, scanned, skipped = [], 0, []
    tracked = tracked_files(root)
    for rel, full in _iter_candidates(root, tracked):
        if rel.lower().endswith(BYTECODE_EXTS):
            continue
        if not os.path.isfile(full):
            skipped.append((rel, "MISSING"))
            continue
        text, reason = _decode_text(full)
        if reason:
            skipped.append((rel, reason))
            continue
        scanned += 1
        # 不再排除自身：扫描器扫自己必须 0 命中（合成值 + 运行时格式化用户名）
        for lineno, line in enumerate(text.splitlines(), 1):
            for cat, tok in line_hits(line, person_rx):
                hits.append((cat, rel, lineno, tok))
    return hits, scanned, tracked, bytecode_hits(tracked, root), skipped


def load_terms(path):
    """读外置人名清单：一行一名，空行/`#` 注释忽略。返回 (regex, 条数)。

    清单只读、不落仓；空清单按「没给」处理（rc=2），免得 0 条清单冒充查过。
    """
    names = []
    with open(path, encoding="utf-8") as fh:
        for raw in fh:
            s = raw.strip()
            if not s or s.startswith("#"):
                continue
            names.append(s)
    if not names:
        raise ValueError("terms 清单 %s 里没有任何名字（空清单 = 没查）" % path)
    names.sort(key=len, reverse=True)          # 长名优先，避免被短名截断
    return re.compile("|".join(re.escape(n) for n in names)), len(names)


def resolve_person(terms_path=None):
    """返回 (PERSON 规则或 None, 外部清单条数, 错误信息或 None, 来源标记)。"""
    if terms_path:
        try:
            rx, n = load_terms(terms_path)
        except (OSError, ValueError) as exc:
            return None, 0, "terms 清单不可用（%s）" % exc, "terms"
        return rx, n, None, "terms"
    raw = (os.environ.get(PERSON_ENV) or "").strip()
    if raw:
        try:
            return re.compile(raw), 0, None, "env-regex"
        except re.error as exc:
            return None, 0, "%s 不是合法正则（%s）：%r" % (PERSON_ENV, exc, raw), "env-regex"
    return None, 0, None, "off"


def root_problem(root):
    """--root 契约：不存在/非目录/不可读 ⇒ (reason_code, msg)。"""
    if not os.path.exists(root):
        return "ROOT_NOT_FOUND", "--root 不存在: %s" % root
    if not os.path.isdir(root):
        return "ROOT_NOT_DIR", "--root 不是目录: %s" % root
    try:
        os.listdir(root)
    except OSError as exc:
        return "ROOT_UNREADABLE", "--root 不可读: %s (%s)" % (root, exc)
    return None, None


def coverage_meta(root, scanned, tracked, allow_empty, skipped=None, bytecode=None):
    """覆盖率元数据：SCANNED=0 默认 unverified；仅 --allow-empty-coverage 显式放宽。

    迭代16-B4：skipped 显式列出（binary/不可解码/缺失）；有 tracked 时对账
    scanned + skipped + bytecode == tracked，不等 ⇒ unverified COVERAGE_MISMATCH（fail-closed）。
    """
    skipped = list(skipped or [])
    n_bc = len(list(bytecode or []))
    empty = scanned == 0
    bad_empty = empty and not allow_empty
    accounted = scanned + len(skipped) + n_bc
    mismatch = (tracked is not None and accounted != len(tracked))
    # 迭代19-R19-B2（eval4 P1-01 / eval7 F18-02）：skipped>0（二进制/NUL/非 UTF-8/缺失）
    # = 有文件没扫 ⇒ 覆盖不算查过。以前只看 bad_empty/mismatch，terms/env-regex 开启时
    # 会以 rc=0 verdict=pass 假绿。skipped 不受 --allow-empty-coverage 放宽。
    skipped_bad = len(skipped) > 0
    bad = bad_empty or mismatch or skipped_bad
    reason = ("EMPTY_COVERAGE" if bad_empty
              else ("COVERAGE_MISMATCH" if mismatch
                    else ("SKIPPED_FILES" if skipped_bad else None)))
    return {"root": root, "scanned_files": scanned,
            "tracked_files": None if tracked is None else len(tracked),
            "accounted_files": accounted,
            "skipped_files": [{"path": p, "reason": r} for p, r in skipped],
            "skipped_count": len(skipped), "bytecode_files": n_bc,
            "empty_set": empty, "allow_empty_coverage": bool(allow_empty),
            "status": "unverified" if bad else "checked",
            "reason_code": reason,
            "reason": ("accounted=%d != tracked=%d" % (accounted, len(tracked))
                       if mismatch else
                       ("skipped=%d 个文件未扫描（二进制/不可解码/缺失）：未扫内容不算查过"
                        % len(skipped) if skipped_bad else None))}


def dimensions_meta(person, n_terms, source):
    """维度状态（结构化）：人名维度关闭 ⇒ unverified + reason_code，不装 checked。"""
    dims = {k: {"status": "checked"} for k in
            ("vendor", "secret", "path", "host", "ip", "bytecode")}
    if person is None:
        dims["human_names"] = {
            "status": "unverified", "reason_code": "HUMAN_NAMES_OFF",
            "reason": "未提供 --terms/PRIVACY_PERSON_RX：公开版不内置任何姓名，此维度未验证"}
    else:
        dims["human_names"] = {"status": "checked",
                               "reason_code": "TERMS" if source == "terms" else "ENV_REGEX",
                               "terms": str(n_terms) if source == "terms" else "n.a."}
    return dims


def _emit(args, rc, detail, coverage=None, dimensions=None):
    """--json：stdout 只留一行 JSON（checks/summary/rc + 结构化 coverage/dimensions）。"""
    if not args.json:
        return rc
    status = "pass" if rc == 0 else ("unverified" if rc == 2 else "fail")
    obj = {"checks": [{"name": "privacy_scan", "status": status, "detail": detail}],
           "verdict": status,
           "summary": {"pass": int(rc == 0), "fail": int(rc not in (0, 2)),
                       "skip": 0, "unverified": int(rc == 2), "total": 1},
           "rc": rc}
    if coverage is not None:
        obj["coverage"] = coverage
    if dimensions is not None:
        obj["dimensions"] = dimensions
        unv = [k for k, v in dimensions.items() if v.get("status") == "unverified"]
        if unv:
            obj["unverified_dimensions"] = unv
    print(json.dumps(obj, ensure_ascii=False))
    return rc


def main(argv):
    ap = argparse.ArgumentParser(add_help=True, description="仓内隐私扫描（通用规则 + 外置 terms）")
    ap.add_argument("--root", default=ROOT, help="要扫的树（默认仓库根）")
    ap.add_argument("--terms", default=None, help="外置人名清单文件（不内置任何姓名）")
    ap.add_argument("--require-terms", action="store_true",
                    help="没有外置人名清单就 rc=4 硬失败（发布/私有部署用）")
    ap.add_argument("--selftest", action="store_true", help="跑规则正负矩阵")
    ap.add_argument("--json", action="store_true", help="机读输出：stdout 只有一行 JSON")
    ap.add_argument("--allow-empty-coverage", action="store_true",
                    help="显式放宽 SCANNED=0 的空集合契约（仅用于确实空树的场景）")
    args = ap.parse_args(argv)
    if args.selftest:
        return selftest()

    root = os.path.abspath(args.root)
    code, msg = root_problem(root)
    if code:
        cov = {"root": root, "scanned_files": 0, "tracked_files": None,
               "empty_set": None, "allow_empty_coverage": bool(args.allow_empty_coverage),
               "status": "unverified", "reason_code": code, "reason": msg}
        if not args.json:
            print("UNVERIFIED\t%s\t%s" % (code, msg))
        return _emit(args, 2, "UNVERIFIED reason_code=%s %s" % (code, msg), cov)
    person, n_terms, err, source = resolve_person(args.terms)
    if err:
        if not args.json:
            print("ERROR\t%s" % err, file=sys.stderr)
        return _emit(args, 2, "ERROR %s" % err)

    hits, scanned, tracked, bc, skipped = run_scan(root, person)
    if not args.json:
        for cat, rel, ln, tok in hits:
            print("%s\t%s:%d\t%s" % (cat, rel, ln, tok))
        for p in bc:
            print("BYTECODE\t%s\t字节码文件禁止入库/发布" % os.path.relpath(p, root))
        for rel, why in skipped:
            print("SKIPPED/%s\t%s" % (why, rel))

    if source == "terms":
        human = "terms:%d" % n_terms
    elif source == "env-regex":
        human = "env-regex"
    else:
        human = "off"

    # SCANNED 必须在 TOTAL 前：TOTAL 0 只有在真扫过文件时才算干净，
    # 否则扫 0 个文件也会打 TOTAL 0（消费方 ci_checks.repo_clean 校验本行 > 0）。
    # person_rule / human_names 恒打在行上：默认不查人名这件事必须出声，不能装成干净。
    if not args.json:
        print("SCANNED %d person_rule=%s tracked=%s human_names=%s skipped=%d"
              % (scanned, "on" if person is not None else "off",
                 "n.a." if tracked is None else len(tracked), human, len(skipped)))
        if person is None:
            print("PRIVACY-HUMAN-NAMES: unverified\treason_code=HUMAN_NAMES_OFF"
                  "\t未提供 --terms/PRIVACY_PERSON_RX：公开版不内置任何姓名，此维度未验证")
        elif source == "terms":
            print("PRIVACY-HUMAN-NAMES: checked\treason_code=TERMS\t外部清单 %d 条" % n_terms)
        else:
            print("PRIVACY-HUMAN-NAMES: checked\treason_code=ENV_REGEX\t环境变量正则（无外置清单）")
        print("TOTAL %d" % (len(hits) + len(bc)))

    # --json 的 detail 复用同一批数字：两种模式不可能一处说 0 一处说 3。
    detail = ("TOTAL %d | SCANNED %d person_rule=%s tracked=%s human_names=%s skipped=%d"
              % (len(hits) + len(bc), scanned, "on" if person is not None else "off",
                 "n.a." if tracked is None else len(tracked), human, len(skipped)))
    if hits:
        detail += " | 命中 " + ", ".join("%s:%s:%d" % (c, r, l) for c, r, l, _ in hits[:3])
    cov = coverage_meta(root, scanned, tracked, args.allow_empty_coverage, skipped, bc)
    dims = dimensions_meta(person, n_terms, source)

    if scanned == 0 and not args.allow_empty_coverage:
        reason = "SCANNED=0：一个文件都没扫，空集合不算干净（--allow-empty-coverage 仅显式放宽）"
        if not args.json:
            print("UNVERIFIED\tEMPTY_COVERAGE\t%s" % reason)
        return _emit(args, 2, detail + " | UNVERIFIED reason_code=EMPTY_COVERAGE " + reason,
                     cov, dims)
    if args.require_terms and person is None:
        msg = "--require-terms 但没有人名清单：人名维度未验证，按失败处理"
        if not args.json:
            print("ERROR\t%s" % msg, file=sys.stderr)
        return _emit(args, 4, detail + " | " + msg, cov, dims)
    unv_dims = [k for k, v in dims.items() if v.get("status") == "unverified"]
    cov_bad = cov.get("status") != "checked"
    if hits or bc:
        rc = 1                                   # 有命中 → 红（压过 unverified）
    elif cov_bad or unv_dims:
        rc = 2                                   # 迭代16-B4：维度/覆盖 unverified 进顶层 verdict
    else:
        rc = 0
    if not args.json:
        if cov_bad:
            print("UNVERIFIED\t%s\t%s" % (cov.get("reason_code"), cov.get("reason") or
                                          "覆盖率未验证"))
        if unv_dims:
            print("UNVERIFIED_DIMENSIONS\t%s" % ",".join(unv_dims))
        print("VERDICT %s" % ("pass" if rc == 0 else ("unverified" if rc == 2 else "fail")))
    return _emit(args, rc, detail, cov, dims)


# ---------------------------------------------------------------- 自检
def _write(path, text):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


def _stdout(argv):
    """捕获 main 的 stdout+stderr：自检时不该把被测的 ERROR 行泄到 CI 日志里。"""
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
        rc = main(argv)
    return rc, buf.getvalue()


# 夹具表放在模块级：selftest 只留断言流程，函数体不至于越界（结构债门禁按函数计行数）。
SELFTEST_CASES = [
    ("PATH", PROBE_PATH, True),
    ("PATH", "/home/%s/notes.md" % "zzuser", True),          # 迭代14-B2：合成用户名（运行时格式化）不得静默放行；真实名走 env 注入
    ("PATH", "/home/%s/notes.md" % "zhangsan", True),        # 合成占位名（非真人）
    ("PATH", "~/hermes-local/journey/x.md", False),
    ("PATH", "~/kaah", False),                                 # 迭代16-B4：~ 路径不算用户名（与 ~/kaah/y 一致）
    ("PATH", "~/kaah/y", False),
    ("PATH", "x ~/kaah/y", False),
    ("PATH", "/home/%s/notes.md" % "kaah", True),              # 迭代16-B4-fix：deployment_literals 不是隐私豁免，真实/产品名家目录照旧命中
    ("PATH", "/home/%s/notes.md" % "ohtok", True),             # 真实家目录必须命中（不得拿声明表放行）
    ("PATH", "/home/%s/notes.md" % "kaahx", True),             # 不按前缀/后缀整类放宽
    ("PATH", "/home/%s/notes.md" % "xkaah", True),
    ("PATH", "/home/%s/x" % "user", False),                    # 占位符 user 仍放行（NON_USER）
    ("PATH", "/home/user/notes.md", False),
    ("PATH", "/home/documents/x.md", False),
    ("PATH", "/home/<user>/x", False),
    ("HOST", PROBE_HOST, True),
    ("HOST", PROBE_HOST.upper() + "_IP", True),            # 主机名当标识符前缀：下划线不得被当成词内续写
    ("HOST", PROBE_HOST.upper() + "_IP" + " 仍可取到", True),
    ("HOST", PROBE_HOST + "abc", False),                   # 主机号后直接跟字母：不是本机名的写法
    ("HOST", "gemstone pipeline", False),
    ("IP", PROBE_IP, True),
    ("IP", "203.0.113.9", False),
    ("SECRET", PROBE_SECRET, True),
    ("SECRET", "key: changeme", False),
]

# 尾界回归锁（评审 Y1 的「主机名 + _IP」形态）：直接打 HOST_RX，不经 line_hits，保证锁在正则本身。
# 主机号用合成的 PROBE_HOST：本文件会被仓内自扫描，所以绝不把真实主机名写进公开仓。
HOST_TAIL_CASES = [
    ("HOST-tailbound-assign", PROBE_HOST.upper() + "_IP=x", True),   # 赋值形态（真实写法）：下划线不是词内续写，必中
    ("HOST-tailbound-alpha", PROBE_HOST.upper() + "X", False),       # 主机号紧贴字母：不是本机名，必不中
]


def _host_tail_checks():
    return [(name, bool(HOST_RX.search(text)) == want) for name, text, want in HOST_TAIL_CASES]


def _selftest_env_home(chk):
    """真实家目录名不落公开树：由 env 注入（逗号分隔用户名），逐个验证必报 PATH。"""
    raw = (os.environ.get(SELFTEST_HOME_USER_ENV) or "").strip()
    for name in [u.strip() for u in raw.split(",") if u.strip()]:
        got = [c for c, _ in line_hits("/home/%s/notes.md" % name)]
        chk("env-home-path", "PATH" in got, "env 注入家目录名（%d 字符）→ 必须命中 PATH" % len(name))


def _selftest_self_and_cli(chk):
    """迭代14-B2/16-B4 自扫描：扫到自己且本文件 0 命中；tracked 对账 scanned+skipped+bytecode；临时树注入 → CLI rc1。"""
    hits, scanned, tracked, bc, skipped = run_scan(ROOT)
    accounted = scanned + len(skipped) + len(bc)
    own_rel = os.path.relpath(os.path.abspath(__file__), ROOT).replace(os.sep, "/")
    own = [h for h in hits if h[1] == own_rel]
    # 迭代16-B4：不再按扩展名比 expected——按 tracked 对账（所有 tracked 文本要么扫了要么显式 skipped）
    chk("self-scanned",
        scanned > 0 and (tracked is None or accounted == len(tracked)) and not own,
        "scanned=%d accounted=%d tracked=%s self_hits=%d skipped=%d"
        % (scanned, accounted, None if tracked is None else len(tracked), len(own), len(skipped)))

    tree = tempfile.mkdtemp(prefix="privacy_cli_")
    _write(os.path.join(tree, "leak.md"), "owner home: /home/%s/work\n" % "zzuser")
    rc, out = _stdout(["--root", tree])
    chk("cli-negative", rc == 1 and "PATH" in out, "合成家目录路径注入临时树 ⇒ rc=%d" % rc)
    _selftest_env_home(chk)


def _selftest_bytecode(chk):
    """入库的 .pyc 必须被抓（走 git 清单）；无 git 时退回工作树扫描。"""
    bctree = tempfile.mkdtemp(prefix="privacy_pyc_")
    with open(os.path.join(bctree, "stale.pyc"), "wb") as fh:
        fh.write(b"\x00" * 8)
    _write(os.path.join(bctree, "notes.md"), "ok\n")
    subprocess.run(["git", "init", "-q"], cwd=bctree, capture_output=True)
    added = subprocess.run(["git", "add", "-f", "stale.pyc"], cwd=bctree, capture_output=True)
    if added.returncode == 0:
        _, _, tracked3, bc3, _ = run_scan(bctree)
        chk("bytecode-tracked", bool(bc3) and tracked3 is not None,
            "tracked=%s bytecode=%d" % (tracked3 is not None, len(bc3)))
    else:                                        # 没有 git 可用：验工作树兜底
        _, _, _, bc3, _ = run_scan(bctree)
        chk("bytecode-worktree", bool(bc3), "无 git 兜底 bytecode=%d" % len(bc3))


def _selftest_coverage(chk):
    """B1 契约：不存在/空树 rc2 + 结构化原因；--allow-empty-coverage 显式放宽；正常树 JSON 带维度。"""
    miss = os.path.join(tempfile.mkdtemp(prefix="privacy_miss_"), "nope")
    rc, out = _stdout(["--root", miss])
    rcj, outj = _stdout(["--root", miss, "--json"])
    try:
        j = json.loads(outj)
    except (ValueError, TypeError):  # reason: 输出异常按未通过处理，不炸 selftest
        j = {}
    chk("root-missing-rc2", rc == 2 and "ROOT_NOT_FOUND" in out
        and j.get("checks", [{}])[0].get("status") == "unverified"
        and (j.get("coverage") or {}).get("reason_code") == "ROOT_NOT_FOUND",
        "rc=%d json_rc=%d" % (rc, rcj))

    empty = tempfile.mkdtemp(prefix="privacy_empty_")
    rc2, out2 = _stdout(["--root", empty])
    rc3, out3 = _stdout(["--root", empty, "--json"])
    try:
        j3 = json.loads(out3)
    except (ValueError, TypeError):  # reason: 输出异常按未通过处理
        j3 = {}
    chk("empty-tree-rc2", rc2 == 2 and "SCANNED 0" in out2 and "EMPTY_COVERAGE" in out2
        and (j3.get("coverage") or {}).get("reason_code") == "EMPTY_COVERAGE"
        and (j3.get("dimensions") or {}).get("human_names", {}).get("status") == "unverified",
        "rc=%d json_rc=%d" % (rc2, rc3))
    rc4, out4 = _stdout(["--root", empty, "--allow-empty-coverage"])
    # 迭代16-B4：--allow-empty-coverage 只放宽「空集合」一项；human_names=off 仍是 unverified ⇒ 顶层 rc2
    chk("empty-coverage-allowed", rc4 == 2 and "TOTAL 0" in out4
        and "PRIVACY-HUMAN-NAMES: unverified" in out4 and "VERDICT unverified" in out4,
        "rc=%d" % rc4)

    normal = tempfile.mkdtemp(prefix="privacy_norm_")
    _write(os.path.join(normal, "ok.md"), "普通说明\n")
    rc5, out5 = _stdout(["--root", normal, "--json"])
    j5 = json.loads(out5)
    chk("normal-json-dimensions",
        rc5 == 2 and (j5.get("coverage") or {}).get("status") == "checked"
        and (j5.get("dimensions") or {}).get("human_names", {}).get("reason_code") == "HUMAN_NAMES_OFF"
        and j5.get("unverified_dimensions") == ["human_names"]
        and j5.get("verdict") == "unverified"
        and (j5.get("summary") or {}).get("pass") == 0
        and (j5.get("summary") or {}).get("unverified") == 1, "rc=%d" % rc5)

    # 迭代16-B4：显式 terms ⇒ 人名维度 checked ⇒ 顶层 pass rc0（正向对照；清单放树外，不然自己会被扫成 PERSON）
    tfile = os.path.join(tempfile.mkdtemp(prefix="privacy_terms_"), "names.txt")
    _write(tfile, PROBE_NAME + "\n")
    rc6, out6 = _stdout(["--root", normal, "--terms", tfile, "--json"])
    j6 = json.loads(out6)
    chk("terms-checked-pass",
        rc6 == 0 and j6.get("verdict") == "pass"
        and (j6.get("summary") or {}).get("pass") == 1
        and not j6.get("unverified_dimensions")
        and (j6.get("dimensions") or {}).get("human_names", {}).get("status") == "checked",
        "rc=%d" % rc6)

    if os.geteuid() != 0:  # root 用户 chmod 000 仍可读，跳过（CI runner 为普通用户）
        unread = tempfile.mkdtemp(prefix="privacy_unread_")
        os.chmod(unread, 0)
        try:
            rc7, out7 = _stdout(["--root", unread])
        finally:
            os.chmod(unread, 0o755)
        chk("root-unreadable-rc2", rc7 == 2 and "ROOT_UNREADABLE" in out7, "rc=%d" % rc7)


def _selftest_coverage_ext(chk):
    """迭代16-B4：非白名单扩展名（setup.cfg/LICENSE/无后缀）必扫；二进制显式 SKIPPED/BINARY 并出 JSON。"""
    t = tempfile.mkdtemp(prefix="privacy_ext_")
    for cmd in (["git", "init", "-q"],):
        subprocess.run(cmd, cwd=t, capture_output=True)
    sec = _SK + "-" + "B" * 24
    _write(os.path.join(t, "setup.cfg"), "[metadata]\napi_key = %s\n" % sec)
    _write(os.path.join(t, "LICENSE"), "owner path " + PROBE_PATH + "\n")
    _write(os.path.join(t, "Makefile"), "all:\n\t@echo ok\n")
    with open(os.path.join(t, "blob.bin"), "wb") as fh:
        fh.write(b"\x00\x01\x02binary\xff")
    subprocess.run(["git", "add", "-A"], cwd=t, capture_output=True)
    hits, scanned, tracked, bc, skipped = run_scan(t)
    cats = {c for c, *_ in hits}
    chk("noncode-ext-scanned",
        "SECRET" in cats and "PATH" in cats and scanned == 3
        and {r for r, _ in skipped} == {"blob.bin"}
        and skipped[0][1] == "BINARY" and tracked is not None and len(tracked) == 4,
        "scanned=%d cats=%s skipped=%s tracked=%s"
        % (scanned, sorted(cats), skipped, None if tracked is None else len(tracked)))
    rc, out = _stdout(["--root", t])
    rcj, outj = _stdout(["--root", t, "--json"])
    j = json.loads(outj)
    chk("binary-skipped-visible",
        rc == 1 and rcj == 1 and "SKIPPED/BINARY" in out and "blob.bin" in out
        and any(s.get("path") == "blob.bin" and s.get("reason") == "BINARY"
                for s in (j.get("coverage") or {}).get("skipped_files") or [])
        and (j.get("coverage") or {}).get("status") == "unverified"
        and (j.get("coverage") or {}).get("reason_code") == "SKIPPED_FILES",
        "rc=%d rc_json=%d" % (rc, rcj))


def _selftest_skipped_no_pass(chk):
    """迭代19-R19-B2：skipped>0 不得 rc0 pass（terms/env-regex 开启亦然）；空 tracked 不回退扫 untracked。"""
    base = tempfile.mkdtemp(prefix="privacy_skip_pass_")
    terms = os.path.join(base, "terms.txt")
    _write(terms, "%s\n" % PROBE_NAME)          # 仓外清单：自己不被扫成 PERSON
    repo = os.path.join(base, "repo")
    os.makedirs(repo)
    subprocess.run(["git", "init", "-q"], cwd=repo, capture_output=True)
    _write(os.path.join(repo, "ok.txt"), "hello\n")
    with open(os.path.join(repo, "blob.bin"), "wb") as fh:
        fh.write(b"\x00\xffbin")
    subprocess.run(["git", "add", "-A"], cwd=repo, capture_output=True)
    rc_t, out_t = _stdout(["--root", repo, "--terms", terms, "--json"])
    jt = json.loads(out_t)
    cov_t = jt.get("coverage") or {}
    chk("terms-binary-no-pass",
        rc_t == 2 and jt.get("verdict") == "unverified"
        and cov_t.get("skipped_count") == 1 and cov_t.get("status") == "unverified"
        and cov_t.get("reason_code") == "SKIPPED_FILES"
        and (jt.get("summary") or {}).get("pass") == 0,
        "rc=%d verdict=%s skipped=%s" % (rc_t, jt.get("verdict"), cov_t.get("skipped_count")))
    os.environ[PERSON_ENV] = PROBE_NAME
    try:
        rc_e, out_e = _stdout(["--root", repo, "--json"])
    finally:
        del os.environ[PERSON_ENV]
    je = json.loads(out_e)
    chk("envregex-binary-no-pass",
        rc_e == 2 and je.get("verdict") == "unverified"
        and (je.get("coverage") or {}).get("reason_code") == "SKIPPED_FILES",
        "rc=%d verdict=%s" % (rc_e, je.get("verdict")))
    rc_a, _ = _stdout(["--root", repo, "--terms", terms, "--allow-empty-coverage", "--json"])
    chk("allow-empty-not-bypass-skip", rc_a == 2, "rc=%d" % rc_a)
    clean_repo = os.path.join(base, "clean_repo")
    os.makedirs(clean_repo)
    subprocess.run(["git", "init", "-q"], cwd=clean_repo, capture_output=True)
    _write(os.path.join(clean_repo, "ok.txt"), "hello\n")
    subprocess.run(["git", "add", "-A"], cwd=clean_repo, capture_output=True)
    rc_c, out_c = _stdout(["--root", clean_repo, "--terms", terms, "--json"])
    jc = json.loads(out_c)
    chk("terms-clean-pass-control",
        rc_c == 0 and jc.get("verdict") == "pass"
        and (jc.get("coverage") or {}).get("status") == "checked"
        and (jc.get("coverage") or {}).get("skipped_count") == 0,
        "rc=%d verdict=%s" % (rc_c, jc.get("verdict")))
    empty_repo = os.path.join(base, "empty_repo")
    os.makedirs(empty_repo)
    subprocess.run(["git", "init", "-q"], cwd=empty_repo, capture_output=True)
    _write(os.path.join(empty_repo, "untracked_leak.txt"), "see %s\n" % PROBE_PATH)
    rc_0, out_0 = _stdout(["--root", empty_repo, "--terms", terms, "--json"])
    j0 = json.loads(out_0)
    cov0 = j0.get("coverage") or {}
    chk("empty-tracked-no-untracked-cover",
        rc_0 == 2 and j0.get("verdict") == "unverified"
        and cov0.get("tracked_files") == 0 and cov0.get("scanned_files") == 0
        and cov0.get("reason_code") == "EMPTY_COVERAGE"
        and not j0.get("hits"),
        "rc=%d tracked=%s scanned=%s reason=%s"
        % (rc_0, cov0.get("tracked_files"), cov0.get("scanned_files"), cov0.get("reason_code")))


def selftest():
    ok = True

    def chk(name, cond, detail=""):
        nonlocal ok
        ok = ok and bool(cond)
        print("%s selftest-%-20s %s" % ("PASS" if cond else "FAIL", name, detail))

    # 1) 每类规则 1 正 1 负
    for cat, text, want in SELFTEST_CASES:
        got = [c for c, _ in line_hits(text)]
        chk("%s-%s" % (cat, "pos" if want else "neg"),
            (cat in got) == want, "%r -> %s" % (text, got or "[]"))

    # 1b) 尾界回归锁：直接打 HOST_RX，正则本身必中/必不中（评审 Y1）
    for name, cond in _host_tail_checks():
        chk(name, cond)

    # 2) 人名：不注入不查；注入必中（含 --terms 清单走通）
    tmp = tempfile.mkdtemp(prefix="privacy_selftest_")
    person_file = os.path.join(tmp, "contains_person.txt")
    _write(person_file, "联系人：%s\n" % PROBE_NAME)
    chk("PERSON-off", not scan_file(person_file, tmp, None),
        "未注入 ⇒ 0 命中（输出必须报 unverified）")
    chk("PERSON-on", any(h[0] == "PERSON" for h in scan_file(person_file, tmp, re.compile(PROBE_NAME))),
        "注入正则 ⇒ 命中 PERSON")
    terms = os.path.join(tmp, "terms.txt")
    _write(terms, "# 私有清单（每行一名）\n%s\n" % PROBE_NAME)
    rx, n, err, src = resolve_person(terms)
    chk("PERSON-terms", (err is None and n == 1 and src == "terms"
                         and any(h[0] == "PERSON" for h in scan_file(person_file, tmp, rx))),
        "external terms n=%s src=%s" % (n, src))
    _write(terms, "# 空清单\n")
    _, _, err2, _ = resolve_person(terms)
    chk("PERSON-terms-empty", bool(err2), "空清单必须 rc=2 口径，不冒充查过")
    os.environ[PERSON_ENV] = "("
    try:
        _, _, err3, _ = resolve_person(None)
    finally:
        del os.environ[PERSON_ENV]
    chk("PERSON-regex-invalid", bool(err3), "非法正则 fail closed")

    # 3) 干净树必绿 / 阳性树必红
    clean = tempfile.mkdtemp(prefix="privacy_clean_")
    _write(os.path.join(clean, "notes.md"),
           "# 说明\n\n路径一律用占位：`/home/user/x`、`~/hermes-local/y`\n")
    hits, scanned, _, bc, _ = run_scan(clean)
    chk("tree-clean", (not hits and not bc and scanned == 1),
        "hits=%d scanned=%d" % (len(hits), scanned))

    dirty = tempfile.mkdtemp(prefix="privacy_dirty_")
    _write(os.path.join(dirty, "leak.md"), "见 %s\n" % PROBE_PATH)
    hits2, _, _, _, _ = run_scan(dirty)
    chk("tree-positive", any(h[0] == "PATH" for h in hits2), "hits=%d" % len(hits2))

    # 3b) 扩展名覆盖锁：.log 必须进扫描面（把 EXTS 里的 .log 删掉，本项立刻红）
    logtree = tempfile.mkdtemp(prefix="privacy_log_")
    _write(os.path.join(logtree, "run.log"), "2026-11-14 启动 %s\n" % PROBE_PATH)
    hits_log, scanned_log, _, _, _ = run_scan(logtree)
    chk("log-extension", any(h[0] == "PATH" for h in hits_log) and scanned_log == 1,
        "命中=%d 扫描=%d" % (len(hits_log), scanned_log))

    # 4) 汇报口径：缺 terms 时必须报 unverified，且不得出现「人名 0 命中」绝对句
    rc, out = _stdout(["--root", clean])
    chk("report-off", (rc == 2 and "person_rule=off" in out
                       and "PRIVACY-HUMAN-NAMES: unverified" in out
                       and "VERDICT unverified" in out
                       and "人名 0 命中" not in out), "rc=%d" % rc)
    rc4, out4 = _stdout(["--root", clean, "--require-terms"])
    chk("require-terms", (rc4 == 4 and "unverified" in out4), "rc=%d" % rc4)
    _write(terms, "")
    rc5, _ = _stdout(["--root", clean, "--terms", terms])
    chk("report-terms-error", rc5 == 2, "空清单 ⇒ rc=%d" % rc5)

    # 5) 字节码维度（抽成函数：selftest 已接近 80 行/CCN 15 的阈值）
    _selftest_bytecode(chk)
    _selftest_coverage(chk); _selftest_self_and_cli(chk)   # 迭代15-B1：coverage 契约夹具
    _selftest_coverage_ext(chk)                            # 迭代16-B4：非扩展名 + 二进制显式 SKIPPED
    _selftest_skipped_no_pass(chk)                          # 迭代19-R19-B2：skipped 不得 pass + 空 tracked 不回退

    print("SELFTEST %s" % ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
