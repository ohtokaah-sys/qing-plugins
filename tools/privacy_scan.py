"""Privacy scan: fail the build when the tree carries identifying strings.

Categories
  VENDOR    model provider / model id / version strings
  SECRET    api key shapes and key file names
  PATH      absolute home paths and internal hostnames / ips
  PERSON    personal names and nicknames — injected, OFF BY DEFAULT (see below)
  BYTECODE  tracked .py[cod] files (bytecode must never ship)

PERSON is not baked in: this is a public repo, so no real name or alias is
embedded here. The rule is injected from the environment (PRIVACY_PERSON_RX,
e.g. "name1|name2"); when the variable is unset the PERSON dimension is
skipped on purpose, and the SCANNED line says so: `person_rule=off`.
「没设规则」和「扫过且干净」必须能区分——否则一条恒不命中的规则和一棵干净的
树看上去完全一样。阳性证明在 tests/fixtures/privacy/person_positive.txt。

What this scanner does NOT see (口径见 README「隐私扫描」):
  * .pyc 字节码不按文本解码；改为「跟踪文件里出现 .pyc 即命中」，因为
    .gitignore 忽略 *.py[cod]、CI 又设 PYTHONDONTWRITEBYTECODE=1，字节码
    本来就不该进公开仓——这是供应链层面的拦截，不是扫描器的盲区。
  * git 历史 / 提交对象不扫（CI 的 secrets job 用 gitleaks 扫，只管密钥形态，
    人名与路径不在其覆盖范围）。

Exit codes: 0 clean / 1 hits / 2 PRIVACY_PERSON_RX 不是合法正则
（fail closed 且出声——静默关掉人名检查会伪装成「干净」）。
"""
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "node_modules"}
SELF = os.path.abspath(__file__)
EXTS = (".py", ".md", ".yaml", ".yml", ".json", ".sh", ".txt", ".toml")
PERSON_ENV = "PRIVACY_PERSON_RX"
BYTECODE_EXTS = (".pyc", ".pyo", ".pyd")

RULES = {
    "VENDOR": re.compile(
        r"\b(deepseek|qwen|dashscope|bailian|volcengine|doubao|zhipu|glm-4|glm-5"
        r"|siliconflow|modelscope|minimax|ideogram|fun-asr)\b", re.I),
    "SECRET": re.compile(
        r"(sk-[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----)"),
    "PATH": re.compile(
        r"(/home/(?!user\b)[a-z][a-z0-9_-]+|/Users/[A-Za-z]+"
        r"|\.internal\.corp|192\.168\.\d+\.\d+|10\.\d+\.\d+\.\d+)"),
}

# 允许保留的占位符（example.com / /home/user / <your-key> 等）
ALLOW = [
    re.compile(r"llm\.example\.com"),
    re.compile(r"/home/user"),
    re.compile(r"example\.com"),
]


def person_rule():
    """Return (compiled PERSON rule or None, error message or None).

    未设置 -> (None, None)，输出 person_rule=off；设置但不是合法正则 ->
    (None, 错误)，main 以 RC=2 退出，不静默降级成人名不查。
    """
    raw = (os.environ.get(PERSON_ENV) or "").strip()
    if not raw:
        return None, None
    try:
        return re.compile(raw), None
    except re.error as exc:
        return None, "%s 不是合法正则（%s）：%r" % (PERSON_ENV, exc, raw)


def scan_path(p, rules=None):
    hits = []
    rules = RULES if rules is None else rules
    try:
        text = open(p, encoding="utf-8").read()
    except (UnicodeDecodeError, OSError):
        return hits
    for lineno, line in enumerate(text.splitlines(), 1):
        if any(a.search(line) for a in ALLOW):
            continue
        for cat, rx in rules.items():
            m = rx.search(line)
            if m:
                hits.append((cat, p, lineno, m.group(0)))
    return hits


def tracked_files():
    """git 跟踪文件清单；不在 git 仓（如 git archive 解包）返回 None。

    只认「仓根恰好是本目录」：本目录若是别的仓的子目录，`git ls-files` 会
    成功但返回 0 条——那是空集合，不是「没有字节码」。宁可降级成 n.a.
    走工作树扫描，也不要拿 0 条冒充「查过了」。
    """
    try:
        top = subprocess.run(["git", "rev-parse", "--show-toplevel"], cwd=ROOT,
                             capture_output=True)
        if top.returncode != 0:
            return None
        if os.path.realpath(top.stdout.decode("utf-8", "replace").strip()) \
                != os.path.realpath(ROOT):
            return None
        r = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT,
                           capture_output=True)
    except OSError:
        return None
    if r.returncode != 0:
        return None
    files = [p for p in r.stdout.decode("utf-8", "replace").split("\0") if p]
    return files or None


def bytecode_hits(paths):
    """跟踪的字节码文件即命中；无 git 时退回扫工作树（跳过 __pycache__）。"""
    if paths is not None:
        return [p for p in paths if p.lower().endswith(BYTECODE_EXTS)]
    found = []
    for dp, dn, fns in os.walk(ROOT):
        dn[:] = [d for d in dn if d not in SKIP_DIRS]
        found.extend(os.path.join(dp, fn) for fn in fns
                     if fn.lower().endswith(BYTECODE_EXTS))
    return found


def main(argv):
    if "--selftest" in argv:
        return selftest()
    person, err = person_rule()
    if err:
        print("ERROR\t%s" % err, file=sys.stderr)
        return 2
    rules = dict(RULES)
    if person is not None:
        rules["PERSON"] = person

    hits = []
    scanned = 0
    for dp, dn, fns in os.walk(ROOT):
        dn[:] = [d for d in dn if d not in SKIP_DIRS]
        for fn in fns:
            full = os.path.join(dp, fn)
            if fn.endswith(EXTS) and os.path.abspath(full) != SELF:
                scanned += 1
                hits.extend(scan_path(full, rules))
    tracked = tracked_files()
    bc = bytecode_hits(tracked)
    for cat, p, ln, tok in hits:
        print(f"{cat}\t{os.path.relpath(p, ROOT)}:{ln}\t{tok}")
    for p in bc:
        print(f"BYTECODE\t{os.path.relpath(p, ROOT)}\t字节码文件禁止入库/发布")
    # SCANNED 必须在 TOTAL 前一行：TOTAL 0 只有在真扫过文件时才算「干净」，
    # 否则扫 0 个文件也会打 TOTAL 0（消费方 ci_checks.repo_clean 校验本行 > 0）
    # person_rule=off/on：默认不查人名这件事必须出声，恒不命中的规则不能装成干净。
    # tracked=N/n.a.：git 元数据维度（跟踪清单）确实读过，n.a.=不在 git 仓。
    print("SCANNED %d person_rule=%s tracked=%s"
          % (scanned, "on" if person is not None else "off",
             "n.a." if tracked is None else len(tracked)))
    print("TOTAL %d" % (len(hits) + len(bc)))
    return 1 if (hits or bc) else 0


def selftest():
    """阳性/阴性夹具：同一份含人名文件，注入规则必须命中，不注入必须不命中。

    名字用 \\u 转义拼出来，本文件正文里不出现真名/占位名原文。
    """
    name = "\u5f20\u4e09"
    tmpdir = tempfile.mkdtemp(prefix="privacy_selftest_")
    path = os.path.join(tmpdir, "contains_person.txt")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("联系人：%s\n" % name)
    off = scan_path(path, dict(RULES))
    on_rules = dict(RULES)
    on_rules["PERSON"] = re.compile(name)
    on = scan_path(path, on_rules)
    ok = not off
    print("%s selftest person_rule=off hits=%d"
          % ("PASS" if not off else "FAIL", len(off)))
    print("%s selftest person_rule=on hits=%d"
          % ("PASS" if on else "FAIL", len(on)))
    ok = ok and bool(on) and on[0][0] == "PERSON"
    os.environ[PERSON_ENV] = "("
    bad, err = person_rule()
    del os.environ[PERSON_ENV]
    print("%s selftest invalid_regex rc=2 flagged=%s"
          % ("PASS" if (bad is None and err) else "FAIL", bool(err)))
    ok = ok and bad is None and bool(err)
    print("SELFTEST %s" % ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
