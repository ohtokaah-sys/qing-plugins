"""Privacy scan: fail the build when the tree carries identifying strings.

Categories
  VENDOR   model provider / model id / version strings
  SECRET   api key shapes and key file names
  PATH     absolute home paths and internal hostnames / ips
  PERSON   personal names and nicknames

Exit 1 when any hit is found. Rules live entirely in this file: edit the lists
to tune, never inline them elsewhere.
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "node_modules"}
SELF = os.path.abspath(__file__)
EXTS = (".py", ".md", ".yaml", ".yml", ".json", ".sh", ".txt", ".toml")

RULES = {
    "VENDOR": re.compile(
        r"\b(deepseek|qwen|dashscope|bailian|volcengine|doubao|zhipu|glm-4|glm-5"
        r"|siliconflow|modelscope|minimax|ideogram|fun-asr)\b", re.I),
    "SECRET": re.compile(
        r"(sk-[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----)"),
    "PATH": re.compile(
        r"(/home/(?!user\b)[a-z][a-z0-9_-]+|/Users/[A-Za-z]+"
        r"|\.internal\.corp|192\.168\.\d+\.\d+|10\.\d+\.\d+\.\d+)"),
    # 人名规则从环境变量注入（PRIVACY_PERSON_RX，形如 "张三|zhangsan"），
    # 公开仓库不内置任何真实姓名或别名。未设置则不做人名检查。
    "PERSON": re.compile(os.environ["PRIVACY_PERSON_RX"]) if os.environ.get("PRIVACY_PERSON_RX") else re.compile(r"(?!x)x"),
}

# 允许保留的占位符（example.com / /home/user / <your-key> 等）
ALLOW = [
    re.compile(r"llm\.example\.com"),
    re.compile(r"/home/user"),
    re.compile(r"example\.com"),
]


def scan_path(p):
    hits = []
    try:
        text = open(p, encoding="utf-8").read()
    except (UnicodeDecodeError, OSError):
        return hits
    for lineno, line in enumerate(text.splitlines(), 1):
        if any(a.search(line) for a in ALLOW):
            continue
        for cat, rx in RULES.items():
            m = rx.search(line)
            if m:
                hits.append((cat, p, lineno, m.group(0)))
    return hits


def main():
    hits = []
    scanned = 0
    for dp, dn, fns in os.walk(ROOT):
        dn[:] = [d for d in dn if d not in SKIP_DIRS]
        for fn in fns:
            full = os.path.join(dp, fn)
            if fn.endswith(EXTS) and os.path.abspath(full) != SELF:
                scanned += 1
                hits.extend(scan_path(full))
    for cat, p, ln, tok in hits:
        print(f"{cat}\t{os.path.relpath(p, ROOT)}:{ln}\t{tok}")
    # SCANNED 必须在 TOTAL 前一行：TOTAL 0 只有在真扫过文件时才算「干净」，
    # 否则扫 0 个文件也会打 TOTAL 0（消费方 ci_checks.repo_clean 校验本行 > 0）
    print(f"SCANNED {scanned}")
    print(f"TOTAL {len(hits)}")
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main())
