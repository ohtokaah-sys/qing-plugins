"""scope.py — 唯一 scope/glob 匹配（T4b4d DN10 硬化；stdlib only）。

语义（跨平台一致、大小写敏感）：
  - 输入非 str / 空白 → False（不抛异常）
  - 路径与 pattern 里的 "\\" 归一为 "/"；前导 "./" 与前导 "/" 去掉；rel 含 ".." 段 → False
  - "**/x"：fnmatchcase(rel, "x") or PurePosixPath(rel).match(pat)
  - 其他：PurePosixPath(rel).match(pat) or fnmatchcase(rel, pat)
  - "x/**" 匹配 "x/a"（含子路径）不匹配 "x"；dotfile 按普通字符匹配；大小写不折叠（fnmatchcase）
"""
import fnmatch
from pathlib import PurePosixPath


def _norm(p):
    if not isinstance(p, str):
        return None
    p = p.strip().replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    if p.startswith("/"):
        p = p.lstrip("/")
    return p or None


def glob_match(rel, pat):
    rel_p, pat_p = _norm(rel), _norm(pat)
    if rel_p is None or pat_p is None:
        return False
    if ".." in rel_p.split("/"):
        return False
    if pat_p.startswith("**/"):
        return fnmatch.fnmatchcase(rel_p, pat_p[3:]) or PurePosixPath(rel_p).match(pat_p)
    return PurePosixPath(rel_p).match(pat_p) or fnmatch.fnmatchcase(rel_p, pat_p)


def in_scope(rel, scope):
    inc = (scope or {}).get("include") or []
    exc = (scope or {}).get("exclude") or []
    if not any(glob_match(rel, p) for p in inc):
        return False
    for e in exc:
        g = e.get("glob") if isinstance(e, dict) else e
        if g and glob_match(rel, g):
            return False
    return True
