"""命令行分词原语（自 __init__.py 无损搬移）。"""
import shlex

def _shlex_tokens(line: str) -> list:
    """按 shell 语义切 token。

    2026-10-21：不能用 shlex.split —— 它**不会**把 `; & | (` 切成独立 token，
    `true; ssh x` 会变成 ['true;', 'ssh', 'x'] ⇒ 段切不开，ssh 又被当成本地命令。
    这里用 shlex.shlex(punctuation_chars=...) 让操作符单独成 token；
    引号内的内容（如 grep 'a|b'）不会被误切；`#` 到行尾丢弃。
    """
    try:
        lx = shlex.shlex(line, posix=True, punctuation_chars=";&|()")
        lx.whitespace_split = True
        lx.commenters = "#"
        return list(lx)
    except (ValueError, TypeError):
        return line.split()

