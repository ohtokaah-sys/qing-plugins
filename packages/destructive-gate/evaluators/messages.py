"""拦截文案拼装 + 批处理辅助（蓝图 S17 / 台账 S17 先行迁出）。

本片（台账 S17 = scan）只需 _build_block_message / _batch_is_readonly；
按蓝图先落到最终归属模块，避免 scan.py 反向依赖 __init__.py。
逐字节搬移，未改一字；S17-messages 全量片并入剩余文案函数。
"""
import os
import re
from pathlib import Path
from typing import Any, Optional

from ..rules.patterns import _FS_CHECK_OFF
from ..state.backup import _extract_target_path

def _build_block_message(p: dict, match: re.Match, args: Any, now_str: str,
                         xcopy_info: Optional[dict] = None) -> str:
    """渲染拦截提示。

    #2 修复（CI 3.3-A 实测，2026-09-15）：旧代码把 `{path}` 取自 `args['path']` —— 但
    **terminal 类规则（RM-001 / SQL-* / IDX-* / MV-001 / TRUNC-001）的 args 只有 `command`**，
    没有 `path` ⇒ 提示渲染成 `cp <?> <?>.bak.…`，用户拿不到可执行的补救指引（实测：`rm -r`
    被拦时输出 `? 无最近备份。先执行：cp <?> <?>.bak.20260915_2013`）。
    正解：**优先用该规则自己的捕获组提取**（与上面的 FS 检查同一套 `_extract_target_path`），
    再退回 `args['path']`（write_file 类规则）。
    """
    guide = p['guide']
    guide = guide.replace('{date}', now_str)
    extracted = _extract_target_path(p, match, args) if p.get('extract_path') is not None else None
    if extracted:
        pval = extracted
    elif isinstance(args, dict) and args.get('path'):
        pval = str(args['path'])
    else:
        pval = '<?>'
    guide = guide.replace('{path}', pval)
    if _FS_CHECK_OFF:
        guide = guide.replace('{filename}', '<unknown>')
    else:
        guide = guide.replace('{filename}', Path(pval).name if pval != '<?>' else '?')
    # v15（2026-11-22 / t_d2936be5）：把「跨盘副本」判定的结果单独讲清楚——
    #   校验不一致（错） / 判不了 / 没找到（缺）三种文案必须分开，不许合并。
    if xcopy_info:
        st = xcopy_info.get('status')
        detail = str(xcopy_info.get('detail', ''))[:600]
        if st in ('mismatch', 'unknown'):
            # 首行是 patterns.yaml 模板里的「无最近备份」——本判据下这句话会自相矛盾
            # （下文明明找到了副本，只是不合格）。只改渲染后的措辞，不动规则表本体。
            guide = guide.replace('无最近备份', '没有合格的近期备份或跨盘副本（下文给校验结果）', 1)
        if st == 'mismatch':
            guide += ("\n\n⚠️ 跨盘副本**校验不通过**（这不是「没有备份」，是这份副本不能当备份用）：\n  "
                      + detail
                      + "\n  ⇒ 放行要求：文件 sha256 逐字节一致；目录条目数与总字节数一致。"
                        "请重新完整复制（cp -a / rsync -a）后再删。")
        elif st == 'unknown':
            guide += ("\n\n⚠️ 跨盘副本**无法判定**（既不是「没有」，也不是「不一致」）：\n  " + detail
                      + "\n  ⇒ 请手工确认副本后重试，或先把副本落到可读位置。")
        elif st == 'missing':
            guide += ("\n\n（已按跨盘副本判据搜索过：文件比 sha256、目录比条目数+字节数）\n  " + detail)
    return f"🚫 破坏性操作门禁 · {p['desc']}\n\n{guide}"


# —— BATCH-* 只读豁免（2026-12-03 修 [14]-3）——
# 只回答一个问题：这条命令 + 它调用的脚本，有没有**任何写入特征**？
# 没有，且能证明「全是只读动作」⇒ 豁免 checkpoint；否则一律照旧要求（fail-closed）。
_BATCH_WRITE_MARKERS = (
    "rm ", "mv ", "cp ", "install ", "tee ", "dd if=", "dd of=", "truncate",
    "chmod ", "chown ", "mkdir ", "touch ", "ln -", "sed -i", "perl -pi",
    "git add", "git commit", "git push", "git reset", "git checkout", "git clean",
    "os.remove", "os.unlink", "os.rename", "shutil.rmtree", "write_text", "write_bytes",
    ".write(", "systemctl ", "pkill ", "kill -", "apt-get", "apt ", "pip install",
    "npm i", "curl -o", "curl -O", "wget -O", "chattr", "mount ", "umount ",
)
# open() 只读写法很常见（with open(p, encoding=...) as fh），不能一刀切当写特征。
# 只认显式写模式：open(..., 'w'/'a'/'wb'/'ab'/'w+'/'a+')。
_BATCH_OPEN_WRITE_RE = re.compile(r"open\s*\([^)]*?,\s*['\"](?:w|a|wb|ab|w\+|a\+)")
_BATCH_READONLY_HEADS = (
    "grep", "rg", "sed", "awk", "ls", "stat", "wc", "head", "tail", "cat", "file",
    "find", "readlink", "sha256sum", "md5sum", "diff", "jq", "echo", "printf", "date",
    "du", "df", "ps", "sort", "uniq", "cut", "tr", "atq", "at -c", "tree", "column",
    "cd", "true", "wc ", "sqlite3",
)
_BATCH_SQL_WRITE_RE = re.compile(
    r"\b(insert|update|delete|drop|alter|create|attach|detach|vacuum|replace|reindex)\b",
    re.I)
_BATCH_REDIR_RE = re.compile(r"(?<![0-9&=\-])>(?![&=])|>>")
# 2026-12-24（P2 #4/#16）：标记词按「词边界+空白」匹配（原裸子串："confirm " 里含 "rm " → 只读误判写）。
_BATCH_WRITE_RES = tuple(
    (re.compile(r"(?<![\w.-])" + re.escape(mk.strip()) + r"(?=\s|$)"), mk) if mk.endswith(" ")
    else (re.compile(re.escape(mk)), mk) for mk in _BATCH_WRITE_MARKERS)
_QUOTED_LIT_RE = re.compile(r"'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"")


def _split_segs_quoted(text: str) -> list[str]:
    """按命令分隔符切段，但引号内的 `| ; &` 不算分隔（P2 #6：原 re.split 把 grep -E "a|b" 切碎）。"""
    out, buf, q, i, n = [], [], None, 0, len(text)
    while i < n:
        ch = text[i]
        if q:
            buf.append(ch)
            if ch == "\\" and q == '"' and i + 1 < n:
                buf.append(text[i + 1]); i += 2; continue
            if ch == q:
                q = None
            i += 1; continue
        if ch in "'\"":
            q = ch; buf.append(ch); i += 1; continue
        if text.startswith(("&&", "||"), i):
            out.append("".join(buf)); buf = []; i += 2; continue
        if ch in ";|\n":
            out.append("".join(buf)); buf = []; i += 1; continue
        buf.append(ch); i += 1
    out.append("".join(buf))
    return [s.strip() for s in out if s.strip()]


def _batch_has_write_marker(text: str, *, is_body: bool = False) -> bool:
    if not text:
        return False
    flat = " " + text.replace("\n", " ; ") + " "
    # 重定向只在命令行层面算写特征；脚本体里的 > 多为比较/箭头（-> / =>），
    # 脚本的落盘一律走 open()/write()，由下面的标记负责。
    if not is_body and _BATCH_REDIR_RE.search(flat):
        return True
    if _BATCH_OPEN_WRITE_RE.search(flat):
        return True
    for rx, mk in _BATCH_WRITE_RES:
        if rx.search(flat):
            return True
    if "sqlite3" in flat and _BATCH_SQL_WRITE_RE.search(_QUOTED_LIT_RE.sub("''", flat)):
        return True
    return False


def _resolve_rel_body(cmd: str, rel: str):
    """相对路径脚本的正文解析：只认同一条命令里的 `cd <dir> &&`，不猜 cwd。

    实测（2026-12-03 重启后）：`cd ~/.hermes && python3 scripts/gate_report.py` 仍被误拦——
    网关进程的 cwd 不是用户 shell 的 cwd，_script_body_text 按相对路径读不到正文，
    于是"拿不到证据"照旧拦。这里补一条确定性解析：cd 的目标 + 相对路径。
    绝对路径却没读到正文 ⇒ 返回 None（读不到就是读不到，不豁免）。
    """
    if os.path.isabs(rel):
        return None
    m = re.match(r"^\s*cd\s+((?:\"[^\"]+\"|'[^']+'|\S+))\s*&&\s*", cmd)
    if not m:
        return None
    cand = os.path.join(os.path.expanduser(m.group(1).strip("'\"")), rel)
    try:
        if not os.path.isfile(cand):
            return None
        with open(cand, encoding="utf-8", errors="replace") as fh:
            return fh.read(2_000_000)
    except OSError:
        return None


def _batch_is_readonly(cmd: str, body: str | None = None) -> bool:
    """True = 有正面证据证明这条命令/脚本是只读的（可免 checkpoint）。

    证据两条任一即可，前提是命令与正文都没有写入特征：
      ① 每个命令段都以只读程序开头（grep/ls/cat/sqlite3 SELECT…/git log…/cd…）；
      ② 只调用了一个 .py/.sh，且读到了它的正文、正文里没有任何写入特征。
    拿不到正文、或命令里有任何一条不确定的写特征 ⇒ False（照旧要求 checkpoint）。
    """
    text = (cmd or "").strip()
    if not text:
        return False
    if _batch_has_write_marker(text):
        return False
    if body is not None and _batch_has_write_marker(body, is_body=True):
        return False

    segs = _split_segs_quoted(text)
    if _batch_all_readonly_segs(segs):
        return True

    m = re.match(
        r"^(?:cd\s+(?:\"[^\"]+\"|'[^']+'|\S+)\s*&&\s*)?(?:python3?|bash|sh)\s+([^\s|;&<>=\"']*\.(?:py|sh))(?![\w.-])(?:\s|$)",
        text)
    if m:
        return _batch_script_readonly(text, m.group(1), body)
    return False


def _batch_all_readonly_segs(segs: list) -> bool:
    """每个命令段都以只读程序开头（去 sudo/env/timeout/nice 前缀后判定）。"""
    if not segs:
        return False
    for seg in segs:
        s = re.sub(r"^(?:sudo|command|env|timeout\s+\S+|nice(?:\s+-\S+)?)\s+", "", seg).strip()
        if not (s.startswith(_BATCH_READONLY_HEADS)
                or s.startswith(("git log", "git diff", "git show", "git status"))):
            return False
    return True


def _batch_script_readonly(text: str, rel: str, body: str | None) -> bool:
    """② 只调用了一个 .py/.sh → 拿到正文且正文无任何写入特征才算只读。"""
    b = body
    if b is None or not b.strip():
        # 空串也是"没拿到证据"：网关按相对路径解析失败时给的就是空串（实测 2026-12-03）。
        b = _resolve_rel_body(text, rel)
    if b is not None and b.strip() and not _batch_has_write_marker(b, is_body=True):
        return True
    return False
