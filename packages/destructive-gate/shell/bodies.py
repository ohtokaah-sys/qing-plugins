"""脚本体取证（自 __init__.py 按符号名无损搬移：8 函数 + 8 常量）。"""
import os
import re
from typing import Any

from ..rules.patterns import logger
from ..shell.targets import (
    _WRITE_LASTARG_RE,
    _WRITE_TARGET_RES,
    _all_path_tokens,
    _final_operand_if_path,
)
from ..shell.tokens import _strip_comment_lines

# ---- 以下为自 __init__.py 逐字节搬移的原文（不含任何改写）----

_SCRIPT_CALL_RE = re.compile(
    r"(?:^|[\s;|&(])(?:bash|sh|zsh|dash|python3?(?:\.\d+)?|source)\s+"
    r"([\"']?)([^\s'\"|;&()<>]+\.[A-Za-z0-9]+)\1"
)


_SCRIPT_BODY_EXTS = (".sh", ".bash", ".py", ".zsh")


_SCRIPT_BODY_MAX_BYTES = 262144


_SCRIPT_BODY_MAX_FILES = 5


# 2026-10-21：脚本体「命令模式」扫描的规则白名单。
# 缺口（审查发现 key=6534a0b4d50c870d / 1a0d0ba2cf217fb9）：
#   门禁只对**命令文本**跑 patterns ⇒ `bash saved.sh` 里写 设备格式化命令 /dev/sda 完全不匹配，
#   等于给不可逆操作留了一扇「存盘再执行」的侧门。
# 现有 `_script_body_write_targets` 只提取**写目标**，不匹配命令模式，所以堵不住这一类。
# 范围刻意收窄到「设备级不可逆 + 外联」：DEV-001/002/003 + ENC-001 + NET-001/002/005。
#   2026-11-07 加 NET（用户批准，审查 ffa08744）：`bash script.sh` 里藏 `ssh evil` 时，
#   命令文本本身没有外联目标 ⇒ 旧白名单不扫正文，NET 判据整段失效。
#   加 NET 不会误伤合法运维：NET 规则本身按 net_allow_hosts.txt 白名单放行。
#   仍不扩大到 RM-001/MV-001：日常运维脚本正文里本来就有 rm -r / mv，全量扫会变成噪音源。
_BODY_SCAN_RULE_IDS = frozenset({"DEV-001", "DEV-002", "DEV-003", "ENC-001",
                                 "NET-001", "NET-002", "NET-005"})


_WRITE_SKIP_PREFIXES = ("/dev/", "/proc/", "/sys/")


_WRITE_SKIP_EXACT = {"-", "&1", "&2"}


# v7（2026-10-08）：治 s2d-execute-code-indirect-write —— 变量间接写目标原先提取不到。
# 只做**单层、字面量**赋值消解（`NAME = "/abs/path"`），不做数据流分析：
# 假阴性有界（多层赋值/拼接/环境变量仍抓不到），假阳性由「消解后再走原有写操作判定」限住
# —— 变量被用于**读取**时不会命中写形态（「读生产路径 + 写 /tmp」的形态不会误判）。
_ASSIGN_LITERAL_PATH = re.compile(
    r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:"
    r"(['\"])((?:/|~/|\./|\.\./)[^'\"\n]*)\2"       # 形态①：带引号的字面量
    r"|((?:/|~/|\./|\.\./)[^\s'\"\n;|&()<>]*)"      # 形态②：裸路径（到空白/元字符为止）
    r")",
    re.MULTILINE,
)


def _scan_write_targets(text: str) -> list[str]:
    """对**已含字面量**的文本跑写目标提取（原匹配逻辑，未做后缀过滤）。"""
    found: list[str] = []
    for rx in _WRITE_TARGET_RES:
        for m in rx.finditer(text):
            tok = (m.group(2) or "").strip()
            if tok:
                found.append(tok)
    for m in _WRITE_LASTARG_RE.finditer(text):
        head = m.group(1)
        if re.match(r"\s*sed\b", m.group(0)) and not re.search(r"(?:^|\s)-i", head):
            continue  # sed 无 -i = 只读，不视为写入
        # 2026-10-10 审查 bef4c5b3 修：rm/mv 的**全部**操作数都要校验——原只取最后一个 ⇒
        #   `rm /a /b` 只查 /b、/a 可绕过 §2D（fail-open）。cp/install 的首个操作数是**只读源**、
        #   sed 的前段是**脚本**，把它们当写入目标会误拦正常作业 ⇒ 这两类维持「只取最后一个」。
        cmdm = re.match(r"\s*(\w+)", m.group(0))
        cmd = cmdm.group(1) if cmdm else ""
        toks = _all_path_tokens(head) if cmd in ("rm", "mv") else []
        if not toks:
            tk = _final_operand_if_path(head)
            toks = [tk] if tk else []
        for tok in toks:
            if tok:
                found.append(tok)
    return found


def _indirect_write_targets(text: str) -> list[str]:
    """单层「变量 ← 字面量路径」消解后再扫描，补回原先漏掉的写目标。"""
    subs: dict[str, str] = {}
    for m in _ASSIGN_LITERAL_PATH.finditer(text):
        # 2026-10-12 修：正则新增「裸路径赋值」形态 ⇒ 带引号取 group(3)，裸路径取 group(4)。
        # 起因：裸赋值 `P=/x` 不消解 ⇒ `cp src "$P"/` 整个**免检**（漏报，fail-open）。
        subs.setdefault(m.group(1), m.group(3) or m.group(4))
    if not subs:
        return []
    resolved = text
    for name, path in subs.items():
        # ① 先消解「被引号包裹的变量引用」——**连同引号一起**替换（`$` 可有可无，
        #    脚本里 `"$VAR"` 与 `"VAR"` 两种写法都存在）。
        #    2026-10-12 修（s2d-tail-slash-root 假拦）：原先只把内层 `$VAR` 替换成 `"/abs/path"`，
        #    外层引号仍在 ⇒ `"$VAR"/`（cp 到目录的最常见写法）变成 `""/abs/path""/`。
        #    最小复现：`P="/x"; cp -n src "$P"/` → 旧版写入目标 `/`（根目录，永久硬拦）。
        resolved = re.sub(
            r'(["\'])\$?' + re.escape(name) + r'\1',
            lambda m, _p=path: m.group(1) + _p + m.group(1),
            resolved,
        )
        # ② 再消解裸引用：原判据的写形态都要求**带引号的字面量**
        #（open('p','w') / shutil.copy2(x,'dst')），裸路径替换会匹配不上。
        resolved = re.sub(r"\b" + re.escape(name) + r"\b", '"' + path + '"', resolved)
    return _scan_write_targets(resolved)


def _script_body_write_targets(text: str) -> list[str]:
    """扫描命令中**被调用的本地脚本正文**里的写目标（2026-10-12 修 fail-open）。

    缺口：门禁原先只扫「命令文本」，`bash fix.sh` 里的写操作完全不可见 ⇒
    任何写入都能靠「把命令塞进脚本再调用」绕过 §2D（实测：本轮修复过程正是如此搬运了文件）。
    修法：认出 `bash|sh|zsh|dash|python3|source + 脚本路径` 的形态，读取脚本体
    （深度 1、最多 5 个、各 ≤256KiB）再跑一次**纯字面量**扫描。
    边界（有意为之，宁可漏扫也不猜）：只认绝对/`~`/`./` 路径；超限或读不到 → 跳过、不阻断。
    """
    out: list[str] = []
    seen: set[str] = set()
    for m in _SCRIPT_CALL_RE.finditer(text):
        tok = m.group(2)
        if not tok.endswith(_SCRIPT_BODY_EXTS):
            continue
        if not (tok.startswith("/") or tok.startswith("~")
                or tok.startswith("./") or tok.startswith("../")):
            continue
        try:
            p = os.path.abspath(os.path.expanduser(tok))
        except (OSError, ValueError):
            continue
        if p in seen:
            continue
        seen.add(p)
        if len(seen) > _SCRIPT_BODY_MAX_FILES:
            break
        try:
            if not os.path.isfile(p) or os.path.getsize(p) > _SCRIPT_BODY_MAX_BYTES:
                continue
            with open(p, "r", encoding="utf-8", errors="replace") as fh:
                body = fh.read()
        except OSError:
            continue
        out.extend(_scan_write_targets(body))
    return out


def _script_body_text(text: str) -> str:
    """2026-10-21：读「被调用脚本的正文」，供**命令模式**二次匹配。

    补的缺口（审查 key=6534a0b4d50c870d / 1a0d0ba2cf217fb9）：
      门禁对命令文本跑 patterns，但 `bash saved.sh` 里写 `设备格式化命令 /dev/sda1` 时，
      命令文本只有一句 bash ⇒ 既不命中 DEV-001，又因为不是「写目标」被
      `_script_body_write_targets` 忽略 ⇒ 不可逆操作可经「存盘再执行」绕过。
    边界与 `_script_body_write_targets` 完全一致（深度 1 / ≤5 个 / ≤256KiB /
    只认绝对或 ~ ./ ../ 路径），差别只是返回正文而不是写目标。
    先剥整行注释：脚本里 `# 设备格式化命令 /dev/sda` 这种说明不该触发门禁。
    """
    chunks: list[str] = []
    seen: set[str] = set()
    for m in _SCRIPT_CALL_RE.finditer(text):
        tok = m.group(2)
        if not tok.endswith(_SCRIPT_BODY_EXTS):
            continue
        if not (tok.startswith("/") or tok.startswith("~")
                or tok.startswith("./") or tok.startswith("../")):
            continue
        try:
            p = os.path.abspath(os.path.expanduser(tok))
        except (OSError, ValueError):
            continue
        if p in seen:
            continue
        seen.add(p)
        if len(seen) > _SCRIPT_BODY_MAX_FILES:
            break
        try:
            if not os.path.isfile(p) or os.path.getsize(p) > _SCRIPT_BODY_MAX_BYTES:
                continue
            with open(p, "r", encoding="utf-8", errors="replace") as fh:
                body = fh.read()
        except OSError:
            continue
        chunks.append(_strip_comment_lines(body))
    return "\n".join(chunks)


def _script_body_sources(text: str) -> list:
    """2026-10-22：返回 [(脚本绝对路径, 去注释后的正文)]。

    与 _script_body_text / _script_body_write_targets 同一套边界（深度 1 / ≤5 个 /
    ≤256KiB / 只认绝对或 ~ ./ ../ 路径），只是额外把**来源路径**带出来 ——
    拦截文案要说清「命中的是哪个脚本的第几行」，否则用户无法判断是自己写错了，
    还是夹具/测试里的字面量被静态扫描命中（2026-10-22 整夜误拦就是这么来的）。
    """
    out = []
    seen: set = set()
    for m in _SCRIPT_CALL_RE.finditer(text):
        tok = m.group(2)
        if not tok.endswith(_SCRIPT_BODY_EXTS):
            continue
        if not (tok.startswith("/") or tok.startswith("~")
                or tok.startswith("./") or tok.startswith("../")):
            continue
        try:
            p = os.path.abspath(os.path.expanduser(tok))
        except (OSError, ValueError):
            continue
        if p in seen:
            continue
        seen.add(p)
        if len(seen) > _SCRIPT_BODY_MAX_FILES:
            break
        try:
            if not os.path.isfile(p) or os.path.getsize(p) > _SCRIPT_BODY_MAX_BYTES:
                continue
            with open(p, "r", encoding="utf-8", errors="replace") as fh:
                body = fh.read()
        except OSError:
            continue
        out.append((p, _strip_comment_lines(body)))
    return out


def _locate_in_script_bodies(text: str, needle: str):
    """在「被调用脚本正文」里找 needle，返回 (脚本路径, 行号) 或 None。

    用于把「命令行里没有、但脚本正文里有」这类命中说清楚（区分真实写入与静态扫描命中）。
    needle 一般传目标路径或它的 basename：脚本里常写 `~/...` 而非展开后的绝对路径。
    """
    if not needle:
        return None
    for path, body in _script_body_sources(text):
        for i, line in enumerate(body.splitlines(), 1):
            if needle not in line:
                continue
            # DB-2247（2026-11-28）：只有该行**确实是写操作**（重定向/cp/mv/tee/sed -i/open(w) 等）
            # 才算命中；只读命令或夹具里的路径字面量不再被当成写目标。
            try:
                _tg = _scan_write_targets(line)
            except Exception as e:
            # reason: 沿用 2026-11-28 tri10 审查结论：写目标提取失败不再静默 []，改记 unknown 让判据变严
                # 2026-11-28 审查（tri10）：原为静默 [] —— 提取失败等于「这行没有写目标」，
                # 会让带写操作的脚本行漏拦且无日志。保持语义不变，但必须出声（另案 ALT-20261128-08 再判是否改 fail-closed）。
                # 注意：不打印 line 内容本身（那是被审脚本正文，进日志等于外泄 + 可被换行注入），只记长度与位置。
                logger.warning("_locate_in_script_bodies: 写目标提取失败，按无写目标处理 src=%s line_no=%d len=%d: %s: %s",
                               path, i, len(line), type(e).__name__, e)
                _tg = []
            if any(os.path.basename(x).strip('"\'') == needle or x.endswith(needle) for x in _tg):
                return path, i
    return None


def _extract_write_targets(args: Any) -> list[str]:
    """v6: 从 execute_code(code) / terminal(command) 中提取「写入目标」绝对路径。

    只提取写操作（open w/a/x、write_text、shutil 目标、重定向、sed -i、tee、truncate、dd、rm/mv/cp 尾参）。
    相对路径跳过（歧义大）；/dev、/proc、/sys 跳过。
    """
    if not isinstance(args, dict):
        return []
    chunks = _write_text_chunks(args)
    explicit = _write_explicit_paths(args)
    text = _strip_comment_lines("\n".join(chunks))
    if not text:
        return [p for p in explicit if os.path.exists(p)]

    # v7：字面量扫描 + 变量消解（判据集中在一处，避免两处实现漂移）
    # 2026-11-11 修（审查 2f21f709）：explicit 原先只在 `if not text:` 分支返回，
    #   args 同时含 code/command 与显式路径时，显式路径**不参与** §2D 检查（fail-open）。
    #   并入 found 统一过滤（explicit 已是 abspath，绝对路径断言可直接通过）。
    found: list[str] = (explicit
                        + _scan_write_targets(text)
                        + _indirect_write_targets(text)
                        + _script_body_write_targets(text))

    out: list[str] = []
    for tok in found:
        p = _normalize_write_target(tok)
        if p is None:
            continue
        if p not in out:
            out.append(p)
    return out


def _write_text_chunks(args: dict) -> list:
    """code / command 两类文本块（文件类工具没有这两键，走 explicit 通道）。"""
    chunks = []
    for key in ("code", "command"):
        val = args.get(key)
        if isinstance(val, str) and val:
            chunks.append(val)
    return chunks


def _write_explicit_paths(args: dict) -> list:
    """文件类工具的显式路径键（B1：这些 args 原先一个写目标都提取不到 ⇒ §2D 对 MCP 写通道失效）。"""
    # 2026-11-01 修（B1）：文件类工具不走 code/command，路径直接在 args 键里
    # （mcp__*__move_file 用 source/destination，write_file/adapter 用 path/file_path/target），
    # 原来这些 args 一个写目标都提取不到 ⇒ §2D 对 MCP 写通道完全失效。
    explicit = []
    for key in ("path", "file_path", "target", "source", "destination", "dest"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            explicit.append(os.path.abspath(os.path.expanduser(val.strip())))
    return explicit


def _normalize_write_target(tok: str):
    """单个候选 token → 绝对路径；不是合法写目标则 None（相对路径/跳过前缀/根/噪声）。"""
    tok = tok.strip("'\"")
    if not tok or tok in _WRITE_SKIP_EXACT or tok.startswith("-"):
        return None
    # P2 #13（2026-12-24）：./ 与 ../ 先被 abspath 按网关进程 cwd 展开＝歧义路径，判错对象；一并跳过。
    if not (tok.startswith("/") or tok.startswith("~")):
        return None  # 相对路径：歧义太大，不判（文档已声明局限）
    try:
        p = os.path.abspath(os.path.expanduser(tok))
    except (OSError, ValueError):
        return None
    if p == "/":
        # 2026-10-12 修（与 _indirect_write_targets 同族）：**文件系统根**不可能是合法写目标，
        # 出现即为分词/消解噪声（典型：`"$VAR"/` 被拆出孤立 `/`）。若不剔除，该命令会被要求
        # 给 `/` 做 §2D 准备——而根目录永远不可能有台账记录 ⇒ 命令被**永久硬拦**（实测复现）。
        # 安全性：本函数仅喂 §2D 校验；根目录删除等不可逆操作由 patterns 硬拦截独立把关，
        # 不依赖此处，故剔除 `/` 不放宽危险操作。
        return None
    if p.startswith(_WRITE_SKIP_PREFIXES):
        return None
    return p


def _extract_v4a_files(args: Any) -> list:
    """V4A patch 模式：提取全部 '*** Update File: <path>' 行

    2026-10-10 审查 bef4c5b3 修：原用 `\\S+` ⇒ **含空格的路径**只取到第一段（提取不全 ⇒ 该文件的
    §2D 校验被绕过，fail-open）。改为「冒号后整行」再 strip 空白与成对引号；去重保序。
    """
    if not (isinstance(args, dict) and args.get('mode') == 'patch'):
        return []
    patch_text = args.get('patch', '')
    out = []
    for raw in re.findall(r'^[ \t]*\*\*\*[ \t]+Update File:[ \t]*([^\n\r]+)', patch_text, re.MULTILINE):
        p = raw.strip().strip('"').strip("'").strip()
        if p and p not in out:
            out.append(p)
    return out
