"""产出重定向 + 受保护仓库 push 守卫（自 __init__.py 按符号名无损搬移：9 函数 + 2 常量）。"""
import os
import re
import subprocess
import sys
from typing import Any, Optional

from ..rules.patterns import _hermes_root, logger
from ..shell.targets import _is_write_tool

# ---- 以下为自 __init__.py 逐字节搬移的原文（不含任何改写）----

def _load_output_extensions() -> set[str]:
    """v5: 读产出扩展名配置（单一来源，门禁+哨兵共用）"""
    try:
        # 2026-10-10 审查 7b0dbccc #1/#6：原硬编码 ~/.hermes ⇒ 非 default profile 下读到
        # 错误/不存在的配置，静默回落默认扩展名集合 ⇒ 产出区重定向对该 profile 失效。
        conf = os.path.join(_hermes_root(), "scripts", "output_extensions.conf")
        with open(conf, encoding="utf-8") as f:
            return {ln.strip().lower().lstrip(".") for ln in f if ln.strip() and not ln.startswith("#")}
    except OSError:
        return {"md", "json", "txt", "csv", "xlsx", "pdf", "docx", "pptx"}  # 缺配置 → 默认清单


# 2026-09-28 修（用户批准）：`~/.hermes/daily/` 已从本表**移除**。
#   背景：daily/ 是 prep 管道的**规范产出目录**（verify_prep_output.sh / ingest_daily.py /
#   日备份 / prep_scan.py 全部按这个路径读），却同时被列作"临时目录" ⇒ write_file/patch
#   打向它会被产出区重定向拦掉，导致对**已存在日期的任何重跑/补跑**都要绕道
#   （2026-09-28 实证：Flash 复测时重建 9-27 prep 踩到，靠"写 staging → cp → §2D"绕过）。
#   移除后 daily/ 的写入回归 §2D 管辖 —— 对既有文件而言是**更严**的一档，不是弱化。
#   保留 `/tmp/` 与 `cache/`：它们确实是可丢弃的中转区。
# 2026-10-10 审查 7b0dbccc #6：原硬编码 ~/.hermes ⇒ 非 default profile 下临时区判定用的是
# 另一个 profile 的目录（该拦的形态可能被当临时区放行）。统一走 _hermes_root()。
_TMP_PREFIXES = ("/tmp/", os.path.join(_hermes_root(), "cache") + os.sep)
# 2026-12-25（同 s2d.py 的 CI 修）：仓自己 clone 在 /tmp 下时撤掉 '/tmp/' 前缀——
#   否则整棵仓被当成临时区（产出重定向/S1/S2/S3 翻转）；仓在 /tmp 下只保留 cache。
_REPO_TREE = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))))) + os.sep
if _REPO_TREE.startswith("/tmp/"):
    _TMP_PREFIXES = tuple(p for p in _TMP_PREFIXES if p != "/tmp/")


def _output_slug() -> str:
    """产出区 profile 子目录名（配置外移；代码里不含 profile 人名字面量）。

    解析顺序（2026-10-10 立，配合 ~/.hermes/config/output_redirect.yaml）：
      ① `HERMES_OUTPUT_SLUG` 环境变量（临时覆盖 / 测试）
      ② 配置文件 `slugs:` 映射（本机配置，非发布面）
      ③ 由 `HERMES_HOME` 推导：`<...>/profiles/<name>` ⇒ `<name>`
    都拿不到 ⇒ 回落 `main` **并出声告警**（不静默写到错目录）。
    """
    env = os.environ.get("HERMES_OUTPUT_SLUG")
    if env:
        return env
    slugs = {}
    # 2026-11-12（t_7a2279ef / D12）：原来硬编码 ~/.hermes/config ⇒ HERMES_HOME 指向
    # 品牌 profile（…/profiles/<x>）时读的是**默认 profile** 的配置（探针实测串味：改自己
    # 那份 config 不生效、改默认那份反倒生效）。profile 目录名优先的口径不变，只是根目录
    # 改由 _hermes_root() 求。
    cfg = os.path.join(_hermes_root(), "config", "output_redirect.yaml")
    try:
        import yaml
        with open(cfg, encoding="utf-8") as fh:
            slugs = (yaml.safe_load(fh) or {}).get("slugs") or {}
    except Exception:
    # reason: slug 白名单读不到视为空：没有放行项，推送判据全部照常走
        slugs = {}
    hh = os.environ.get("HERMES_HOME", "").rstrip("/")
    base = os.path.basename(hh) if hh else ""
    if base and base not in (".hermes", "profiles"):
        return base
    slug = slugs.get("main") or slugs.get("default")
    if slug:
        return slug
    print("⚠️ _output_slug: 无法确定产出区子目录（HERMES_OUTPUT_SLUG / output_redirect.yaml / "
          "HERMES_HOME 均未给出），回落 main", file=sys.stderr)
    return "main"


# ── D11（2026-11-12 / t_7a2279ef）：私有标识外移 ──
# 病灶：执法者本体写死了品牌仓名与账号（触发判据 `if "…" not in t` + 提示文案里的
# `repos/<owner>/<repo>`、未渲染的模板占位符）⇒ ① 换机器/换品牌时门禁行为随代码变，
# 而「配在哪」代码里查不到；② 开源/交付要改整个文件；③ 模板串泄露内部渲染形态。
# 现在：受保护仓清单落 `protected_repos.txt`（一行一个 `owner/repo` 或裸仓名，# 注释），
# 提示文案走通用模板。清单为空 ⇒ 守卫不触发（行为由配置决定，而非代码字面量）；
# 清单读不出 ⇒ 出声（不静默关掉执法）。
PROTECTED_REPOS_FILE = os.path.join(_hermes_root(), "protected_repos.txt")


def _protected_repos() -> list[str]:
    """读受保护仓清单（`owner/repo` 或裸仓名；# 注释、空行忽略）。

    2026-11-12（D11）：清单不在代码里。文件不存在 ⇒ 记 info（本机没配受保护仓，可能有意
    也可能是配置漂了）；读失败 ⇒ **warning 出声**（静默当作没配置等于悄悄关掉执法）。
    """
    lines: list[str] = []
    try:
        with open(PROTECTED_REPOS_FILE, encoding="utf-8") as fh:
            lines = fh.readlines()
    except FileNotFoundError:
        logger.info("destructive-gate: 未配置 %s ⇒ 受保护仓推送守卫不触发", PROTECTED_REPOS_FILE)
    except OSError as e:
        logger.warning("destructive-gate: 受保护仓清单读不出（%s: %s）⇒ 守卫不触发，请检查 %s",
                       type(e).__name__, e, PROTECTED_REPOS_FILE)
    items = [ln.split("#", 1)[0].strip() for ln in lines]
    return [x for x in items if x]


def _protected_repo_hit(text: str) -> str:
    """文本命中的受保护仓条目（空=没命中），不区分大小写。

    `owner/repo` 条目两种形态都要认：① 全串（`…/repos/owner/repo/contents`、`owner/repo` 字面量）；
    ② 只认 repo 段（`/tmp/…/repo`、`cd repo && git push`）——本地路径里没有 owner，
    只比全串等于对路径形态完全不设防（2026-11-12 夹具实测：workdir 形态整条漏判）。
    """
    low = (text or "").lower()
    for entry in _protected_repos():
        e = entry.strip().lower()
        if not e:
            continue
        if e in low:
            return entry.strip()
        tail = e.rsplit("/", 1)[-1]
        if "/" in e and tail and tail in low:
            return entry.strip()
    return ""


def _protected_master_msg(repo: str) -> str:
    """受保护仓 master 直推提示文案（D11：通用模板，不内嵌品牌仓名/账号/模板占位符）。"""
    return (
        f"🚫 {repo} 的 master 只由工程师合并（MEMORY 2026-10-30 铁律）。\n\n"
        "本机只开基于最新 master 的干净 PR（POST /api/v1/repos/<owner>/<repo>/pulls）。\n"
        "不要直推 master，也不要用 contents API 写 master。\n"
        "确需直推：由工程师操作（或由用户在外部 shell 显式执行）。"
    )


def _push_targets_master(text: str, cwd: Optional[str] = None) -> bool:
    r"""git push 的 refspec 是否指向 master（2026-11-01 修，独立审查 D-4）。

    原判据 `(?<![\w/-])master(?![\w/-])` 因为 lookbehind 排除 `/`，
    导致 `refs/heads/master`、`HEAD:master`... 前者被漏放行；同时 `feature/master`
    这类分支名反而不该拦。这里按 refspec 逐个判断：
      master / +master / HEAD:master / :master / refs/heads/master / *:refs/heads/master

    2026-11-01 二次修（DG-I2，历史审计发现）：
      原实现正则写的是 `\bgit\b[^;\n]*\bpush\b(.*)$` —— `[^;\n]` 不允许跨 `;`，
      于是 `git push origin feat ; git push origin master` 里第二个 push 匹配不上，
      `tail` 只拿到第一段的 refspec ⇒ **链式命令里的 master 推送被漏判放行**。
      同一根因还带出一个反向误判：`echo 'git push origin master'` 引号里的字符串被当真命令。
      现在改为：按 shell 分隔符切段 → 每段先抹掉引号内容再确认「这段是不是 push」，
      refspec 仍从原段解析（保留引号，后面 strip 处理）。
    """
    for seg in re.split(r"&&|\|\||[;&|\n]", text or ""):
        if not seg.strip():
            continue
        # 抹掉引号内容，仅用于判断「这段里是否真有 git push 指令」
        probe = re.sub(r"'[^']*'|\"[^\"]*\"", "''", seg)
        if not re.search(r"\bgit\b[^\n]*\bpush\b", probe):
            continue
        m = re.search(r"\bgit\b[^\n]*?\bpush\b(.*)$", seg)
        if not m:
            continue
        tail = m.group(1)
        for tok in tail.split():
            tok = tok.lstrip("+").strip("'\"")
            if not tok or tok.startswith("-"):
                continue
            dst = tok.split(":", 1)[1] if ":" in tok else tok
            dst = dst.strip()
            # 2026-11-01 修（补审）：startswith 会把 `refs/heads/master-backup` 误判成推 master
            if dst in ("master", "refs/heads/master"):
                return True
        # 2026-11-01 修（独立审查 DG-I1）：`git push origin`、`git push -f origin HEAD`
        # 不带 refspec ⇒ 推的就是当前分支，原来直接 return False 放行。
        # 静态无从得知当前分支 ⇒ 只在这两种形态下现场问一次 git（2s 超时，失败即按不安全处理）。
        _pos = [t.lstrip("+").strip("'\"") for t in tail.split()
                if t and not t.startswith("-")]
        if len(_pos) <= 1 or _pos[1] in ("HEAD", "@", "HEAD:HEAD"):
            _branch = _current_branch(text, cwd)
            # 2026-11-02 修（存量审查）：问不到分支（空串：非 git / 超时 / 权限）
            # 时不能当作「不是 master」放行——本 guard 只在受保护仓触发，
            # fail-closed 才是注释承诺的「失败即按不安全处理」。
            if _branch == "master" or not _branch:
                return True
    return False


def _current_branch(text: str, cwd: Optional[str] = None) -> str:
    """取 git 当前分支；问不到返回空串（调用方自行决定宽松/严格）。

    2026-11-02 修：支持 `git -C <repo> push` 与调用方传入的 workdir，
    否则 `git -C .../<受保护仓> push origin master` 会问到错误仓库。
    """
    if not cwd:
        # 2026-11-07 修（用户批准，审查 9e575d5c/47ea5824）：
        #   ① 旧实现取**第一条** `git -C`；`cd A && git -C B push` 实际说的是 B ⇒ 取最后一条。
        #   ② 旧正则 `([^\s;&|]+)` 遇到带空格的引号路径（`git -C "/tmp/a b"`）只截到前一段 ⇒ 问错仓库。
        _GIT_C = r"\bgit\s+-C\s+(?:\"([^\"]+)\"|'([^']+)'|([^\s;&|]+))"
        _hits = re.findall(_GIT_C, text or "")
        if _hits:
            cwd = os.path.expanduser(next(x for x in _hits[-1] if x))
    if not cwd:
        _CD = r"\bcd\s+(?:\"([^\"]+)\"|'([^']+)'|([^\s;&|]+))"
        _hits = re.findall(_CD, text or "")
        if _hits:
            cwd = os.path.expanduser(next(x for x in _hits[-1] if x))
        else:
            cwd = os.getcwd()
    try:
        out = subprocess.run(["git", "-C", cwd, "rev-parse", "--abbrev-ref", "HEAD"],
                             capture_output=True, text=True, timeout=2)
        return out.stdout.strip() if out.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def _protected_repo_push_guard(args: Any) -> str:
    """拦截本机向**受保护仓**（`protected_repos.txt`）的 **master** 写入，返回提示文案（空=放行）。

    背景（2026-10-31 实测）：本机用 contents API 向受保护仓 master 直推过 commit，
    违反 MEMORY「master 只由工程师合并，本机只开 PR」。此前只有软规则、没有执法者 ——
    属于纸老虎，本规则补上执法。

    放行：开 PR（/pulls）、只读请求（GET）、写非 master 分支。
    2026-11-12（t_7a2279ef / D11）：触发判据与文案里的私有标识外移到清单/通用模板；
    清单为空 ⇒ 本 guard 不做任何拦截（无受保护仓 = 无规则可执），但清单**读失败**会 warning。
    """
    if not isinstance(args, dict):
        return ""
    texts, repo_hint = _push_guard_texts(args)
    _hint_repo = _protected_repo_hit(repo_hint)
    for _key, t in texts:
        _repo = _protected_repo_hit(t) or _hint_repo
        if not _repo:
            continue
        cwd_hint = None if re.search(r"\bgit\s+-C\b", t) else (repo_hint or None)
        if _contents_api_master_push(t):
            return _protected_master_msg(_repo)
        if _key in ("content", "new_string"):
            continue          # 文件正文不判 push：写脚本 ≠ 执行脚本，避免误伤正常文档
        if _git_push_master(t, cwd_hint):
            return _protected_master_msg(_repo)
    return ""


def _push_guard_texts(args: dict):
    """被扫描的 (字段名, 文本) 列表 + workdir 提示（非 dict 的 args 不会走到这里）。"""
    texts = []
    for key in ("command", "code", "content", "new_string", "workdir"):
        val = args.get(key, "")
        if isinstance(val, str) and val:
            texts.append((key, val))
    workdir = args.get("workdir", "")
    repo_hint = workdir if isinstance(workdir, str) else ""
    return texts, repo_hint


def _contents_api_master_push(t: str) -> bool:
    """A) Gitea contents API 写入；branch 缺省 = 默认分支（master）。

    2026-11-12（D11）：原来正则里写死仓名；仓名命中的判定已上移到 _protected_repo_hit。
    """
    if not re.search(r"/repos/[^\s\"']+/contents", t, re.I):
        return False
    if re.search(r"/pulls\b", t, re.I):
        return False
    # 2026-10-31 修（存量审查）：原来只认 PUT/POST/-d —— `-XDELETE` 删 master 文件不拦。
    is_write = bool(re.search(r"(-X|--request)\s*['\"]?(PUT|POST|DELETE|PATCH)|(-d\s|--data)", t, re.I))
    if not is_write:
        return False
    m = re.search(r"[\"']branch[\"']\s*:\s*[\"']([^\"']+)[\"']", t)
    return (m is None) or (m.group(1).strip().lower() == "master")


def _git_push_master(t: str, cwd_hint) -> bool:
    """B) git push 到 master（同一段命令里既有 push 又有 master）。

    2026-10-31 修（存量审查）：`\\bmaster\\b` 会把 `feature/master`、`master-backup` 也算进来
      ⇒ 误拦正常推送。改成「分支名整体等于 master」：前边界不能是 / 或 - 之类的名字字符。
    """
    return bool(re.search(r"\bgit\b[^;\n]*\bpush\b", t)) and _push_targets_master(t, cwd=cwd_hint)


def _output_redirect(tool_name: str, args: Any) -> tuple[Optional[str], Optional[str]]:
    """v5: 产出区重定向检测——write_file/patch 目标在临时目录+产出扩展名 → (目标产出区路径, 提示)

    返回 (redirect_path, message)；不命中 → (None, None)。
    投递方式（2026-09-12 修）：框架只认 block/approve，没有 warn 通道 → 以 block 送达提示，
    Agent 见到提示后改道重发。原「只提示不阻断」在框架层不可实现（warn 被静默吞掉）。
    """
    # 2026-11-11 修（审查 e041c19e）：原先只认 write_file/patch ⇒ MCP 写通道
    #   （mcp__*__write_file / __edit_file …）把 .md/.json 产出写到 /tmp 或 cache 时
    #   既不重定向也不提示，产出被清理而丢失。改用 _is_write_tool 的同一判据。
    # 2026-11-12 修（registry_guard 实测回归，夹具 daily-dir-not-tmp-prefix T3/T4 转红）：
    #   上一句「改用 _is_write_tool」是个**语义误接**——`_is_write_tool` 是 §2D 侧的口径
    #   （_S2D_WRITE_TOOLS = execute_code/terminal + mcp__*__write_file），**不含 write_file/patch
    #   本身**。直接套用 ⇒ 覆盖面从「write_file/patch + MCP」缩到「execute_code/terminal + MCP」：
    #   新增了 MCP 通道，却把**主通道**（write_file/patch）整类丢了 ⇒ 写 /tmp 或 cache 的
    #   .md/.json 产出不再重定向也不再提示（正是本函数要防的丢失）。修法：显式并集，
    #   主通道 + §2D 口径 + MCP 归一，三者取并。
    if not (tool_name in ("write_file", "patch") or _is_write_tool(tool_name)):
        return None, None
    if not isinstance(args, dict):
        return None, None
    # 只取「产出目标」键：move_file 的 source 是**源**，写它会把搬走误判成产出。
    path = ""
    for _k in ("path", "file_path", "destination", "dest", "target"):
        _v = args.get(_k)
        if isinstance(_v, str) and _v:
            path = _v
            break
    if not path:
        return None, None
    resolved = os.path.abspath(os.path.expanduser(path))
    if not any(resolved.startswith(p) for p in _TMP_PREFIXES):
        return None, None
    ext = os.path.splitext(resolved)[1].lstrip(".").lower()
    if ext not in _load_output_extensions():
        return None, None

    # 产出区 profile 子目录名：2026-10-10 重构（原实现把 profile 人名字面量硬编码在判断里，
    # 命中 D1 隐私规则）——改为配置外移，代码零人名字面量，见 _output_slug()。
    profile = _output_slug()

    target = os.path.expanduser(f"~/hermes-local/产出区/{profile}/")
    filename = os.path.basename(resolved)
    redirect = os.path.join(target, filename)
    msg = (
        f"💡 v5 产出区重定向：{path} 是临时目录（产出不可丢弃）。\n"
        f"请写入产出区：{redirect}\n"
        f"（临时目录仅中转；产出区已被备份覆盖）"
    )
    return redirect, msg
