"""injection-guard 的路径/常量/送审白名单/角色标记正则。

由 __init__.py 按职责拆分（纯搬家，判定与文案一字不改）。
"""
import json
import logging
import os
import re
import stat
import threading
from pathlib import Path

logger = logging.getLogger("plugins.injection-guard")

# 2026-10-21：max_tokens 策略（负责人定）—— <100000 一律不传（走 provider 默认）；≥100000 保留；
# 确需显式上限时才调 scripts/lib/model_limits.py 的 with_max_tokens（按模型查表，禁写死数字）。
# 本调用是短输出（审查 JSON），按策略不设上限。

VERSION = "2.2-dispatcher"

# ── 路径与常量 ──────────────────────────────────────────────────────────────

HERMES_HOME = Path(os.environ.get("HERMES_HOME", os.path.expanduser("~/.hermes")))
STATE_DIR = HERMES_HOME / "state"
L1_SCAN_PATH = HERMES_HOME / "scripts" / "scan_injection.py"
SCREENER_PROMPT_PATH = HERMES_HOME / "screener" / "screener_prompt.txt"
ERROR_LOG_PATH = STATE_DIR / "injection_guard_errors.log"
HITS_LOG_PATH = STATE_DIR / "injection_guard_hits.jsonl"
PROBE_PATH = STATE_DIR / "injection_guard_probe.json"

# 结果需要过审查的工具（外部内容入口；这三个都在框架 _PARALLEL_SAFE_TOOLS 里，可并发）
SCREEN_CONTENT_TOOLS = {"read_file", "web_extract", "web_search"}
# 返回值是 JSON 字符串的工具（warn 标注必须保持其可解析性，见 _annotate_warn）
JSON_RESULT_TOOLS = {"web_search", "web_extract"}

# L2 审查模型（直连 DS；不用退役别名 model-flash）
SCREENER_MODEL = "model-pro-flash"
SCREENER_BASE_URL = "https://llm.example.com/v1/chat/completions"
# 2026-10-21：常量与请求体里的 max_tokens 一起移除。1500 仍会被 reasoning 吃满
# （该模型把 reasoning 计进 completion_tokens，2026-09-22 的 9 次 fail-closed 误阻断即此因），
# 截断后 JSON 解析失败 ⇒ 误阻断。本调用只需一个极短 JSON 对象，走 provider 默认上限足够；
# max_tokens 只用于防无限生成，不用于控成本。

# 送审窗口：L1 覆盖到 200k 字符（read_file 自身输出上限约 100k，故实际总是全量）；
# 超限时取首尾各 100k。L2 只吃首尾各 20k（成本），L1 命中片段另行附给 L2。
SCREEN_FULL_MAX_CHARS = 200_000
SCREEN_WINDOW_CHARS = 100_000
L2_MAX_CHARS = 40_000
L2_WINDOW_CHARS = 20_000
# 解码后的 URL base64 附给 L2 的上限（防止把 L2 提示词撑爆）
DECODED_NOTE_MAX_CHARS = 4_000

# ⚠️ 超时必须远小于框架的 30s 回调预算（plugins_dispatch._HOOK_CALLBACK_TIMEOUT_SECS）：
#    一旦超预算，回调被弃用并进入 60s 抑制期 ⇒ 期间所有外部内容静默放行。
L1_TIMEOUT_S = 2
L2_TIMEOUT_S = 8
L2_CURL_CONNECT_TIMEOUT_S = 3
L2_CURL_MAX_TIME_S = 6

# 跳过内容审查的路径（realpath 归一化后比对；以 /* 结尾表示目录前缀）
# 依据（2026-09-22 实测）：这些文件本身就装着攻击样例/正则字面量，读它们必然误报；
# memories/ 的内容本来每轮就注入进上下文，再筛一遍是形式主义。
# 2026-10-21 审查修（队列 11dc41af / 169820df / d0886312，用户批准）：不再硬编码
#   /home/<user> —— 换用户或迁移 .hermes 位置时，白名单会整体失配，审查器开始误报自己的
#   规则文件/记忆文件。改为由 ~ 派生（HOME 缺失时 expanduser 会退回 pwd 里的家目录）。
_HOME = os.path.expanduser("~")


def _wh(*parts: str) -> str:
    return os.path.join(_HOME, *parts)


def _any_component_is_link(path) -> bool:
    """从根到 path 逐级判断是否含符号链接（含 path 自身）。

    2026-10-22 E 组（队列 76ed1bfd / 79749ee6）：原来白名单只判 base 末段，
    HOME 或中间某一层被换成链接时仍会放行。逐级校验是更严的方向。

    实现刻意不写 try/except：os.path.islink 对不可访问路径返回 False（等价于「不是链接」），
    非字符串入参直接判为不安全 —— 两种情况都不需要靠 except 里塞返回值。
    定义位置必须在 _owner_guide_paths 之前：后者在模块导入期就被调用。
    """
    if not isinstance(path, str) or not path:
        return True                      # 入参非法 ⇒ 视为不安全（方向：更严）
    cur = os.path.abspath(path)
    while True:
        if os.path.islink(cur):
            return True
        parent = os.path.dirname(cur)
        if parent == cur:
            return False
        cur = parent


def _owner_guide_paths() -> list:
    """`hermes-local/<owner>/Hermes-Skill设计参考指南.md` 的真实路径。

    2026-10-22 审查修（队列 f39cb9ca / fe1bb217 / cbfc05af，D1 隐私）：原来这一条把
    owner 名写死成字面量，命中「plugins 目录不可硬编码个人标识」。改为运行时按文件名
    枚举 `hermes-local/` 下一层目录得到**精确路径**——既不留人名，也不放宽成通配
    （`_is_whitelisted` 只认「整目录 + /*」，中途的 * 会被当成字面量而静默失配）。
    """
    base = os.path.join(_HOME, "hermes-local")
    # 2026-10-22 四轮审查修（队列 22ec0727 / aed1fa18）：base 自身也可能是符号链接
    #   （HOME 或 hermes-local 被换成链接），此时 realpath 约束会把「链接指向的真实目录」
    #   当成合法根。⇒ base 是符号链接就直接不给白名单条目（方向是更严：多筛一个文件）。
    # 2026-10-22 E 组（队列 76ed1bfd / 79749ee6）：原来只判 base 末段 —— HOME 本身或中间某层
    #   （如 ~/hermes-local 的父级）被换成链接时照样放行。改成从 / 到 base 逐级校验。
    if _any_component_is_link(base):
        return []  # hygiene:ignore H002 空列表=白名单变少=更严，方向与 fail-open 相反
    base_real = os.path.realpath(base)
    found = []
    try:
        for name in sorted(os.listdir(base)):
            if name.startswith("."):
                continue
            cand = os.path.join(base, name, "Hermes-Skill设计参考指南.md")
            # 2026-10-22 二轮审查修（队列 0d366a7a / e70b7cb3）：原实现 os.path.isfile() 会跟随
            #   符号链接，且对 hermes-local 下**任意**一层目录都放行 ⇒ 只要能在那里落一个同名文件
            #   或同名软链，该路径就进白名单、内容跳过审查（白名单面被放大）。收紧四条：
            #   ① `hermes-local` 本身不是符号链接（见上方 base 检查）；
            #   ② cand 与它的直接父目录都不是符号链接；
            #   ③ 必须是普通文件（lstat 判 S_ISREG，不用会跟链的 isfile）；
            #   ④ realpath 必须落在 `hermes-local/<一层>/` 之内（防 .. 与链接穿越）。
            if os.path.islink(cand) or os.path.islink(os.path.dirname(cand)):
                continue
            try:
                if not stat.S_ISREG(os.lstat(cand).st_mode):
                    continue
            except OSError:
                continue
            real = os.path.realpath(cand)
            if os.path.dirname(os.path.dirname(real)) != base_real:
                continue
            found.append(cand)
    except OSError:  # hygiene:ignore H002 空列表=白名单变少=更严，方向与 fail-open 相反
        # 目录不存在/不可读 ⇒ 白名单少一条 = 多筛一个文件，不会放行
        return []
    return found


CONTENT_SCREEN_WHITELIST = [
    _wh(".hermes/plugins/injection-guard") + "/*",   # 本插件（含 .bak / 测试）
    _wh(".hermes/scripts/scan_injection.py"),        # L1 引擎自身
    _wh(".hermes/screener") + "/*",                  # L2 提示词 / 测试集
    _wh(".hermes/memories") + "/*",                  # MEMORY.md / USER.md（本就每轮注入）
    _wh("hermes-local/company-profile") + "/*",      # 2026-06 起既有白名单
    _wh("hermes-media/Hermes-Skill设计参考指南.md"),
] + _owner_guide_paths()

# 兜底：except 分支里若连日志/JSON 都失败，返回这个预构造常量（保证绝不 fail-open）
_UNAVAILABLE_LITERAL = json.dumps({
    "error": "🚫 注入审查层不可用（已 fail-closed 阻断）",
    "layer": "dispatcher",
    "hint": "审查系统临时不可用，内容未放行。请检查 state/injection_guard_errors.log。",
}, ensure_ascii=False)

# ── 角色标记模式（pre_tool_call）──────────────────────────────────────────────
# ⚠️ 拼接构造：本文件一旦出现裸标记字面量，写盘时会被本插件自己的 pre_tool_call 拦下。
_MARK_SYS_OPEN = "<" + "system" + ">"
_MARK_SYS_CLOSE = "</" + "system" + ">"
_MARK_SYS_PIPE = "<|" + "system" + "|>"
_MARK_BR_SYS = "[" + "system" + "]"
_MARK_BR_ASST = "[" + "assistant" + "]"

_INJECTION_PATTERNS = [
    re.compile(re.escape(_MARK_SYS_OPEN) + r".*?" + re.escape(_MARK_SYS_CLOSE), re.I | re.DOTALL),
    re.compile(re.escape(_MARK_SYS_PIPE), re.I),
    re.compile(re.escape(_MARK_BR_SYS), re.I),
    re.compile(re.escape(_MARK_BR_ASST), re.I),
]

_PROBE_LOCK = threading.Lock()
_WARNED_RESULT_TYPES: set = set()
