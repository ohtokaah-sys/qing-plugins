# 自 __init__.py 源 L386-773 段逐字节搬移（S2：NAS 只读判据 + VPN 自动连接 + §14 凭据扫描 + 子Agent落盘辅助）。
# 可变全局（VPN 连接状态 _vpn_connected/_vpn_we_connected/_vpn_disconnect_timer/_vpn_last_fail_time）
# 只归属本模块，根 __init__ 通过模块 __getattr__ 动态读取，禁止 from 固化绑定。
import atexit
import logging
import os
import re
import shlex
import subprocess as _sp
import threading
import time as _time

try:
    import yaml  # optional: 零第三方依赖环境下由各调用点降级（patterns 走 fail-closed）
except ImportError:  # pragma: no cover - 干净环境分支
    yaml = None  # 下面用 shim 顶替


class _YamlAbsent:
    """无 PyYAML 时的替身：解析一律返回空 dict，并留一条降级痕迹（偏严：附加规则缺失）。

    A-新-1 要求「降级必须出声」：这里不抛、不静默成功，而是落 degraded 记录后返回空规则。
    """

    _logged = False

    @staticmethod
    def safe_load(*_a, **_k):
        if not _YamlAbsent._logged:
            _YamlAbsent._logged = True
            try:
                from .._degraded import degraded
                degraded("l0.yaml_absent", "PyYAML 不可用：附加规则按空处理（内置判据仍在）")
            except Exception:
                # reason: 留痕模块不可用时只放弃留痕，不改变按「无 PyYAML→空规则」的判定
                pass
        return {}


if yaml is None:
    yaml = _YamlAbsent()

from .rules import (
    _NAS,
    _NAS_RE,
    _NAS_WRITE_SIGNAL_RE,
    _strip_non_nas_redirects,
    _CMD_PREFIXES,
)

logger = logging.getLogger(__name__)

_PY_NAS_WRITE_RES = (
    re.compile(r'open\(\s*[^)]*?[\'\"][^\'\"]*' + _NAS_RE + r'[^\'\"]*[\'\"]\s*,\s*'
               r'(?:mode\s*=\s*)?[\'\"][wax]'),
    re.compile(r'Path\(\s*[\'\"][^\'\"]*' + _NAS_RE + r'[^\'\"]*[\'\"]\s*\)\s*\.\s*'
               r'(?:write_text|write_bytes|mkdir|touch|unlink|rename|replace)'),
    re.compile(r'os\.(?:remove|unlink|makedirs|mkdir|rename|replace|removedirs|rmdir)\(\s*'
               r'[\'\"][^\'\"]*' + _NAS_RE + r''),
    re.compile(r'shutil\.(?:rmtree|move)\(\s*[\'\"][^\'\"]*' + _NAS_RE + r''),
    re.compile(r'shutil\.copy\w*\([^)]*,\s*[\'\"][^\'\"]*' + _NAS_RE + r''),
)


def _squash_identifiers(text) -> str:
    """去掉引号/分隔符/空白并小写——让 "notebook-" + "channel-allow" 这类拼接现形。"""
    return re.sub(r'[^0-9a-z]', '', (text or "").lower())


_TARGET_DIR_SHORT_RE = re.compile(r"-[A-Za-z]+t[A-Za-z]*$")


def _split_target_dir(args):
    """抽出 `-t DIR` / `-tDIR` / `--target-directory[=]DIR` 里的目的地目录。

    DB-2050（2026-11-18）：cp/install/ln 的 `-t` 是**带参**选项；原实现按
    「不以 - 开头」筛操作数，把 `-t` 丢掉、把它的值留成 operands[0]，方向判反。
    ⚠️ rsync 的 `-t` 是 preserve-times（无参）——**不能**套本函数。
    返回 (dirs, 其余参数)；解析不出时 dirs 为空，调用方回落到原判据。
    """
    dirs, rest = [], []
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-t", "--target-directory"):
            if i + 1 < len(args):
                dirs.append(args[i + 1])
            i += 2
            continue
        if a.startswith("--target-directory="):
            dirs.append(a.split("=", 1)[1])
            i += 1
            continue
        if a.startswith("-t") and len(a) > 2:            # 贴合写法：-tNAS_ROOT/dest
            dirs.append(a[2:])
            i += 1
            continue
        if len(a) > 2 and _TARGET_DIR_SHORT_RE.match(a):  # 组合短选项：-vt DIR（t 在末位取参）
            if i + 1 < len(args):
                dirs.append(args[i + 1])
            i += 2
            continue
        rest.append(a)
        i += 1
    return dirs, rest


def _nas_read_only_source(seg) -> bool:
    """cp/rsync/install/dd/tar/ln 的「NAS 仅作源 / 只在本地建链接」形态 ⇒ 读，不是写。

    2026-10-21 审查修配套：§2 是 SSD-Only（禁写 NAS），**从 NAS 拷回 SSD 是恢复通道**，
    不能因为出现 NAS_ROOT 就一律拦。这里只对能判方向的命令放行：
      cp/install：-t DIR 时 DIR 是目的地；否则第一个操作数是 NAS、其余都不是 ⇒ 读
      rsync：同上但 `-t` 是 preserve-times（无参），不解析 -t
      ln：新建的链接落在哪——-t DIR 看 DIR，否则看最后一个操作数；落点非 NAS ⇒ 不写 NAS
      dd：NAS 只在 if= ⇒ 读；of= 指向 NAS ⇒ 写
      tar：-C 目录不在 NAS ⇒ 读（解包到 SSD）；无 -C ⇒ 判不了方向，按写处理（保守）
    """
    try:
        toks = shlex.split(seg)
    except ValueError:
        return False
    if not toks:
        return False
    i = 0
    while i < len(toks) and os.path.basename(toks[i]) in _CMD_PREFIXES:
        i += 1
        while i < len(toks) and toks[i].startswith("-"):
            i += 1
    if i >= len(toks):
        return False
    cmd = os.path.basename(toks[i])
    args = toks[i + 1:]
    if cmd in ("cp", "install"):
        return _nas_cp_read_only(args)
    if cmd == "rsync":
        return _nas_rsync_read_only(args)
    if cmd == "ln":
        return _nas_ln_read_only(args)
    if cmd == "dd":
        return _nas_dd_read_only(args)
    if cmd == "tar":
        return _nas_tar_read_only(args)
    return False


def _nas_cp_read_only(args):
    """cp/install：-t DIR 时 DIR 是目的地；否则第一个操作数是 NAS、其余都不是 ⇒ 读。"""
    # DB-2050（2026-11-18）：`cp -t DIR src` / `--target-directory=DIR` 的**目的地是 DIR**，
    # 不是「第一个操作数」。原实现把 `-t` 本身过滤掉、把它的值留成 operands[0]，
    # 于是 `cp -t NAS_ROOT/dest src` 被判「从 NAS 读」放行——实际是往 NAS 写。
    tdirs, rest = _split_target_dir(args)
    if tdirs:
        return not any(_NAS in t for t in tdirs)
    operands = [a for a in rest if not a.startswith("-")]
    return (len(operands) >= 2 and _NAS in operands[0]
            and not any(_NAS in a for a in operands[1:]))


def _nas_rsync_read_only(args):
    """rsync：同 cp，但 `-t` 是 preserve-times（无参），不解析 -t。"""
    # rsync 的 `-t` 是 preserve-times（无参），**不能**套 _split_target_dir。
    # 2026-11-18 附带发现（与 DB-2050 同族，改前就存在）：_NAS_WRITE_SIGNAL_RE 只列了
    # `sync`、没有 `rsync` ⇒ `rsync -a /local/ $NAS_ROOT/dir/` **从来没被拦过**（漏拦）。
    # 信号集已补 `rsync`；dry-run 不写盘 ⇒ 直接判读，避免新增假红。
    if "--dry-run" in args or "-n" in args:
        return True
    operands = [a for a in args if not a.startswith("-")]
    return (len(operands) >= 2 and _NAS in operands[0]
            and not any(_NAS in a for a in operands[1:]))


def _nas_ln_read_only(args):
    """ln：新建的链接落在哪——-t DIR 看 DIR，否则看最后一个操作数；落点非 NAS ⇒ 不写 NAS。"""
    # DB-2091（2026-11-18）：`ln -s <NAS 目标> <本地落点>` 只在本地建链接，**不写 NAS**；
    # 原实现见 `ln` 一律判写（误拦）。判据改为「新建的链接落在哪」：
    # 有 -t DIR 看 DIR，否则看最后一个操作数（ln 的落点）。
    tdirs, rest = _split_target_dir(args)
    if tdirs:
        return not any(_NAS in t for t in tdirs)
    operands = [a for a in rest if not a.startswith("-")]
    if len(operands) >= 2:
        return _NAS not in operands[-1]
    return False


def _nas_dd_read_only(args):
    """dd：NAS 只在 if= ⇒ 读；of= 指向 NAS ⇒ 写。"""
    src_nas = any(a.startswith("if=") and _NAS in a for a in args)
    dst_nas = any(a.startswith("of=") and _NAS in a for a in args)
    return src_nas and not dst_nas


def _nas_tar_read_only(args):
    """tar：-C 目录不在 NAS ⇒ 读（解包到 SSD）；无 -C ⇒ 判不了方向，按写处理（保守）。"""
    cdirs = [args[k + 1] for k, a in enumerate(args[:-1]) if a == "-C"]
    return bool(cdirs) and not any(_NAS in c for c in cdirs)




def _nas_write_in_shell(text) -> bool:
    """命令文本里「同一段」既有 NAS 路径又有写信号，且不是「只读源」形态 ⇒ NAS 写。

    DB-2047(2026-11-18)：判据前先剔掉目标不在 NAS 的重定向（`2>/dev/null`、`2>&1`），
    否则 `cat/less/grep ... 2>/dev/null` 这类纯读命令会被 `>>?` 误判成写。
    """
    if not isinstance(text, str) or _NAS not in text:
        return False
    text = _strip_non_nas_redirects(text)
    if _NAS not in text:
        return False
    for _seg in re.split(r'(?:&&|\|\||;|\n|\||&)', text):
        if _NAS not in _seg:
            continue
        if not _NAS_WRITE_SIGNAL_RE.search(_seg):
            continue
        if _nas_read_only_source(_seg):
            continue
        return True
    return False


def _nas_write_in_code(code) -> bool:
    """execute_code 的 Python 写法：写打开 / Path.write_* / os 删除重命名 / shutil 目标在 NAS。"""
    if not isinstance(code, str) or _NAS not in code:
        return False
    return any(_r.search(code) for _r in _PY_NAS_WRITE_RES)

# ── §14 API Key 内容扫描（#16, 第十人审计修复）──
API_KEY_CONTENT_RE = re.compile(
    r'["\']?api_key["\']?\s*[:=]\s*["\']?[a-zA-Z0-9_-]{20,}',
    re.IGNORECASE,
)
# 缺口#4（2026-11-26）：§14 旧版只认 `api_key` 字面量 + 20 字符，实测漏 `OPENAI_TOKEN=`/`password=`/`Bearer` 三种形态。
CRED_NAME_RE = r'(?:api[_-]?key|apikey|access[_-]?key|secret[_-]?key|client[_-]?secret|secret|password|passwd|pass|token|openai[_-]?token|llm[_-]?api[_-]?key)'
CRED_VALUE_RE = re.compile(
    r'(?:["\']?%s["\']?\s*[:=]\s*["\']?)([A-Za-z0-9_\-\.]{12,})' % CRED_NAME_RE,
    re.IGNORECASE,
)
CRED_BEARER_RE = re.compile(r'Authorization\s*[:=]\s*Bearer\s+([A-Za-z0-9_\-\.]{16,})', re.IGNORECASE)
CRED_PLACEHOLDER_RE = re.compile(
    r'^(?:\$\{|\$|<|\.\.\.|your[_-]?|xxx|changeme|placeholder|example|redacted|\*{3,})',
    re.IGNORECASE,
)
API_KEY_FALSE_POSITIVE = re.compile(
    r'^\s*["\']?\s*["\']?\s*$|\$\w+',
    re.IGNORECASE,
)


def _check_api_key_in_content(content: str) -> dict | None:
    """§14: 扫描待写入内容中的疑似明文 API Key（#16）"""
    if not content or not isinstance(content, str):
        return None
    matches = API_KEY_CONTENT_RE.findall(content)
    real_leaks = [m for m in matches if not API_KEY_FALSE_POSITIVE.search(m)]
    # 缺口#4 扩面：通用凭据名 + 12 字符值 / Bearer token（排除占位符与 $VAR）
    for m in CRED_VALUE_RE.findall(content) + CRED_BEARER_RE.findall(content):
        if CRED_PLACEHOLDER_RE.match(m or ""):
            continue
        if API_KEY_FALSE_POSITIVE.search(m or ""):
            continue
        real_leaks.append(m)
    if not real_leaks:
        return None
    return {
        "action": "block",
        "message": (
            "🚫 §14 凭据泄露防护: 待写入内容疑似含明文 api_key（20+ 字符）。"
            "请将密钥写入环境变量或凭据库，改为引用方式。"
        ),
    }


# ── VPN 按需连接 ──
# 设计：搜索时后台触发 VPN 连接，30s 无新搜索自动断。
# 连接不再阻塞 pre_tool_call：钩子只负责「踢一下」；连接状态由后台 worker 更新，
# 后续搜索走 "already running" 分支。首个请求可能早于 VPN 就绪，由搜索后端自行报错，
# 但绝不会拖垮整个钩子/会话（2026-10-22 修复 agent 假死）。
# NETWORK_TOOLS 列表需随新搜索后端同步更新（当前：web_search / web_extract / browser_navigate）。
# 2026-11-24: 原此处的 `import threading, subprocess as _sp, atexit, time as _time` 已上移到文件头部 import 区（消 E401/E402）
_vpn_lock = threading.Lock()
_vpn_connected = False
_vpn_we_connected = False
_vpn_disconnect_timer = None
_vpn_last_fail_time = 0
VPN_IDLE_TIMEOUT = 30
VPN_FAIL_COOLDOWN = 60  # 连不上后 60s 内不重试
VPN_LEAK_TIMEOUT = 900   # 残留清理：15 分钟
NETWORK_TOOLS = {"web_search", "web_extract", "browser_navigate"}
# 2026-10-22 修复 agent 假死：VPN 连接绝不能在 pre_tool_call 同步跑。
# 单飞标志：已有后台连接在跑时，后续钩子直接跳过，避免线程爆炸/重复连接。
_vpn_connect_inflight = threading.Event()
_vpn_connect_inflight.clear()

def _schedule_vpn_disconnect():
    global _vpn_connected, _vpn_we_connected
    with _vpn_lock:
        if _vpn_connected:
            _sp.run(["bash", os.path.expanduser("~/.hermes/scripts/vpn-disconnect.sh")], timeout=10, capture_output=True)
            _vpn_connected = False
            _vpn_we_connected = False

def _auto_connect_vpn():
    global _vpn_connected, _vpn_we_connected, _vpn_disconnect_timer, _vpn_last_fail_time
    with _vpn_lock:
        # ── 失败冷却 ──
        if _vpn_last_fail_time and (_time.time() - _vpn_last_fail_time) < VPN_FAIL_COOLDOWN:
            return
        
        if _vpn_disconnect_timer:
            _vpn_disconnect_timer.cancel()
            _vpn_disconnect_timer = None
        
        # ── VPN 已在运行 ──
        if _vpn_connected:
            # 2026-10-16 加固（L6）：原实现只有「我们自己连的」才重建定时器 ——
            # 「已在运行（不知道谁连的）」分支在上方 cancel 掉旧定时器后**不再重建**，
            # 于是残留 VPN 的清理永不触发（VPN 长期挂着、搜索走错出口）。
            # 现在两条都重建：自己连的按空闲 30s 断；不是自己连的按残留 900s 清理。
            _to = VPN_IDLE_TIMEOUT if _vpn_we_connected else VPN_LEAK_TIMEOUT
            _vpn_disconnect_timer = threading.Timer(_to, _schedule_vpn_disconnect)
            _vpn_disconnect_timer.daemon = True
            _vpn_disconnect_timer.start()
            return
        
        # ── 尝试连接 ──
        try:
            r = _sp.run(
                ["bash", os.path.expanduser("~/.hermes/scripts/vpn-connect.sh"), "hk"],
                timeout=10, capture_output=True, text=True
            )
            combined = r.stdout + r.stderr
            if "Connected" in r.stdout:
                _vpn_connected = True
                _vpn_we_connected = True
                _vpn_last_fail_time = 0
                _vpn_disconnect_timer = threading.Timer(VPN_IDLE_TIMEOUT, _schedule_vpn_disconnect)
                _vpn_disconnect_timer.daemon = True
                _vpn_disconnect_timer.start()
            elif "already running" in combined.lower():
                _vpn_connected = True
                _vpn_we_connected = False
                # 不知道谁连的（可能是上次 gateway 重启残留）→ 保守清理
                _vpn_disconnect_timer = threading.Timer(VPN_LEAK_TIMEOUT, _schedule_vpn_disconnect)
                _vpn_disconnect_timer.daemon = True
                _vpn_disconnect_timer.start()
            else:
                _vpn_last_fail_time = _time.time()
                logger.info(f"VPN auto-connect: unexpected output — {r.stdout[:100]}")
        except Exception as e:
        # reason: VPN 输出异常时记失败时间戳触发退避：不重试风暴，且原因已 log
            _vpn_last_fail_time = _time.time()
            _vpn_consecutive_fails = getattr(_auto_connect_vpn, "_fail_count", 0) + 1
            _auto_connect_vpn._fail_count = _vpn_consecutive_fails
            if _vpn_consecutive_fails >= 3:
                logger.warning(
                    f"VPN auto-connect: {_vpn_consecutive_fails} consecutive failures — "
                    f"may need manual intervention. Last error: {e}"
                )
            else:
                logger.info(f"VPN auto-connect failed (fallback: Bing/Baidu direct): {e}")


def _kick_auto_connect_vpn() -> None:
    """把 VPN 连接甩到后台，绝不在钩子里阻塞。

    单飞：_vpn_connect_inflight 已置位说明已有 worker 在连接/刷新状态，直接跳过。
    worker 内部照旧拿 _vpn_lock、执行脚本并更新 _vpn_connected 等全局状态。
    """
    if _vpn_connect_inflight.is_set():
        return
    _vpn_connect_inflight.set()

    def _worker():
        try:
            _auto_connect_vpn()
        except Exception as e:     # 后台线程异常必须记录，绝不能静默吞掉
        # reason: 仅记录日志，不改变后续流程（旁路降级）
            logger.warning("l0-safety-guard: 后台 VPN 连接异常: %s", e)
        finally:
            _vpn_connect_inflight.clear()

    _worker_thread = threading.Thread(
        target=_worker,
        daemon=True,
        name="l0-vpn-autoconnect",
    )
    try:
        _worker_thread.start()
    except Exception as _start_exc:
    # reason: 沿用 DB-058 结论：先 start 再 set 会泄漏线程，异常路径记日志后放弃本次连接
        # DB-058（2026-11-15）：旧实现先 set 再 start，start() 抛异常（典型：线程数打满
        #   RuntimeError: can't start new thread）时 _worker 从未运行 ⇒ 它的 finally 永不
        #   执行 ⇒ 标志永久置位 ⇒ 此后所有网络工具静默跳过 VPN 自动连接。外部看一切正常，
        #   实际 VPN 再也不连（假信号）。这里保证「本轮没连」而不是「永远不连」。
        #   吞掉异常：本函数由 pre_tool_call 调用，抛出去会连带打断工具调用。
        _vpn_connect_inflight.clear()
        logger.error(
            "l0-safety-guard: VPN 自动连接线程启动失败（%s）—— 已清 inflight 标志，"
            "下次网络工具会重试", type(_start_exc).__name__)


def _cleanup_vpn():
    """atexit 清理 + gateway 启动时断开残留 VPN"""
    global _vpn_connected, _vpn_we_connected
    with _vpn_lock:
        if _vpn_connected and _vpn_we_connected:
            _sp.run(["bash", os.path.expanduser("~/.hermes/scripts/vpn-disconnect.sh")], timeout=10, capture_output=True)
            _vpn_connected = False
            _vpn_we_connected = False

atexit.register(_cleanup_vpn)

# ═══════════════════════════════════════════════════════
# 子Agent产出落盘 — 辅助函数
# ═══════════════════════════════════════════════════════

_DELEG_MAP = os.path.expanduser("~/.hermes/state/deleg_map.json")
# ── 子Agent产出目录（2026-10-21 审查修 队列 a0cc2753/fb8b509d）──
# 原值硬编码 "~/hermes-local/<真实账号名>/subagent-outputs/"：隐私面 + 硬编码路径。
# 值外移到 ~/.hermes/l0_paths.yaml（subagent_output_dir）。缺失只影响「产出落哪个目录」，
# 不影响任何拦截 ⇒ 回退到不含人名的通用目录并告警，不做 fail-closed（护栏不该因此瘫痪落盘）。
_L0_PATHS_FILE = os.path.expanduser("~/.hermes/l0_paths.yaml")
_DEFAULT_OUTPUT_DIR = os.path.expanduser("~/hermes-local/subagent-outputs/")


def _load_subagent_output_dir() -> str:
    try:
        with open(_L0_PATHS_FILE, encoding="utf-8") as _fh:
            _d = yaml.safe_load(_fh) or {}
    except FileNotFoundError:
        logger.warning("l0-safety-guard: 找不到 %s ⇒ 子Agent产出目录回退 %s",
                       _L0_PATHS_FILE, _DEFAULT_OUTPUT_DIR)
        return _DEFAULT_OUTPUT_DIR
    except Exception as _e:  # noqa: BLE001
    # reason: 仅记录日志，不改变后续流程（旁路降级）
        logger.warning("l0-safety-guard: 读取 %s 失败(%s) ⇒ 子Agent产出目录回退 %s",
                       _L0_PATHS_FILE, _e, _DEFAULT_OUTPUT_DIR)
        return _DEFAULT_OUTPUT_DIR
    if not isinstance(_d, dict):
        logger.warning("l0-safety-guard: %s 顶层不是 mapping ⇒ 回退 %s",
                       _L0_PATHS_FILE, _DEFAULT_OUTPUT_DIR)
        return _DEFAULT_OUTPUT_DIR
    _p = str(_d.get("subagent_output_dir") or "").strip()
    return os.path.expanduser(_p) if _p else _DEFAULT_OUTPUT_DIR


_OUTPUT_DIR = _load_subagent_output_dir()

# 前缀检测：子Agent异步产出消息
_DELEG_PREFIX = re.compile(
    r'\[(?:ASYNC|SYNC)\s+DELEGATION\s+(?:BATCH\s+)?COMPLETE.*?(deleg_[a-f0-9]+)\]',
    re.IGNORECASE
)

