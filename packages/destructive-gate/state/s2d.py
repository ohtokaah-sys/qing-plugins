"""§2D 判定（临时性豁免/文件类规则/pending 台账读取；自 __init__.py 按符号名无损搬移）。"""
import json
import os
import subprocess
import sys
import time
from typing import Any

from ..rules.patterns import _hermes_root, logger
from .backup import _is_backup_artifact
from .s2d_bridge import s2d_disabled_note, s2d_enabled, s2d_gate_path

# ---- 以下为自 __init__.py 逐字节搬移的原文（不含任何改写）----

# ── v3 §2D 门禁（2026-08-11）：修改既有文件须经 s2d prepare ──
# 2026-10-10 审查 bef4c5b3 修：状态路径原硬编码 ~/.hermes ⇒ 非 default profile（HERMES_HOME 指向
#   profiles/<name>）下会读**另一个** pending 文件 ⇒ 读空 ⇒ 该拦的放行（fail-open，与 v12/v13 修的静默失效同族）。
#   统一走 _hermes_root()（定义见文件上方 OVERRIDE_LOG 处）：HERMES_HOME 优先，否则 ~/.hermes。
_S2D_PENDING = os.path.join(_hermes_root(), "state", "s2d_pending.json")


_S2D_EMERGENCY = os.path.join(_hermes_root(), "state", "s2d_emergency.flag")


_S2D_FILE_RULES = ('FILE-001', 'FILE-002', 'FILE-003', 'FILE-004')


# ── v3.1 豁免目录（2026-08-12）：自动流程（cron/agent）产出目录——生成物回退无意义且 at 回退有害（清空刚写内容）
#    豁免路径 = 纯生成物（cron 输出/kaah 产出/tmp），非生产配置。生产文件（scripts/plugins/config/state 等）不豁免。
# 2026-10-10 审查 bef4c5b3 修：前两条同样走 _hermes_root()——否则非 default profile 下，
#   本 profile 的 cron 产出/缓存**不在**豁免面内 ⇒ 正常作业被误拦（方向相反、同一根因）。
_S2D_EXEMPT_PREFIXES = (
    os.path.join(_hermes_root(), "cron", "output") + os.sep,
    os.path.join(_hermes_root(), "cache") + os.sep,
    "/tmp/",
    os.path.expanduser("~/hermes-local/产出区/"),  # v5: 产出隔离区（门禁重定向目标，防循环）
    # 2026-12-20 公开仓隐私清理：私有产出目录不再写死路径，改由 HERMES_S2D_EXEMPT_EXTRA 注入
    #   （os.pathsep 分隔）；未设置时**不额外豁免任何目录** —— 方向偏严，不会放宽判定。
    *[os.path.expanduser(p).rstrip(os.sep) + os.sep for p in
      filter(None, (os.environ.get("HERMES_S2D_EXEMPT_EXTRA") or "").split(os.pathsep))],
)


# ── E21（2026-11-14 t_025c1a51）：批量豁免判定的缓存与边界 ────────────────────
# 事故链：一次 terminal 调用 → `_extract_write_targets` 拆出 22 个候选路径 → 逐路径起
#   `s2d_gate.py is-ephemeral`（每次 0.56–0.90s，最坏卡 5s）→ 单次 hook 12.65s、最坏
#   110s ≫ 框架 30s 上限 → 回调被放弃 → fail-closed 抑制窗 → 所有工具被瞬时拒绝。
# 修法：一次工具调用 = 一次批量判据（`is-ephemeral-many`）+ 结果短缓存；
#   批量失败 ⇒ 未命中路径「不豁免且不补跑」，把 hook 耗时钉在上界内（fail-closed 不放松）。
_S2D_EPH_CACHE_TTL = 60.0        # 缓存有效期（秒）：一次性目录归属不会秒级变化


_S2D_EPH_BATCH_MAX = 400         # 单次批量最多判几个路径（argv/耗时双保险）


_S2D_EPH_BATCH_TIMEOUT = 20      # 批量判据总预算（正常 ≈1.3s；超了就不再逐个补跑）


_EPH_STATE: 'dict[str, Any]' = {"cache": {}, "batch_failed": False}


def _s2d_ephemeral_check(path: str) -> 'tuple[bool, str]':
    """问 gate「这个路径是否一次性/生成物/prune 自管目录」⇒ (是否豁免, 可审计说明)。

    v15（2026-11-12 t_6652dc1d）：判据**单一来源**。三档判据（静态根表 /
    `_prune_owned_dirs()` 机械识别 / `.s2d-ephemeral` 标记）与 v17 的否决层全在
    `scripts/s2d_gate.py::_ephemeral_verdict`，这里只消费 `is-ephemeral` 的退出码，
    **绝不另抄一份目录名单**——抄一份就必然与 prepare 侧漂移（本卡修的正是这个缺陷）。

    fail-closed：路径不存在/不可执行/超时/异常/输出不认识 ⇒ **(False, 失败说明)**，
    保持「宁可拦」方向，并且**必须出声**（logger.warning + stderr 一行
    `S2D-EXEMPT-CHECK-FAILED …`）。静默降级成放行是绝对不允许的。
    """
    if not s2d_enabled():
        # 上游评审 #171163 第 1 条：助手脚本不在包内 ⇒ 不再假装能判定，也不再引导用户去跑
        # 一个不存在的脚本。停用即放行（§2D 整套判据不参与），但**必须出声**：s2d_bridge
        # 已落 degraded.jsonl + warning，这里再给一行可审计说明进调用方文案。
        msg = f"S2D-EXEMPT-CHECK-SKIPPED {path} —— §2D 集成未启用（{s2d_disabled_note()}）"
        logger.info("%s", msg)
        return True, msg
    try:
        proc = subprocess.run(
            [sys.executable, s2d_gate_path(), "is-ephemeral", path],
            capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError) as exc:
        msg = (f"S2D-EXEMPT-CHECK-FAILED {path} —— 子命令调用失败（{type(exc).__name__}: {exc}），"
               "本次不豁免（fail-closed，仍要求 §2D）")
        logger.warning("%s", msg)
        print(msg, file=sys.stderr)
        return False, msg
    lines = [ln.strip() for ln in (proc.stdout or "").splitlines() if ln.strip()]
    head = lines[0] if lines else ""
    if proc.returncode == 0 and head.startswith("S2D-EPHEMERAL "):
        owner = next((ln[len("S2D-EPHEMERAL-OWNER "):].strip() for ln in lines[1:]
                      if ln.startswith("S2D-EPHEMERAL-OWNER ")), "")
        # gate 的行格式 = `S2D-EPHEMERAL <path> 判定依据：<reason>`：只取 reason 段，
        #   否则审计行里路径会重复出现两次（`判定依据：<path> 判定依据：…`）。
        _rest = head[len("S2D-EPHEMERAL "):].strip()
        _sep = "判定依据："
        why = _rest.split(_sep, 1)[1].strip() if _sep in _rest else _rest
        if owner:
            detail = f"该目录由 {owner} 自管清理（判定依据：{why}），删除不需要 §2D 备份"
        else:
            detail = f"一次性/生成物目录（判定依据：{why}），删除不需要 §2D 备份"
        return True, detail
    if proc.returncode == 1 and head.startswith("S2D-NOT-EPHEMERAL "):
        # 2026-11-12（t_d4b9ed53）：**「不放行」必须分得清是哪一种**。gate 现在会给两种
        #   「不放行」各起一行出声：否决层拒绝（备份面/Rule 13）与自动档未登记。
        #   原先这里一律静默 return —— 日志里「备份轮转区未被豁免」与「这根本不是一次性目录」
        #   长得一模一样，等于把一次安全决策藏起来了。这里只转述，不改判据（判据仍在 gate）。
        _extra = [ln for ln in lines[1:]] + [ln.strip() for ln in (proc.stderr or "").splitlines()]
        for ln in _extra:
            if "S2D-PRUNE-EXEMPT-REFUSED" in ln or "S2D-PRUNE-EXEMPT-UNREGISTERED" in ln:
                _msg = ln.split("🟡", 1)[1].strip() if "🟡" in ln else ln
                logger.warning("destructive-gate 不豁免：%s", _msg)
                print(_msg, file=sys.stderr)
                break
        return False, ""
    # 用户可见文案稳定、与机器相关：异常码/输出只进日志（上游评审 #171163 之后的自审计结论：
    # 把 rc=/err= 写进文案会让同一份黄金基线随环境漂移，且对用户毫无行动价值）。
    msg = (f"S2D-EXEMPT-CHECK-FAILED {path} —— §2D helper 不可用，"
           f"本次不豁免（判据按保守方向处理：仍要求 prepare）")
    logger.debug("%s | detail rc=%s out=%r err=%r", msg, proc.returncode,
                 head[:120], (proc.stderr or "").strip()[:160])
    print(msg, file=sys.stderr)
    return False, msg


def _s2d_prefetch_exempt(paths: 'list[str]') -> None:
    """把**一次**工具调用拆出的全部候选路径，用**一次**子进程批量判定（E21，t_025c1a51）。

    事故：`_s2d_exempt` 原先逐路径起 `s2d_gate.py is-ephemeral`。一次 terminal 调用拆出 22
    个候选路径 ⇒ 22 次解释器启动（每次 0.56–0.90s，最坏卡到 5s 上限），单次 hook 实测
    12.65s、最坏 110s ≫ 框架 hook 上限 30s ⇒ 回调被放弃 → fail-closed 抑制窗 → read_file /
    todo_list / execute_code / kanban_heartbeat 全被瞬时拒绝。判据一行不改（仍是 gate 的
    `_ephemeral_verdict`），只把 N 次进程启动换成 1 次（实测 22 条 ≈1.3s）。

    有界性（这条比省时间更重要）：本函数是唯一允许起批量进程的地方，超时 20s；
    **失败即置 batch_failed**，之后本线程未命中的路径一律「不豁免、也不再逐个补跑」
    （fail-closed + 有界），避免退回 N×5s 把框架上限再烧穿一次。
    """
    uniq = list(dict.fromkeys(p for p in (paths or []) if p))
    _EPH_STATE["batch_failed"] = False
    if len(uniq) <= 1:
        return  # 单/零路径：走原来的单次判定，省一层协议
    cache = _EPH_STATE["cache"]
    now = time.monotonic()
    todo = [p for p in uniq[:_S2D_EPH_BATCH_MAX]
            if not _eph_cache_fresh(cache.get(p), now)]
    if not todo:
        return
    if len(uniq) > _S2D_EPH_BATCH_MAX:
        logger.warning("S2D-EXEMPT-BATCH-TRUNCATED 候选路径 %d 个 > 上限 %d，超出部分按"
                       "「不豁免且不补跑」处理（fail-closed）", len(uniq), _S2D_EPH_BATCH_MAX)
        _EPH_STATE["batch_failed"] = True
    if not s2d_enabled():
        return  # §2D 集成未启用 ⇒ 不需要批量判定（停用已留痕一次，见 s2d_bridge）
    # 预算必须**跟着框架上限走**：固定 20s 在 cap=30s 下安全，但 cap 被调小时立刻变自杀式配置。
    #   取 min(20, 0.6*cap)，留 40% 余量给同一次 hook 里的其它检查（patch 解析/atq/git 等）。
    budget = _s2d_batch_budget()
    try:
        proc = subprocess.run(
            [sys.executable, s2d_gate_path(), "is-ephemeral-many", *todo],
            capture_output=True, text=True, timeout=budget)
    except (OSError, subprocess.SubprocessError) as exc:
        _EPH_STATE["batch_failed"] = True
        msg = (f"S2D-EXEMPT-BATCH-FAILED {len(todo)} 个候选路径 —— 批量判据不可用"
               f"（{type(exc).__name__}: {exc}）；本次不豁免、也不再逐个补跑"
               "（fail-closed + 有界耗时）")
        logger.warning("%s", msg)
        print(msg, file=sys.stderr)
        return
    if proc.returncode != 0:
        _EPH_STATE["batch_failed"] = True
        # 同口径：批量判据失败也只给稳定文案，rc/err 进日志。
        msg = ("S2D-EXEMPT-BATCH-FAILED 批量判据不可用（本次不豁免、也不再逐个补跑）")
        logger.warning("%s | detail rc=%s err=%r", msg, proc.returncode,
                       (proc.stderr or "").strip()[:160])
        print(msg, file=sys.stderr)
        return
    # 契约：结果行与入参**同序**（见 scripts/s2d_gate.py::cmd_is_ephemeral_many）。
    rows = [ln.split("\t") for ln in (proc.stdout or "").splitlines()
            if ln[:1] in ("0", "1") and "\t" in ln]
    for path, parts in zip(todo, rows):
        eph = parts[0] == "0"
        why = parts[2] if len(parts) > 2 else ""
        owner = parts[3] if len(parts) > 3 else ""
        if eph:
            detail = (f"该目录由 {owner} 自管清理（判定依据：{why}），删除不需要 §2D 备份"
                      if owner else f"一次性/生成物目录（判定依据：{why}），删除不需要 §2D 备份")
        else:
            detail = ""
        cache[path] = (now, eph, detail)
    if len(rows) < len(todo):
        _EPH_STATE["batch_failed"] = True
        logger.warning("S2D-EXEMPT-BATCH-PARTIAL 期望 %d 条结果、拿到 %d 条 —— 缺失项按"
                       "「不豁免且不补跑」处理（fail-closed）", len(todo), len(rows))


def _eph_cache_fresh(entry: Any, now: float) -> bool:
    """缓存条目是否仍在 TTL 内（一次性目录的归属不会在秒级变化，60s 足够挡住重复调用）。"""
    return bool(entry) and isinstance(entry, tuple) and len(entry) == 3 and \
        (now - float(entry[0])) <= _S2D_EPH_CACHE_TTL


def _s2d_batch_budget() -> float:
    """批量判据的墙钟预算 = min(默认 20s, 0.6 × 框架 hook 上限)，下限 5s。

    事故的本质是「hook 内部耗时不受上限约束」：门禁把框架 30s 的上限当成了不存在，
    于是自己先被 kill、再触发抑制窗。预算跟着上限走，才是把约束接上。
    """
    budget = float(_S2D_EPH_BATCH_TIMEOUT)
    try:
        from hermes_cli.plugins import _resolve_hook_callback_timeout as _cap
        cap = float(_cap())
        if cap > 0:
            budget = min(budget, 0.6 * cap)
    except Exception as exc:  # noqa: BLE001 —— 读不到上限就退回默认值（不静默：见下）
    # reason: 仅记录日志，不改变后续流程（旁路降级）
        logger.debug("destructive-gate: 读框架 hook 上限失败（%s），批量预算用默认 %.0fs",
                     type(exc).__name__, budget)
    return max(5.0, budget)


def _s2d_exempt(path: str) -> bool:
    """v3.1: 路径命中豁免前缀 → 自动流程产出，跳过 §2D（免 prepare）

    2026-09-17 追加：目标本身就是「备份产物」时同样豁免。§2D 的正路是为目标做一份备份
    （目录走 shutil.copytree），而**对一份备份再备份一次**属自相矛盾——既违背删除意图，
    又要再占一份等量空间（实测：3 棵旧源码树 11.4G，门禁要求先 copytree 5.1G 副本）。
    判据见 _is_backup_artifact()（只认 .bak/-bak/.old/.orig/~ 这类备份语义 token）。

    2026-11-12（t_6652dc1d）追加第三档：**一次性/生成物/prune 自管目录**走
    `s2d_gate.py is-ephemeral`（与 prepare 侧同一份判据）。起因：prepare 侧已拒收 prune
    目录（t_6e77d769），删除侧只认上面这张前缀表 ⇒ `governance/guard_failures/` 里的留证
    **两头堵**：`rm` 被拦（未走 §2D）、`prepare` 被 S2D-REJECT-EPHEMERAL 拒；worker 撞上
    只会去摸紧急 flag、绕门禁、或把文件挪进 /tmp 再删（**丢证据**）。
    口径：本档豁免只改「要不要 §2D 备份」，不改「能不能删」——这些目录的文件由清理器自管
    （见 gate 的 `_prune_owned_dirs()` provenance），回退备份本就无意义且会被清理成死账。

    2026-11-12（用户裁定）——**放行面收窄**：gate 侧第三档现在只对
    「人工登记进 `_EPHEMERAL_ROOTS`」的目录返回 exit 0。自动识别出来的目录（机械判据 /
    `.s2d-ephemeral` 标记）默认**不免**，并出声 `S2D-PRUNE-EXEMPT-UNREGISTERED`；
    命中否决层（NAS 面 / restic 仓库 / 备份语义段 / `~/kaah`、`~/.hermes/memories`、
    `~/.hermes/state`）则出声 `S2D-PRUNE-EXEMPT-REFUSED`。理由：prune 修好之后，
    NAS 月度备份轮转区被机械档认成「自动清理目录 ⇒ 免 §2D」，Rule 13「备份只写不删」
    在备份根上失去了 §2D 拦截。误豁免看不见（备份没了），机械档瞎掉看得见（红警/死锁）。
    这里**不另抄任何名单**，仍然只消费 gate 的退出码 + 转述 gate 的出声行。
    """
    if _is_backup_artifact(path):
        return True
    if any(path.startswith(prefix) for prefix in _S2D_EXEMPT_PREFIXES):
        return True
    # E21：先看本次调用批量预取的结果；批量判据失败时**不补跑**（有界 + fail-closed）。
    _hit = _EPH_STATE["cache"].get(path)
    if _eph_cache_fresh(_hit, time.monotonic()) and _hit is not None:
        _eph_c, _detail_c = bool(_hit[1]), str(_hit[2])
        if _eph_c:
            logger.warning("S2D-EXEMPT-EPHEMERAL %s —— %s", path, _detail_c)
        return _eph_c
    if _EPH_STATE.get("batch_failed"):
        logger.warning("S2D-EXEMPT-SKIPPED %s —— 批量判据本轮已失败，未命中项按不豁免处理"
                       "（fail-closed，且不逐个补跑以免烧穿 hook 上限）", path)
        return False
    _eph, _detail = _s2d_ephemeral_check(path)
    if _eph:
        logger.warning("S2D-EXEMPT-EPHEMERAL %s —— %s", path, _detail)
    return _eph


def _s2d_emergency_active() -> bool:
    """紧急解锁 flag 存在 → 全部 FILE 规则放行（显式人工通道，L3 盯防）"""
    return os.path.exists(_S2D_EMERGENCY)


def _at_job_alive(at_id) -> bool:
    """at 任务存活检查——精确匹配 job id（awk $1 + grep -x 语义）"""
    if not at_id:
        return False
    try:
        proc = subprocess.run(["atq"], capture_output=True, text=True, timeout=10)
        for line in proc.stdout.splitlines():
            parts = line.split()
            if parts and parts[0] == str(at_id):
                return True
        return False
    except Exception:
    # reason: 查 at 任务失败按「无该任务」处理：调用方据此判回退点是否存在，假阴性只会让门禁更谨慎（宁可要求重建快照）
        return False


def _get_pending(path: str) -> dict:
    """读 s2d_pending.json 中该路径记录。

    2026-10-10 审查 7b0dbccc #7/#8 修正：
      · 原 docstring 写「损坏 → 保守放行」，但返回 {} 后 _s2d_ok 判 False ⇒ 实际是**保守拦下**；
        注释与实现相反（D0.1），现按实现写清口径。
      · 原只捕获 FileNotFoundError / JSONDecodeError ⇒ PermissionError、IsADirectoryError
        等 OSError 会向上抛，可能让 pre_tool_call 钩子异常失败（门禁整个失效）。现统一兜住。
    """
    try:
        with open(_S2D_PENDING, encoding="utf-8") as f:
            data = json.load(f)
        return data.get(path, {}) if isinstance(data, dict) else {}
    except (OSError, ValueError):
        # 读不到/坏文件 ⇒ 返回空记录 ⇒ 调用方 _s2d_ok 判 False ⇒ **保守拦下**（不是放行）
        return {}


def _ledger_closed(rec: dict) -> bool:
    """§2D 台账「已结案」判据 —— 与 scripts/s2d_gate.py::_closed 同口径（v14 2026-11-12）。

    三种终端态：verified（验过）/ cancelled（人弃用）/ unrecoverable（目标+备份双缺失、
    at 已触发、无同族后继 ⇒ 证据灭失，由 reconcile 收口）。
    ⚠️ 漏第三个 ⇒ 已收口的死账会被当成「有效 prepare 依据」自动放行对该路径的写入，
       或让 autoverify 去 verify 一条已经没有备份的记录（都是静默错判）。
    """
    return bool(rec.get("verified") or rec.get("cancelled") or rec.get("unrecoverable"))


def _s2d_ok(path: str) -> bool:
    """v3: L1 唯一放行判据——pending 未结案 + at 存活 + 备份文件存在。

    v13（2026-10-10）：结案判据含 `cancelled`——cancel 过的记录不再算「有有效 prepare」
    （否则一个已弃用的记录会被当成放行依据）。
    """
    if not s2d_enabled():
        # 上游评审 #171163 第 1 条：§2D 集成未启用（助手缺失且非 on）⇒ 本判据不参与，
        #   不拦（放行）但已留痕一次 + 每次调用记 debug，不做静默放行。
        logger.debug("destructive-gate: §2D 判据跳过（%s）", s2d_disabled_note())
        return True
    if _s2d_exempt(path):
        return True  # v3.1: 豁免目录（自动流程产出）直接放行
    if _s2d_emergency_active():
        return True  # 紧急解锁
    rec = _get_pending(path)
    if not rec or _ledger_closed(rec):
        return False
    # 2026-11-11 修（审查 b8815bba）：`rec.get("backup", "")` 在键存在但值为 null 时
    #   返回 None ⇒ os.path.exists(None) 抛 TypeError ⇒ 钩子异常（框架侧无论 fail-open
    #   还是 fail-closed 都是错的行为）。同族写法见 _dirwide_s2d_block/_relocate_s2d_block。
    if not os.path.exists(rec.get("backup") or ""):
        return False  # 备份缺失（对称残留洞修复）
    if not _at_job_alive(rec.get("at_id")):
        return False  # at 已死
    return True
