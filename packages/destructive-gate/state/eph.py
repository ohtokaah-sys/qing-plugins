"""E21 一次性目录豁免判定（批量判据 + 结果短缓存；自 state/s2d.py 按职责搬出，判据未改一字）。

搬出理由（2026-12-20 质量基线收口）：s2d.py 因上游评审 #171163 加入三处 s2d_enabled() 闸与
批量判据预算后越过文件行数基线（346 > 325）。本簇（缓存/边界常量 + 单路径判定 + 批量判定）
与 §2D 台账/emergency 判定无耦合，独立成模块后两边都回到基线内。

判据仍是**单一来源**：目录名单与三档判据只在 scripts/s2d_gate.py::_ephemeral_verdict，
这里只消费 `is-ephemeral` / `is-ephemeral-many` 的退出码，绝不另抄一份名单。
"""
import os
import subprocess
import sys
import time
from typing import Any

# 迭代7-R3：输入信任边界表 + 前置条件（R3 元测试 test_registry 断言非空）
INPUT_BOUNDARY = {
    "trusted": ["_EPH_STATE（本模块缓存）", "_S2D_EPH_BATCH_* 常量（仓内）"],
    "untrusted": ["helper（s2d_gate.py）的 stdout/退出码", "env（HERMES_DG_S2D / HERMES_DG_S2D_GATE）",
                  "待判路径（含符号链接）"],
    "derived": ["in_repo_tree(path)（仓内文件不豁免、不进缓存）", "abspath/realpath 形态"],
}
PRECONDITIONS = ()

from ..rules.patterns import logger
from ..rules.repotree import in_repo_tree
from .s2d_bridge import s2d_disabled_note, s2d_enabled, s2d_gate_path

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


def _eph_lines(text: 'str | None') -> 'list[str]':
    """gate 的 stdout/stderr → 去空白行、两侧 strip 的行列表（出声行一律按行消费）。"""
    return [ln.strip() for ln in (text or "").splitlines() if ln.strip()]


def _eph_detail(owner: str, why: str) -> str:
    """豁免说明的统一措辞：单路径判定与批量判定共用一处，避免两份文案漂移。"""
    if owner:
        return f"该目录由 {owner} 自管清理（判定依据：{why}），删除不需要 §2D 备份"
    return f"一次性/生成物目录（判定依据：{why}），删除不需要 §2D 备份"


def _eph_relay_refusals(lines: 'list[str]', stderr_lines: 'list[str]') -> None:
    """exit 1 时把 gate 的否决出声转述到日志 + stderr（只转述，不改判据：判据在 gate 里）。"""
    for ln in list(lines[1:]) + list(stderr_lines):
        if "S2D-PRUNE-EXEMPT-REFUSED" in ln or "S2D-PRUNE-EXEMPT-UNREGISTERED" in ln:
            _msg = ln.split("🟡", 1)[1].strip() if "🟡" in ln else ln
            logger.warning("destructive-gate 不豁免：%s", _msg)
            print(_msg, file=sys.stderr)
            break


def _s2d_ephemeral_check(path: str) -> 'tuple[bool, str]':
    """问 gate「这个路径是否一次性/生成物/prune 自管目录」⇒ (是否豁免, 可审计说明)。

    v15（2026-11-12 t_6652dc1d）：判据**单一来源**。三档判据（静态根表 /
    `_prune_owned_dirs()` 机械识别 / `.s2d-ephemeral` 标记）与 v17 的否决层全在
    `scripts/s2d_gate.py::_ephemeral_verdict`，这里只消费 `is-ephemeral` 的退出码，
    **绝不另抄一份目录名单**——抄一份就必然与 prepare 侧漂移（本卡修的正是这个缺陷）。

    判据不可用（helper 缺失 / 返回 rc=1 且无可识别输出 / 输出不合协议）⇒ **(False, 说明)**：
    方向是 fail-closed（**不得放行**），文案前缀 `S2D-EXEMPT-CHECK-UNAVAILABLE …`（带分档原因；
    与 `s2d_enabled()==False` 的真 SKIP 前缀 `S2D-EXEMPT-CHECK-SKIPPED` 区分开，免得读日志的
    人把「不可用」误当「跳过/放行」）。子命令调用异常/超时仍 `S2D-EXEMPT-CHECK-FAILED …`。
    静默降级成放行是绝对不允许的。
    """
    if in_repo_tree(path):
        # 迭代7-Q：仓树内路径永不因 helper 返回 ephemeral 而豁免（单路径入口边界）。
        return False, ""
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
    lines = _eph_lines(proc.stdout)
    head = lines[0] if lines else ""
    if proc.returncode == 0 and head.startswith("S2D-EPHEMERAL "):
        owner = next((ln[len("S2D-EPHEMERAL-OWNER "):].strip() for ln in lines[1:]
                      if ln.startswith("S2D-EPHEMERAL-OWNER ")), "")
        # gate 的行格式 = `S2D-EPHEMERAL <path> 判定依据：<reason>`：只取 reason 段，
        #   否则审计行里路径会重复出现两次（`判定依据：<path> 判定依据：…`）。
        _rest = head[len("S2D-EPHEMERAL "):].strip()
        _sep = "判定依据："
        why = _rest.split(_sep, 1)[1].strip() if _sep in _rest else _rest
        return True, _eph_detail(owner, why)
    if proc.returncode == 1 and head.startswith("S2D-NOT-EPHEMERAL "):
        # 2026-11-12（t_d4b9ed53）：**「不放行」必须分得清是哪一种**。gate 现在会给两种
        #   「不放行」各起一行出声：否决层拒绝（备份面/Rule 13）与自动档未登记。
        #   原先这里一律静默 return —— 日志里「备份轮转区未被豁免」与「这根本不是一次性目录」
        #   长得一模一样，等于把一次安全决策藏起来了。这里只转述，不改判据（判据仍在 gate）。
        _eph_relay_refusals(lines, _eph_lines(proc.stderr))
        return False, ""
    # 迭代6-Q S1（KL-11 合同）：判据不可用 ⇒ **显式 SKIP**（带分档原因、出声，不静默 pass、不算 FAIL）。
    #   旧文案把「rc=1 且 stdout 空/无前缀」一律归因为「§2D helper 不可用」并按 fail-closed 拦下：
    #   归因错（helper 在场、只是返回空/异常 rc 也会走到这里），且空白 HOME（缺可选 helper）下翻红。
    #   用户可见文案仍不带 rc=/err=（稳定、不随环境漂移），机器细节只进日志。
    if not os.path.exists(s2d_gate_path()):
        _why = "helper 缺失（可选外部脚本不在场）"
    elif proc.returncode == 1 and not head:
        _why = "helper 返回 rc=1 且无可识别输出"
    else:
        _why = "helper 输出不符合 is-ephemeral 协议"
    msg = (f"S2D-EXEMPT-CHECK-UNAVAILABLE {path} —— §2D {_why}，判据不可用 ⇒ 不豁免"
           "（fail-closed：仍按原规则要求 §2D）")
    logger.warning("%s | detail rc=%s out=%r err=%r", msg, proc.returncode,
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
    # 迭代7-Q：仓树内路径不进批量判定/缓存（helper 结果对仓内无豁免权）。
    uniq = list(dict.fromkeys(p for p in (paths or []) if p and not in_repo_tree(p)))
    _EPH_STATE["batch_failed"] = False
    if len(uniq) <= 1:
        return  # 单/零路径：走原来的单次判定，省一层协议
    cache, now = _EPH_STATE["cache"], time.monotonic()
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
    rows = _eph_batch_rows(todo)     # None = 判据不可用（已置 batch_failed + 出声）
    if rows is not None:
        _eph_cache_fill(todo, rows, now, cache)


def _eph_batch_rows(todo: 'list[str]') -> 'list[list[str]] | None':
    """跑一次批量判据（一次进程调用）→ 结果行；失败置 batch_failed 并返回 None。

    预算必须**跟着框架上限走**：固定 20s 在 cap=30s 下安全，但 cap 被调小时立刻变自杀式配置。
      取 min(20, 0.6*cap)，留 40% 余量给同一次 hook 里的其它检查（patch 解析/atq/git 等）。
    """
    try:
        proc = subprocess.run(
            [sys.executable, s2d_gate_path(), "is-ephemeral-many", *todo],
            capture_output=True, text=True, timeout=_s2d_batch_budget())
    except (OSError, subprocess.SubprocessError) as exc:
        _eph_batch_fail(f"S2D-EXEMPT-BATCH-FAILED {len(todo)} 个候选路径 —— 批量判据不可用"
                        f"（{type(exc).__name__}: {exc}）；本次不豁免、也不再逐个补跑"
                        "（fail-closed + 有界耗时）")
        return None
    if proc.returncode != 0:
        # 同口径：批量判据失败也只给稳定文案，rc/err 进日志。
        _eph_batch_fail("S2D-EXEMPT-BATCH-FAILED 批量判据不可用（本次不豁免、也不再逐个补跑）",
                        f"detail rc={proc.returncode} err={(proc.stderr or '').strip()[:160]!r}")
        return None
    # 契约：结果行与入参**同序**（见 scripts/s2d_gate.py::cmd_is_ephemeral_many）。
    return [ln.split("\t") for ln in (proc.stdout or "").splitlines()
            if ln[:1] in ("0", "1") and "\t" in ln]


def _eph_batch_fail(msg: str, detail: str = '') -> None:
    """批量判据失败的唯一出口：置 batch_failed + 出声（logger + stderr 一行）；调用方 return None。"""
    _EPH_STATE["batch_failed"] = True
    if detail:
        logger.warning("%s | %s", msg, detail)
    else:
        logger.warning("%s", msg)
    print(msg, file=sys.stderr)


def _eph_cache_fill(todo: 'list[str]', rows: 'list[list[str]]', now: float, cache: dict) -> None:
    """批量结果写进缓存；结果行少于入参 ⇒ 置 batch_failed（缺失项一律「不豁免且不补跑」）。"""
    for path, parts in zip(todo, rows):
        if in_repo_tree(path):
            continue  # 纵深防御：批量结果也绝不为仓内路径写豁免缓存
        eph = parts[0] == "0"
        why = parts[2] if len(parts) > 2 else ""
        owner = parts[3] if len(parts) > 3 else ""
        cache[path] = (now, eph, _eph_detail(owner, why) if eph else "")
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
