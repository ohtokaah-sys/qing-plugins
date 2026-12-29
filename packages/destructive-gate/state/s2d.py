"""§2D 判定（临时性豁免/文件类规则/pending 台账读取；自 __init__.py 按符号名无损搬移）。"""
import json
import os
import subprocess
import time

# 迭代7-R3：输入信任边界表 + 前置条件（R3 元测试 test_registry 断言非空）
INPUT_BOUNDARY = {
    "trusted": ["否决前缀表（仓内常量：passwd 锚定 ~/.hermes/{memories,state}、~/kaah、/mnt/nas、restic 仓名片段）",
                "豁免前缀表的静态项（/tmp/、产出区）与 _EPH_STATE 缓存（由 eph 写入）"],
    "untrusted": ["HERMES_S2D_EXEMPT_EXTRA（env）—— 命中否决区/父目录整条丢弃，见 KNOWN_LIMITS 披露",
                  "HERMES_HOME（env）派生的 cron/output、cache 前缀（env_derived，只当豁免前缀；永在 veto/in_repo_tree 之后）",
                  "待判路径（含符号链接）", "helper 返回的 ephemeral 判定结果"],
    "derived": ["in_repo_tree(path)（仓内文件永不走豁免）", "path 的 abspath/realpath 形态"],
}
PRECONDITIONS = ()

from ..rules.patterns import logger
from ..rules import trustroot as _trustroot
from ..rules.trustroot import hermes_home as _hermes_root
from ..rules.trustroot import account_home as _account_home
from ..rules.repotree import in_repo_tree
from .backup import _is_backup_artifact
from .eph import (_EPH_STATE, _S2D_EPH_BATCH_MAX, _S2D_EPH_BATCH_TIMEOUT, _S2D_EPH_CACHE_TTL,
                  _eph_cache_fresh, _s2d_batch_budget, _s2d_ephemeral_check, _s2d_prefetch_exempt)
from .s2d_bridge import s2d_disabled_note, s2d_enabled

# ---- 以下为自 __init__.py 逐字节搬移的原文（不含任何改写）----
# 例外（2026-12-20 质量基线收口）：E21 一次性豁免簇（缓存/边界常量 + 单路径判定 + 批量判定）
#   已按职责搬去 state/eph.py，这里 import 回来以保持 __init__.py / dirwide.py 的符号不变。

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
# 迭代8-R2b：否决目录（静态）—— 这些目录永不被 §2D 豁免，也不接受 HERMES_S2D_EXEMPT_EXTRA 放行。
# 迭代10-T2-fix：否决区/豁免前缀**函数内惰性计算**（随 trustroot.resolve() 当前根变化），
# 不在 import 时固化 —— 否则 set_account_home_for_tests()/根切换后仍用旧前缀。
def _s2d_veto_prefixes():
    acct = _account_home() or _trustroot.UNVERIFIED_ROOT
    root = _hermes_root()
    return (
        os.path.join(root, "memories") + os.sep,
        os.path.join(root, "state") + os.sep,
        os.path.join(acct, ".hermes", "memories") + os.sep,
        os.path.join(acct, ".hermes", "state") + os.sep,
        os.path.join(acct, "kaah") + os.sep,
        "/mnt/nas/",
    )
# 迭代9-R1：restic 仓库（声明里有、表里漏）按路径段名判——不依赖 /mnt/nas 前缀是否命中
_veto_name_fragments = ("restic-daily-repo", "restic-kaah-repo")


def _s2d_hits_veto(path) -> bool:
    """路径命中否决区（子路径，或父路径覆盖到否决区）→ True。raw / real 两向都看。"""
    cands = {str(path)}
    try:
        cands.add(os.path.realpath(os.path.abspath(os.path.expanduser(str(path)))))
    except Exception:  # noqa: BLE001  # reason: 路径解析失败时只剩 raw 参与否决判定，不会因此放宽
        pass
    for c in cands:
        low = str(c).lower()
        for frag in _veto_name_fragments:
            if frag in low:
                return True   # 迭代9-R1：restic 仓库（任意位置）
        cs = str(c).rstrip(os.sep) + os.sep
        for v in _s2d_veto_prefixes():
            if cs.startswith(v) or v.startswith(cs):
                return True
    return False


def _s2d_extra_prefixes():
    """HERMES_S2D_EXEMPT_EXTRA：只收**非否决**前缀；覆盖到否决区（含其父目录）的整条丢弃。"""
    out = []
    for p in filter(None, (os.environ.get("HERMES_S2D_EXEMPT_EXTRA") or "").split(os.pathsep)):
        pref = os.path.expanduser(p).rstrip(os.sep) + os.sep
        if _s2d_hits_veto(pref):
            continue  # 迭代8-R2b：env extra 不得给否决目录开口子
        out.append(pref)
    return out


def _s2d_policy_prefixes():
    """policy/显式可信根注入的豁免前缀（迭代10-T2：替代旧 `expanduser("~/hermes-local/产出区/")` 的 HOME 派生写法）。"""
    out = []
    for p in _trustroot.explicit_roots():
        pref = os.path.realpath(p).rstrip(os.sep) + os.sep
        if _s2d_hits_veto(pref):
            continue
        out.append(pref)
    return out


def _s2d_exempt_prefixes():
    """豁免前缀（迭代10-T2-fix：函数内惰性计算，根/显式根/env 变化在下次调用生效）。"""
    return (
        os.path.join(_hermes_root(), "cron", "output") + os.sep,
        os.path.join(_hermes_root(), "cache") + os.sep,
        "/tmp/",
        *_s2d_policy_prefixes(),
        # 2026-12-20 公开仓隐私清理：私有产出目录不再写死路径，改由显式可信根（trustroot.explicit_roots）
        #   或 HERMES_S2D_EXEMPT_EXTRA 注入；未设置时**不额外豁免任何目录** —— 方向偏严，不会放宽判定。
        *_s2d_extra_prefixes(),
    )


def __getattr__(name):
    """PEP 562 兼容层：旧名字按当前状态现算（不在 import 时固化）。"""
    if name == "_S2D_EXEMPT_PREFIXES":
        return _s2d_exempt_prefixes()
    if name == "_S2D_VETO_PREFIXES":
        return _s2d_veto_prefixes()
    raise AttributeError(name)




# 2026-12-25（迭代6-Q S1 环境不变性）：删掉上一版「仓在 /tmp 下就整体撤掉 '/tmp/' 前缀」的位置特判
#   ——那是模块级一刀切。现改为逐路径判定：仓树内路径不走 '/tmp/' 豁免（即使仓 clone 在 /tmp 下），
#   仓外 /tmp 豁免保持原语义。仓树边界由 rules/repotree.py 单一来源提供（含 realpath 防符号链接绕过）。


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
    if _s2d_hits_veto(path):
        return False
    # 迭代7-Q：仓树内路径**永不被 §2D 豁免** —— 不仅是 '/tmp/'，也覆盖 HERMES_S2D_EXEMPT_EXTRA 注入前缀、
    # 一次性 helper 单次/批量结果与 _EPH_STATE 缓存（仓内路径不因任何前缀/缓存/helper 返回 ephemeral 放行）。
    # 迭代8-R2b：仓树判定**先于**备份语义 —— 仓内 README.md.bak/.orig/~ 仍属仓内，不得因备份形状而免 §2D。
    if in_repo_tree(path):
        return False
    if _is_backup_artifact(path):
        return True
    if any(path.startswith(prefix) for prefix in _s2d_exempt_prefixes()):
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
