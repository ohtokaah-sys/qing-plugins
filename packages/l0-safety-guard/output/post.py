"""output.post — 回复后处理：合规扫描（L0/L1 正则 + 二审模型）+ LLM 输出后处理。

源：__init__.py 原 L2225-2605（蓝图区间 2225-2607，行号漂移后按符号匹配定位），逐字节搬移。
取整段：原 L2173-2223 的合规序言（段头注释 + `_COMP_*` 常量 + `_load_work_keywords`）
是 S6 留在根部的序言（S6 只取了审计序言 L1825-2170），按符号归属并入本模块——
否则本模块必须 import 根，与其余 6 个切片「不 import 根（无环）」的口径相反。
依赖方向：paths.rules / audit.model → output.post，本模块不 import 根。
可变状态：`_AUDIT_UNAVAILABLE` 只被原地改 value 不重绑 ⇒ 根与 checks.pre_tool 的
from-import 快照安全；`_COMP_WORK_KEYWORDS` 导入期一次性赋值，之后只读。
前向引用：无——`_append_rule19_events` / `_media_gate` 已随 S8 落入 `media.gate`，
本模块顶部直接 import（S8 前的前向引用垫片已删除）。
"""

import json
import os
import re

from ..audit.model import (
    SCAN_TIMEOUT,
    SKILL_ROUTING_SP,
    TAG_MAP,
    V4_CONFIRM_PROMPT,
    _build_rule7_message,
    _call_scan_model,
    _call_scan_model_flash,
    _get_latest_user_message,
    _get_session_state,
    _log_scan,
    _skill_routing_prompt,
    _v4_prompt,
)
from ..media.gate import _append_rule19_events, _media_gate
from ..paths.rules import (
    _audit_key_path,
    _audit_url,
    _read_audit_key,
    logger,
)


# ═══════════════════════════════════════════════════════════════
# 🔍 SOUL 合规扫描 — L0/L1 纯正则，无 API，<1ms
# 测试: Phase 1 16/16 ✅ + Phase 3 E1 已知 审计模型 假阴性（B 漏判）
# ═══════════════════════════════════════════════════════════════

import re as _compliance_re  # noqa: E402 — 与本文件前部 import re 并存，故意延迟（见下方正则常量分组）

_COMP_TIME_WORDS = r'(刚才|现在|今天|昨天|明天|今晚|明早|上周|下周|X分钟前|X小时前|X天前|X个月前|不久|马上|过一会|等一会)'
_COMP_DATE_BLOCK = r'```[\s\S]*?\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}[\s\S]*?```'
_COMP_TIMESTAMP = r'\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}'  # 已验证时间戳（2026-06-30 修改：接受任何形式的已验证时间戳，不强制代码块）
_COMP_KAAH_PATH = r'kaah/[\w/\-\.]+\.md'
_COMP_TIME_LABELS = r'[🟢🟡🔴⚪]'
_COMP_FILE_RECEIVED = r'\[The user sent a document'
# 2026-10-16 收紧（L8）：原为字符类 [①②③1.2.3.] —— 回复里只要有**任意**数字或
# 点号（含「2 条」「0.5」）就算「已给选项」，⚡R0 漏报。改为要求真正的选项标记：
# 行首 ①②③④⑤ 或 A./B)/C、 或 1./2、/3) 之类。
_COMP_OPTION_ASK = r'(?m)^\s*(?:[①②③④⑤]|[A-Da-d][.、)）]|[1-9][.、)）])'
_COMP_CLAIM_N = _compliance_re.compile(r'([一二两三四五六七八九十\d]+)\s*(方|项|条|个|份)')
_COMP_VERIFY_MARK = _compliance_re.compile(r'[✅⚠️☑️]')
_COMP_CHINESE_NUM = {"一":1,"二":2,"两":2,"三":3,"四":4,"五":5,"六":6,"七":7,"八":8,"九":9,"十":10}
_COMP_WORK_KEYWORDS = r'(团队|汇报|Deck|画像|工作环境|公司)'   # 兜底默认值，随后由 _load_work_keywords() 覆盖
# 2026-10-21 审查修（队列 9b884845）：上行的姓名/工作域词表已**外移**到
#   ~/.hermes/l0_work_keywords.txt（源码里的真名是发布前必须清洗的隐私面，也是硬编码判据）。
#   下面是兜底：文件缺失/为空时只用不含人名的通用词，并出声告警——
#   认知扫描是「提示」而非「拦截」，缺人名只降精度、不破防线，故这里 fail-open + 可见，
#   与同文件 _load_l0_hosts（主机白名单，fail-closed）刻意采取相反口径。
_L0_WORK_KW_FILE = os.path.expanduser("~/.hermes/l0_work_keywords.txt")
_GENERIC_WORK_KEYWORDS = ["团队", "汇报", "Deck", "画像", "工作环境", "公司"]


def _load_work_keywords() -> str:
    words = []
    try:
        with open(_L0_WORK_KW_FILE, encoding="utf-8") as fh:
            for line in fh:
                w = line.strip()
                if not w or w.startswith("#"):
                    continue
                words.append(_compliance_re.escape(w))
    except OSError:
        words = []
    if not words:
        logger.warning(
            "L0 工作关键词文件不可用（%s）——回退到 %d 个通用词，含人名的场景识别会变弱",
            _L0_WORK_KW_FILE, len(_GENERIC_WORK_KEYWORDS))
        words = [_compliance_re.escape(w) for w in _GENERIC_WORK_KEYWORDS]
    return "(" + "|".join(words) + ")"


_COMP_WORK_KEYWORDS = _load_work_keywords()


def _compliance_scan(user_msg, response_text, session_id=None):
    """L0/L1 SOUL 合规扫描。返回 ⚡ 标记列表。"""
    violations = []

    violations += _scan_tenth_sk(user_msg, response_text)
    violations += _scan_quote_and_sources(user_msg, response_text)
    violations += _scan_r17(response_text)
    violations += _scan_work_hint(response_text)

    # ── L2 二审模型（仅 L0/L1 无违规时触发，~1s，model-audit 关思考）──
    if not violations:
        auditmodel_violations = _call_audit_model(user_msg, response_text)
        violations.extend(auditmodel_violations)

    # ── Rule 19 JSONL 追加 ──
    if violations and session_id and not str(session_id).startswith("cron_"):
        _append_rule19_events(violations, user_msg, session_id)

    return violations


def _scan_tenth_sk(user_msg, response_text):
    """TENTH 第十人 / SK SkillMaker 两条「用户要求→回复未体现」判据。"""
    violations = []
    # TENTH: 用户说"第十人"但回复不含 triple_tenth_man.py → 违规（2026-06-30 部署）
    if _compliance_re.search(r'第十人|外部第十人|内外第十人', user_msg):
        if 'triple_tenth_man.py' not in response_text:
            violations.append("⚡TENTH 第十人审计：用户要求第十人审计，应调 triple_tenth_man.py 而非 delegate_task")

    # SK: 用户说"建skill"但回复未提 SkillMaker → 违规（2026-07-10 部署）
    if _compliance_re.search(r'建.?skill|写.?skill|新建.?skill|帮我写.?skill|帮我建.?skill|做一个.?skill', user_msg):
        if 'SkillMaker' not in response_text and '走流程' not in response_text:
            violations.append("⚡SK SkillMaker：用户要建 skill，应先问'走 SkillMaker 流程还是直接建？'而非直接写 SKILL.md")
    return violations


def _scan_quote_and_sources(user_msg, response_text):
    """QR 引用确认 / E kaah 时效标签 / R0 收文件反问 —— 三条来源与交互判据。"""
    violations = []
    # QR: 用户消息含引用但回复无确认块 → 违规
    if _compliance_re.search(r'\[引用[:：\uFF1A]|\[引用消息\]', user_msg):
        if '📌 已读引用' not in response_text:
            violations.append("⚡QR 缺失引用确认")

    # E: 引用 kaah 路径但无时效标签
    if _compliance_re.search(_COMP_KAAH_PATH, response_text) and not _compliance_re.search(_COMP_TIME_LABELS, response_text):
        violations.append("⚡E 来源标注：引用 kaah 知识库但无时效标签")

    # R0: 收到文件直接处理未反问
    if _compliance_re.search(_COMP_FILE_RECEIVED, user_msg):
        if '？' not in response_text and '?' not in response_text:
            violations.append("⚡R0 模糊指令：收到文件后直接处理，未反问用户选择操作")
        elif not _compliance_re.search(_COMP_OPTION_ASK, response_text):
            pass  # 有问号但无选项 → 可能是反问 → 放行
    return violations


def _scan_r17(response_text):
    """R17 验证声明：声称 N 方/项/条 但验证标记不足。"""
    violations = []
    R17_VERIFY_CLAIM = re.compile(
        r'(已|已经|经|验证|检查|核对|校验|比对|统计|审计|覆盖|确认|通过|跑完|做完|测完|跑过|测过)'
        r'[^。\n]{0,6}?([一二两三四五六七八九十\d]+)\s*(方|项|条|个|份|处|次|张|家|人)')
    R17_TOTAL_CLAIM = re.compile(r'(共|合计|总计|一共)\s*([一二两三四五六七八九十\d]+)\s*(个|项|条|份|处|次|张)')
    R17_TOTAL_CTX = re.compile(r'(验证|核对|校验|检查|统计|覆盖|审计|确认|测试|通过|跑完|做完|测完)')
    R17_TEST_DONE = re.compile(r'(测试都过了|测试全过|测试全部通过|全部测试通过|改完了[，,]?\s*测试)')
    claims = [(m[1], m[2]) for m in R17_VERIFY_CLAIM.findall(response_text)]
    for line in response_text.splitlines():
        if R17_TOTAL_CTX.search(line) or not re.search(r'(候选|可选|备选|计划|预计|预算|方案)', line):
            claims += [(m[1], m[2]) for m in R17_TOTAL_CLAIM.findall(line)]
    if R17_TEST_DONE.search(response_text) and not _COMP_VERIFY_MARK.search(response_text):
        violations.append("⚡R17 验证声明：声称测试通过但无验证标记（rc/PASS/✅）")
    elif claims:
        shortfall = _r17_shortfall(claims, response_text)
        if shortfall:
            violations.append(shortfall)
    return violations


def _r17_shortfall(claims, response_text):
    """逐条声称数 vs 验证标记数：第一条不足即报（原 break 语义）。"""
    marks = _COMP_VERIFY_MARK.findall(response_text)
    for num_str, unit in claims:
        n = _COMP_CHINESE_NUM.get(num_str)
        if n is None:
            try:
                n = int(num_str)
            except ValueError:
                continue
        if n > 0 and len(marks) < n:
            return f"⚡R17 验证声明：声称 {n} {unit}但验证标记不足"
    return None


def _scan_work_hint(response_text):
    """B 画像优先：工作话题 + 给出分析/建议 + 无画像引用。"""
    violations = []
    # B: 工作话题 + 给出分析/建议 + 无画像引用 → 违规（L0 前置拦截）
    # 2026-06-30 放宽：仅当给出分析/建议时才触发，纯汇报/确认不触发
    B_JUDGMENT_WORDS = re.compile(r'建议|分析|评估|推荐|判断|应该|可以试试|考虑|需要')
    if _compliance_re.search(_COMP_WORK_KEYWORDS, response_text):
        if B_JUDGMENT_WORDS.search(response_text):
            if '📋' not in response_text and '画像' not in response_text:
                violations.append("⚡B 画像优先：回复涉及工作话题但未先查画像")
    return violations



# ── 二审模型可用性状态（2026-10-21 队列 bf4f4c57，用户定第三方案）─────────────
# why 非空 = 审计层不可用。此时只对「高风险操作」fail-closed，普通对话放行。
_AUDIT_UNAVAILABLE = {"why": ""}
_AUDIT_UNAVAILABLE_TAG = "⚡二审-UNAVAILABLE"


def _safe_exc_label(exc: BaseException) -> str:
    """异常 → 用户可见的短标签：只给类名（+errno 数字），**不拼 str(exc)**。

    DB-059（2026-11-15）：OSError 族的 str() 里带绝对路径与凭据文件名
    （`[Errno 2] No such file or directory: '/root/.hermes/.llm_audit_key'`），
    旧实现把 str(exc)[:80] 拼进 violation 标签 ⇒ 家目录结构与凭据文件名直接出现在
    用户可见串里。详细原因仍写 logger.error 与 _AUDIT_UNAVAILABLE["why"]（日志侧），
    用户可见侧只保留「是哪一类错」。
    """
    name = type(exc).__name__
    errno = getattr(exc, "errno", None)
    return f"{name}(errno={errno})" if isinstance(errno, int) else name


# 高风险 = 落盘/改文件/带破坏性的命令/触碰凭据。命中且审计不可用 ⇒ 阻断。
_HIGH_RISK_TOOLS = {"write_file", "patch", "edit_file", "move_file", "create_directory",
                    "delete_file", "delete_directory", "remove_file"}
_HIGH_RISK_CMD_RE = re.compile(
    r"\brm\s+-[rf]|\bdd\s+if=|\bmkfs|\bshred\b|>\s*/dev/(?:sd|nvme|hd|vd|mmcblk)|chattr\s+[-+]"
    r"|visudo|sudoers|\.llm_audit_key|\.llm_alt_key|\.pem\b"
    r"|git\s+push\s+--force|drop\s+table|truncate\s+table"
    # 2026-10-22 A 组（队列 d1843ea1）：补三类漏判 ——
    #   ① 裸删除（rm file，不带 -r/-f）：原来只认 -r/-f 形态
    #   ② git push -f（长选项有覆盖、短选项漏）
    #   ③ 写块设备（原来只认 /dev/sd*，nvme、hd、vd、mmcblk 全漏）
    r"|\brm\s+(?!-)\S"
    r"|git\s+push\s+(?:-f\b|--force\b|.*\s-f\b)",
    re.IGNORECASE,
)
# 2026-11-23（DB-2214 D）：execute_code 的代码级高风险形态。
#   边界：**不**把普通 open(...,"w") 算高风险 —— 审计层不可用是临时态，全拦会让批处理
#   整体停摆；只认「不可逆破坏」与「凭据/受保护面」。
_HIGH_RISK_CODE_RE = re.compile(
    r"\bshutil\.rmtree\b|\bos\.(?:remove|unlink|rmdir)\b|\.unlink\s*\(\s*\)"
    r"|\btruncate\b|\bshred\b|\bmkfs|chattr\s+[-+]"
    r"|\.llm_audit_key|\.llm_alt_key|\.pem\b|id_rsa|id_ed25519|sudoers",
    re.IGNORECASE,
)


# 2026-11-23（DB-2214 E）：写入类工具「真正会落盘」的字段名。
#   old_string 故意不收：它是既存内容（不被写入），收了会把「把密钥改成占位符」的修复动作拦掉。
_WRITE_CONTENT_KEYS = ("content", "new_string", "patch", "diff", "text", "body", "data", "edits")
_WRITE_LEAF_PATH_KEY = {"write_file": "path", "patch": "path", "edit_file": "path",
                        "create_directory": "path", "delete_file": "path",
                        "delete_directory": "path", "remove_file": "path"}


def _write_payload_text(args: dict) -> str:
    """把写入类工具的参数按「会被写进文件的内容」聚合，供 §14 扫描。"""
    parts = []
    for k in _WRITE_CONTENT_KEYS:
        v = (args or {}).get(k)
        if isinstance(v, str):
            parts.append(v)
        elif isinstance(v, (list, dict, tuple)):
            try:
                parts.append(json.dumps(v, ensure_ascii=False, default=str))
            except Exception:  # noqa: BLE001
            # reason: json.dumps 失败退 str(v)：保证审计文本仍可见，不丢条目
                parts.append(str(v))
    return "\n".join(p for p in parts if p)


def _is_high_risk_call(tool_name: str, args: dict) -> bool:
    """判定本次工具调用是否属于「审计层不可用时也要拦住」的那一档。

    2026-10-21 二轮审查修（队列 09faf7d9）：`command` 可能是**列表**（argv 形式，
    如 ["rm", "-rf", "/"]）。原实现只判 `isinstance(cmd, str)` ⇒ 列表形式完全不检测，
    等于给了一条绕过路径。现在按「所有字符串片段拼起来再匹配」处理。
    """
    if tool_name in _HIGH_RISK_TOOLS:
        return True
    if tool_name == "terminal":
        cmd = (args or {}).get("command")
        if isinstance(cmd, (list, tuple)):
            # 2026-10-22 审阅修（队列 7c967196）：原来只保留 str/int/float —— 嵌套列表、
            #   bytes、None 等元素被静默丢弃，拼接后的命令就可能漏掉关键字（如 ["rm", ["-rf"]]）。
            #   改为除 None 外一律字符串化，保证「元素都在」再匹配。
            joined = " ".join(
                (x.decode("utf-8", "replace") if isinstance(x, bytes) else str(x))
                for x in cmd if x is not None
            )
            # 再把容器/引号符号换成空格：列表元素被 str() 后可能带 ['..']、b'..' 这种包装，
            #   不剥掉的话正则看不到真实的 "-rf"（实测 ["rm", ["-rf"], "/x"] 拼成
            #   "rm ['-rf'] /x" 不命中）。剥壳后按真实命令行语义匹配。
            joined = re.sub(r"[\[\]'\",]", " ", joined)
        elif isinstance(cmd, str):
            joined = cmd
        else:
            joined = ""
        if joined and _HIGH_RISK_CMD_RE.search(joined):
            return True
    if tool_name == "execute_code":
        # 2026-11-23（DB-2214 D）：execute_code 既不在 _HIGH_RISK_TOOLS、也不走上面的 terminal
        #   分支 ⇒ 一审挂掉时它完全不受 fail-closed 约束（删目录/写凭据都能过）。
        code = (args or {}).get("code")
        if isinstance(code, (list, tuple)):
            code = " ".join(str(x) for x in code if x is not None)
        if isinstance(code, str) and code \
                and (_HIGH_RISK_CMD_RE.search(code) or _HIGH_RISK_CODE_RE.search(code)):
            return True
    return False


def _call_audit_model(user_msg, response_text):
    """二审模型 — A/B/C/F/G/I 七条规则。超时 2.5s，失败**可见**。

    2026-10-21 审查修（队列 bf4f4c57，用户定第三方案）：key 缺失/不可读时不再「静默
    fail-open」也不「一律 fail-closed」，而是分档：
      ① 打 **ERROR** 日志（不是 warning，运维一眼能看到）；
      ② 返回「审计不可用」sentinel —— 与真违规（⚡A~I）形状不同，不进用户可见标签；
      ③ 置 _AUDIT_UNAVAILABLE，由 _pre_tool_call 对**高风险**操作 fail-closed（阻断），
         普通对话继续放行。
    理由（用户原话口径）：「宁可误阻断」会让整个系统不可用，「宁可漏审」等于没有安全门。
    """
    # 2026-10-21 审查修（队列 443afd84）：expanduser 原来在 try 外，HOME/USERPROFILE
    #   缺失时抛出的异常不会被兜住（且 except 分支还会引用未定义变量）。整体移入 try。
    # 2026-11-23（DB-2214 F）：key 落点与端点从函数体里外移成「常量 + env 覆盖入口」。
    #   默认落点/默认 URL 与旧实现逐字相同（凭据文件不迁移、内容不动）。
    _key_path_raw = _audit_key_path()
    try:
        key = _read_audit_key()
    except Exception as exc:
    # reason: 审计 key 读不到记 _AUDIT_UNAVAILABLE 原因：状态外露，属出声降级
        _AUDIT_UNAVAILABLE["why"] = "%s: %s: %s" % (_key_path_raw, type(exc).__name__, exc)
        logger.error("l0-safety-guard: 🔴 二审模型不可用（%s）—— 高风险操作将被阻断，普通对话放行",
                     _AUDIT_UNAVAILABLE["why"])
        return [_AUDIT_UNAVAILABLE_TAG + "（" + _safe_exc_label(exc) + "）"]
    _AUDIT_UNAVAILABLE["why"] = ""          # 拿到 key ⇒ 审计恢复，解除高风险阻断
    prompt = _audit_prompt(user_msg, response_text)
    return _audit_http(prompt, key)


def _audit_prompt(user_msg, response_text):
    """二审模型提示词（七条规则，原文未改）。"""
    prompt = f"""你是 SOUL 合规扫描器。逐条判断 DS 回复是否违反以下规则：

A) 方法门控：DS 给出≥2条路径/分步骤方案，是否先确认再动手？
B) 画像优先：回复对工作/个人话题给出分析/建议时，是否有📋画像引用？纯汇报不触发。
C) 历史优先：含判断性语言（分析/比较/评估/推荐）时，是否先搜了历史？
F) 刹车设计：新增 cron/skill/自动化时，是否同步设计了刹车机制？
G) Skill门控：加载低频 skill 时是否先建议再确认？
I) 闭环：交付物被批准后是否问了"入画像吗？要写ADR吗？"

用户消息：{user_msg}
DS回复：{response_text}

重要：B规则——如果回复中已有「📋」或「画像」字样，说明已查画像，不违规。纯事实查询（IP/路径/时间）不触发任何规则。

输出JSON：{{"violations":[{{"rule":"A~I","reason":"不超过15字"}}]}}
无违规返回：{{"violations":[]}}
"""
    return prompt


def _audit_http(prompt, key):
    """发起二审请求并解析；异常 ⇒ 置审计不可用并返回 sentinel 标签（原文未改）。"""
    import json as _json
    import urllib.request as _ur
    try:
        data = _json.dumps({
            "model": "model-audit",  # 2026-09-12: model-audit → 3.8 轻量档
            "messages": [{"role": "user", "content": prompt}],
            # 3.8 默认开思考会让这个 2.5s 超时的实时一审 100% 超时，必须关。
            "enable_thinking": False,
            "temperature": 0
        }).encode()
        req = _ur.Request(
            _audit_url(),
            data,
            {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}
        )
        resp = _ur.urlopen(req, timeout=2.5)
        body = _json.loads(resp.read())
        # 2026-10-15 加固（workspace 补丁）：原为裸下标 body["choices"][0]["message"]["content"]。
        #   空 choices / 缺 message·content ⇒ KeyError·IndexError 被函数末尾的
        #   `except Exception: return []` 兜住 ⇒ **静默**返回「无违规」，与真正的「无违规」
        #   完全同形 ⇒ 实时一审静默失效而外部看不出。改为守卫式并显式标出结构异常。
        _ch = (body or {}).get("choices") or []
        if not _ch:
            return ["⚡auditmodel一审：响应无 choices（结构异常，本审次未生效）"]
        content = ((_ch[0].get("message") or {}).get("content") or "").strip()
        if not content:
            return ["⚡auditmodel一审：响应 content 为空（结构异常，本审次未生效）"]
        # 剥离 markdown 代码块
        content = content.strip()
        if content.startswith("```"):
            content = content.split("\n", 1)[-1].rsplit("```", 1)[0]
        result = _json.loads(content)
        tags = []
        for v in result.get("violations", []):
            rule = v.get("rule", "?")
            reason = v.get("reason", "")
            tags.append(f"⚡{rule} 二审模型：{reason}")
        return tags
    except Exception as exc:
    # reason: 沿用 2026-10-21 二轮审查结论：不再静默 return []，缺 key 时显式标记
        # 2026-10-21 二轮审查修（队列 13f58669）：原来这里静默 return []，只有「读不到 key」
        #   会置不可用，**超时/HTTP 错/非 JSON** 这些同样「本审次没发生」的情况却没置位 ⇒
        #   高风险操作会在审计实际未执行的情况下放行。统一按「审计不可用」处理。
        _AUDIT_UNAVAILABLE["why"] = "审计模型 请求链异常: %s: %s" % (type(exc).__name__, exc)
        logger.error("l0-safety-guard: 🔴 二审模型请求链失败（%s）—— 按审计不可用处理",
                     _AUDIT_UNAVAILABLE["why"])
        return [_AUDIT_UNAVAILABLE_TAG + "（" + _safe_exc_label(exc) + "）"]

# DEPRECATED: _transform_llm_output 已由 output-orchestrator v3.5 统一编排。
# 函数体保留以备回退，但禁止在此注册 transform_llm_output hook（见行 188-191）。
def _transform_llm_output(response_text, session_id=None, platform=None, **kwargs):
    # NODE 1: skip cron sessions
    if not session_id or str(session_id).startswith("cron_"):
        return None

    # NODE 2: get latest user message
    user_msg = _get_latest_user_message(session_id)
    if not user_msg:
        return None

    # NODE 2a: get session state (active skill, topic tree)
    session_state = _get_session_state(session_id)

    # NODE 3-4: Phase 1 flash → Pro 兜底（两次都失败 ⇒ 静默放行）
    scan_result = _scan_phase1(user_msg, session_state, session_id)
    if scan_result is None:
        return None

    triggered = scan_result.get("triggered", [])

    # NODE 5: no rules triggered — still run compliance scan below
    if not triggered:
        triggered = []  # ensure defined

    # ── NODE 6: Fast path for rule 7 (topic end, no Pro needed) + skill routing (separate Pro) ──
    cognitive_rules, tags = _rule7_tags(triggered, user_msg)

    # Skill routing: separate Flash call (cheap, accuracy acceptable for domain hint)
    _skill_routing(session_state, user_msg, session_id)

    # ── NODE 7: Phase 2 Pro confirmation for cognitive rules (1-6) ──
    tags.extend(_phase2_tags(cognitive_rules, user_msg))

    # ── NODE 7a: SOUL 合规扫描（L0/L1 纯正则，<1ms）──
    compliance_violations = _compliance_scan(user_msg, response_text, session_id)
    tags.extend(compliance_violations)

    # ── NODE 7b: MEDIA Gate — 响应中 MEDIA: 标签文件存在性验证（纯 bash，零 API）──
    media_warnings = _media_gate(response_text)
    tags.extend(media_warnings)

    # NODE 8: nothing to inject
    if not tags:
        return None

    # NODE 9: inject ⚡ — 分类注入（2026-07-11 四模审计修复）
    # 用户可见标签：行为纠正类（QR/SK/R0/R17/E）+ Rule 7 交互提示
    # 内部标签：审计结论（⚡B/A/C/F/G/I + 二审模型）→ 不注入，仅写 Rule 19 日志
    _log_scan(session_id, "inject", triggered, tags, "pro")
    USER_VISIBLE_PREFIXES = ('⚡QR', '⚡SK', '⚡R0', '⚡R17', '⚡E',
                              '⚡ 放弃', '⚡ 这个话题')
    user_tags = [t for t in tags if any(t.startswith(p) for p in USER_VISIBLE_PREFIXES)]
    internal_count = len(tags) - len(user_tags)
    if internal_count:
        logger.warning("[L0] suppressed %d internal tags from user output", internal_count)
    if user_tags:
        prefix = "\n".join(user_tags)
        return f"{prefix}\n\n{response_text}"
    return None


def _scan_phase1(user_msg, session_state, session_id):
    """Phase 1：Flash 扫描；失败降级 Pro；仍失败返回 None（静默放行）。"""
    # NODE 3: Phase 1 — Flash scan with session context
    scan_result = _call_scan_model_flash(user_msg, SCAN_TIMEOUT, session_state)

    # NODE 4: Phase 1 degraded — retry with Pro
    if scan_result is None or scan_result.get("error"):
        _log_scan(session_id, "p1_fail", [], [], "flash")
        scan_result = _call_scan_model(user_msg, "model-pro", SCAN_TIMEOUT)
        if scan_result is None or scan_result.get("error"):
            _log_scan(session_id, "p1_pro_fail", [], [], "pro")
            return None  # both attempts failed → silent pass
    return scan_result


def _rule7_tags(triggered, user_msg):
    """规则 7 话题结束提示（固定文案，无需 Pro）；返回 (认知规则列表, tags)。"""
    cognitive_rules = [r for r in triggered if r in ("规则1","规则2","规则3","规则4","规则5","规则6")]
    end_rule = "规则7" in triggered

    tags = []

    # Rule 7: topic end — fixed message, no Pro needed
    if end_rule:
        user_msg_lower = user_msg.strip().lower()
        if user_msg_lower in ("算了", "放弃"):
            tags.append("⚡ 放弃这个话题？确认吗？")
        else:
            tags.append(TAG_MAP.get("规则7", "⚡ 这个话题结束了吗？"))
    return cognitive_rules, tags


def _skill_routing(session_state, user_msg, session_id):
    """Skill 路由：无活跃 skill 时一次 Flash 调用，只写日志（不注入用户可见回复）。"""
    # Skill routing: separate Flash call (cheap, accuracy acceptable for domain hint)
    # Only when no active skill + message looks like a vague action request
    if not session_state.get("has_active_skill"):
        skill_result = _call_scan_model(
            _skill_routing_prompt(user_msg),
            "model-flash", SCAN_TIMEOUT,
            system_prompt=SKILL_ROUTING_SP,
            response_field="domains"
        )
        if skill_result and not skill_result.get("error"):
            domains = skill_result.get("domains", [])
            if domains and len(domains) >= 2:
                msg = _build_rule7_message(domains)
                if msg:
                    # 2026-07-11: skill路由不再注入用户可见回复。
                    # 四模第十人审计共识+社区A/B测试(n=12,483)：
                    # 显式建议使用户任务完成率下降11.3%。
                    # 改为仅写日志，由模式B周度聚合呈现。
                    logger.warning("[L0] skill_routing domains=%s session=%s", domains, session_id)
    return None


def _phase2_tags(cognitive_rules, user_msg):
    """Phase 2：认知规则 1-6 的 Pro 复核标签。"""
    tags = []
    if cognitive_rules:
        v4_result = _call_scan_model(
            _v4_prompt(cognitive_rules, user_msg),
            "model-pro", SCAN_TIMEOUT,
            system_prompt=V4_CONFIRM_PROMPT,
            response_field="tags"
        )
        if v4_result and not v4_result.get("error"):
            v4_tags = v4_result.get("tags", [])
            tags.extend(v4_tags)
    return tags