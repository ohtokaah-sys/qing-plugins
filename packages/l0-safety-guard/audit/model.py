"""audit.model — 审计/扫描模型调用 + 会话状态（S6 切片）。

源：__init__.py L1825-2170（蓝图区间 1865-2224；行号漂移，按符号匹配取当前 L189-534），
下文逐字节。取整段而非仅 1865+：L1825-1864 的 SCAN_* 常量/提示词是 S5 留在根部的审计序言，
按符号归属并入本模块。
依赖方向：paths.rules → audit.model，本模块不 import 根（无环）。
可变状态：TRIGGER_INDEX 为导入期一次性构建的 dict，之后只读，from-import 快照安全。
前向引用：无（_scan_url / LLM_SCAN_URL_DEFAULT 已在 paths.rules 落地）。
"""

import json
import os
import sqlite3
import time

try:
    import requests  # optional
except ImportError:  # pragma: no cover - 干净环境分支
    requests = None

from ..paths.rules import LLM_SCAN_URL_DEFAULT, _scan_url


# ═══════════════════════════════════════════════════════════════
# ⚡ 实时中断系统 — transform_llm_output hook
# ADR: kaah/决策记录/ADR_2026-06-21_中断系统重构.md
# 规则 7/8 新增（2026-06-21）：skill 路由歧义 + 话题结束检测
# ═══════════════════════════════════════════════════════════════

SCAN_TIMEOUT = 5
# 2026-11-23（DB-2214 F）：常量保留给旧引用；真正入口是 _scan_url()（支持 env 覆盖）。
LLM_CHAT_URL = LLM_SCAN_URL_DEFAULT
LLM_KEY = os.environ.get("LLM_API_KEY", "")
LOG_PATH = os.path.expanduser("~/.hermes/logs/interruption.log")
TRIGGER_INDEX_PATH = os.path.expanduser("~/.hermes/state/skill-trigger-index.json")
TOPIC_TREE_PATH = os.path.expanduser("~/.hermes/state/topic-tree.json")

# ── TRIGGER_INDEX 加载 ──
def _load_trigger_index():
    """启动时加载 skill-trigger-index.json。失败 → 返回空字典（规则 7 静默 skip）"""
    try:
        with open(TRIGGER_INDEX_PATH) as f:
            data = json.load(f)
        return data.get("domains", {})
    except Exception:
    # reason: trigger index 读不到返回空字典：审计按「无域规则」退化，漏的是附加审计项，不改变拦截裁决；索引缺失属需人工补齐项
        return {}

TRIGGER_INDEX = _load_trigger_index()

# ── 12 域描述（规则 7 Flash prompt 内嵌） ──
DOMAIN_DESCRIPTIONS = """- 写作与文档：写文章、写方案、写报告、写PPT、创作、润色
- 汇报与提案：向上汇报、战略方案、升维包装、演讲准备
- 分析审阅：多角度分析、文档/PPT分析、方案审计
- 翻译：中英互译、翻译
- 知识管理：收藏文章、搜索知识库、记笔记
- 人员与组织：资料整理、内容评估
- 运维部署：重启、备份、配置、系统管理
- 安全：凭据管理、注入防护、VPN
- AI能力：OCR、语音转写、长分析、深思
- 日常事务：账目整理、例行提醒
- 设计与方法：skill设计、方法论、脚本设计
- 工具自动化：文件接收、队列管理、IM 通道归档"""

SCAN_PROMPT = """你是用户的认知模式扫描器。扫描他最新消息，判断是否触发以下模式。

⚡ 有信号就触发，不犹豫。误触发成本极低（用户说\"不\"即可）。按正例反例判断，不要自己加阈值。

规则1：先亮底牌
触发：用户先给出判断/结论，然后用"你怎么看""你觉得"等征求分析
✅ "我觉得微服务架构更好，你怎么看？"
✅ "应该是权限问题吧，你觉得呢？"
❌ "你怎么看微服务架构？"（没先给判断）
❌ "我觉得他说的对"（没征求分析）

规则2：二分法简化
触发：把复杂问题压缩成非此即彼的二选一
✅ "要么全上DS，要么全上审计模型，没有第三条路"
✅ "这不是架构问题就是人的问题"
❌ "先选A还是B？"（正常选择）
❌ "是X而不是Y"（只是在区分概念）

规则3：无证伪条件
触发：做出高置信度判断，但没有提及任何会使判断失效的条件
✅ "这个方案肯定是唯一正确的"（无证伪）
✅ "绝对不可能出问题"
❌ "如果XX条件不成立，这个判断就不对"（已含证伪）

规则4：模型套人
触发：用一个框架/方法论僵硬地归类具体个人
✅ "他就是典型的ISTJ类型"
✅ "按七步拆解，她的行为说明她在第三层"
❌ "他是架构师"（常规角色描述）

规则5：美学掩盖逻辑
触发：用格言式/诗意语言替代逻辑论证
✅ "万物皆流——所以这个架构也会自然演化"（用哲学跳过了论证）
✅ "大道至简，不需要复杂设计"
❌ 引用诗词当氛围（不是论证）

规则6：未到人尘
触发：分析停在技术/系统层，未触及人的动机/权力/利益
✅ 分析了系统瓶颈但没问"为什么这个团队不配合"
❌ 纯技术分析（不涉及人的层面）

规则7：话题结束检测
仅在「当前有活跃话题树 + 树距今 ≥2 轮未更新」时扫描。无活跃树 → 整条跳过。
触发：用户消息仅含结束信号，不含任何其他指令词（"继续""下一个""改""写""嗯""OK"）
✅ "好"（独立消息，无其他内容）
✅ "先这样吧""可以了""完事了"
✅ "算了"（独立消息）
❌ "好，继续写"（含继续词→不触发）
❌ "好，改这里"（含指令→不触发）

返回JSON：
- 无触发：{{"triggered": []}}
- 触发：{{"triggered": ["规则1","规则3"]}}"""

RULES_REFERENCE = """规则1：⚡ 我先说我的判断，然后你对照你的
规则2：⚡ 只有这两个选项？有没有第三条路？
规则3：⚡ 这个判断在什么条件下会被证伪？
规则4：⚡ 你在用框架套这个人——他可能有不按框架出牌的一面？
规则5：⚡ 这句话很美——但它的操作含义是什么？
规则6：⚡ 技术分析很完整——人的动机呢？为什么这些人会这样做？
规则7：⚡ 话题树：话题结束了吗，是否关闭话题树？
规则S：⚡ 你要的是——（skill 路由）"""

# ── TAG_MAP：规则 → 本地 fast path ⚡ 文案构建 ──
# 规则 1-6 = Pro 确认后选文案
# 规则 7 = 从 TRIGGER_INDEX 本地构建域路由 ⚡
# 规则 8 = 固定文案
TAG_MAP = {
    "规则1": "⚡ 我先说我的判断，然后你对照你的",
    "规则2": "⚡ 只有这两个选项？有没有第三条路？",
    "规则3": "⚡ 这个判断在什么条件下会被证伪？",
    "规则4": "⚡ 你在用框架套这个人——他可能有不按框架出牌的一面？",
    "规则5": "⚡ 这句话很美——但它的操作含义是什么？",
    "规则6": "⚡ 技术分析很完整——人的动机呢？为什么这些人会这样做？",
    "规则7": "⚡ 话题树：话题结束了吗，是否关闭话题树？",
}

# ── 话题结束信号映射 ──
TOPIC_END_SIGNALS = {
    "算了": "放弃",
}

def _build_rule7_message(domains, index=None):
    """从 TRIGGER_INDEX 构建规则 7 的 ⚡ 路由文案"""
    if index is None:
        index = TRIGGER_INDEX
    if not index or not domains:
        return "⚡ 你要的是——\n\n→ 选一个域？"

    lines = ["💡 你要的是——", ""]
    for d in domains[:3]:  # 最多 3 个域
        skills = index.get(d, {})
        if not skills:
            continue
        features = []
        for skill_name, info in list(skills.items())[:2]:
            desc = info.get("desc", skill_name)
            # 只取核心特点（第一个破折号前的部分，或简短描述）
            short = desc.split("——")[0].split("—")[0].strip()
            if len(short) > 30:
                short = short[:30] + "…"
            features.append(short)
        lines.append(f"【{d}】{' / '.join(features) if features else ''}")

    lines.append("")
    lines.append("→ 选一个域？还是我展开某个域的选项？")
    return "\n".join(lines)


def _get_session_state(session_id):
    """检查当前 session 的状态标记（活跃 skill、话题树）"""
    state = {"has_active_skill": False, "has_active_tree": False, "tree_stale": False}
    if not session_id or str(session_id).startswith("cron_"):
        return state

    # 检查话题树
    state["has_active_tree"], state["tree_stale"] = _topic_tree_flags()

    return state


def _topic_tree_flags():
    """读话题树 → (有活跃树, 是否 ≥30 分钟未更新)；任何异常都保持 False。"""
    has_tree, stale = False, False
    try:
        if os.path.exists(TOPIC_TREE_PATH):
            with open(TOPIC_TREE_PATH) as f:
                tree = json.load(f)
            if tree.get("active") and tree.get("topics"):
                has_tree = True
                stale = _tree_is_stale(tree)
    except Exception:
    # reason: 同上：stale 标记写入失败时不动状态，巡检下次重试
        pass
    return has_tree, stale


def _tree_is_stale(tree):
    """活跃话题 ≥30 分钟未更新视为 stale（约 2-3 轮对话间隔）。"""
    active_id = tree["active"]
    topic = tree["topics"].get(active_id, {})
    updated = topic.get("updated_at", "")
    if not updated:
        return False
    try:
        from datetime import datetime, timezone, timedelta
        tz_cst = timezone(timedelta(hours=8))
        tree_time = datetime.fromisoformat(updated)
        now = datetime.now(tz_cst)
        # ≥30 分钟未更新视为 stale（约 2-3 轮对话间隔）
        if (now - tree_time).total_seconds() > 1800:
            return True
    except Exception:
    # reason: tree 时间戳读取失败不改 tree_stale：状态位维持上一次结论，避免用异常推出「新鲜」
        pass
    return False


def _inject_session_context(prompt, state):
    """在 Flash prompt 中注入 session 状态标记"""
    ctx_lines = []
    if state["has_active_skill"]:
        ctx_lines.append("当前 session 有活跃 skill 在运行。")
    if state["has_active_tree"]:
        if state["tree_stale"]:
            ctx_lines.append("当前有活跃话题树且 ≥30 分钟（约 2+ 轮）未更新。")
        else:
            ctx_lines.append("当前有活跃话题树，但刚更新过。")
    if ctx_lines:
        return prompt + "\n\n" + "\n".join(ctx_lines)
    return prompt


def _get_latest_user_message(session_id):
    # 2026-10-21 审查修（队列 8212a25c）：原实现 execute/fetchone 抛异常时走 except
    #   直接 return，db.close() 被跳过 ⇒ DB 锁/缺列反复触发会泄漏 fd。改 try/finally 必关。
    db = None
    try:
        db_path = os.path.expanduser("~/.hermes/state.db")
        db = sqlite3.connect(db_path)
        # 口径源: ~/.hermes/scripts/real_user_turn.py
        # role='user' 的行不全是用户消息——上下文压缩摘要也以 role='user' 落库；
        # 不排除它，这一轮就会拿摘要去扫 ⇒ 该轮用户的真实输入根本没进扫描（静默盲区）。
        row = db.execute(
            "SELECT content FROM messages WHERE session_id=? AND role='user' "
            "AND COALESCE(content,'') NOT LIKE '[CONTEXT COMPACTION%' AND COALESCE(content,'') NOT LIKE '[STILL IN PROGRESS%' AND COALESCE(content,'') NOT LIKE '[System note:%' AND COALESCE(content,'') NOT LIKE '[IMPORTANT: Background process %' AND COALESCE(content,'') NOT LIKE '[ASYNC DELEGATION BATCH COMPLETE%' AND COALESCE(content,'') NOT LIKE '[Your active task list was preserved%' AND COALESCE(content,'') NOT LIKE 'Gateway message origin%' AND COALESCE(content,'') NOT LIKE 'You just executed tool calls%' AND COALESCE(content,'') NOT LIKE '[ASYNC DELEGATION COMPLETE%' AND COALESCE(content,'') NOT LIKE '%reached the maximum number of tool-calling%' AND COALESCE(content,'') <> '' AND COALESCE(display_kind,'') <> 'internal_notification' "
            "ORDER BY id DESC LIMIT 1",
            (session_id,)
        ).fetchone()
        return row[0] if row else None
    except Exception:
    # reason: 取最近一条用户消息失败返回 None：审计缺上下文时不会误判为「已满足」，只会少一条证据，方向偏严
        return None
    finally:
        if db is not None:
            try:
                db.close()
            except Exception:
            # reason: 关闭 db 句柄失败不抛：句柄由进程退出回收，异常抛出会污染巡检结果
                pass


def _call_scan_model_flash(user_msg, timeout, session_state=None):
    """Phase 1 Flash 扫描，注入 session 状态上下文"""
    prompt = SCAN_PROMPT
    if session_state:
        prompt = _inject_session_context(prompt, session_state)
    return _call_scan_model(user_msg, "model-flash", timeout, system_prompt=prompt)


SKILL_ROUTING_SP = """你是 skill 路由判定器。判断用户消息是否触发路由歧义——即消息可匹配 ≥2 个不同功能域。

功能域（12个）：
- 写作与文档：写文章、写方案、写报告、写PPT、创作、润色
- 汇报与提案：向上汇报、战略方案、升维包装、演讲准备
- 分析审阅：多角度分析、文档/PPT分析、方案审计
- 翻译：中英互译、翻译
- 知识管理：收藏文章、搜索知识库、记笔记
- 人员与组织：资料整理、内容评估
- 运维部署：重启、备份、配置、系统管理
- 安全：凭据管理、注入防护、VPN
- AI能力：OCR、语音转写、长分析、深思
- 日常事务：账目整理、例行提醒
- 设计与方法：skill设计、方法论、脚本设计
- 工具自动化：文件接收、队列管理、IM 通道归档

有信号就触发，不犹豫。误触发成本极低。\n- 指令含动作词（写/改/翻译/分析/做/弄/查）+ 短/模糊 + 匹配 ≥2 域 → 触发
- 明确指令（如"重启gateway"只命中运维）→ 不触发
- 含详细描述 → 不触发
- 日常省略/评价/上下文延续 → 不触发

✅ "帮我写个东西" → ["写作与文档","汇报与提案"]
✅ "帮我翻译" → []（单域=不触发）
❌ "重启gateway" → []（单域）
❌ "帮我写一份30分钟的战略汇报方案" → []（含细节）

只返回JSON。无触发：{"domains":[]}
触发（≥2域）：{"domains":["域1","域2"]}"""


def _skill_routing_prompt(user_msg):
    """构建 skill 路由 Flash 扫描 prompt"""
    return f"""这条消息触发 skill 路由歧义吗？
「{user_msg}」

如果触发（≥2 个功能域），返回 {{"domains": ["域1","域2"]}}
如果不触发（0-1 个域），返回 {{"domains": []}}"""


V4_CONFIRM_PROMPT = """你是用户的认知模式确认器。初扫已识别以下规则可能触发。
你的任务：逐条确认是否真的触发，而非重新扫描。
确认触发 → 输出该条规则对应的 ⚡ 文案（必须从 RULES_REFERENCE 中选择，不可自创）。
不触发 → 跳过。
输出格式：{"tags": ["⚡ ..."]}"""


def _call_scan_model(user_msg, model, timeout, system_prompt=None, response_field="triggered"):
    if not LLM_KEY:
        return {"error": "no_api_key"}
    sp = system_prompt if system_prompt else SCAN_PROMPT
    try:
        resp = requests.post(
            _scan_url(),
            headers={
                "Authorization": f"Bearer {LLM_KEY}",
                "Content-Type": "application/json",
            },
            json={
                "model": model,
                "messages": [
                    {"role": "system", "content": sp},
                    {"role": "user", "content": user_msg},
                ],
            },
            timeout=timeout,
        )
        if resp.status_code != 200:
            return {"error": f"http_{resp.status_code}"}
        body = resp.json()
        msg = body.get("choices", [{}])[0].get("message", {})
        content = msg.get("content", "") or msg.get("reasoning_content", "")
        content = content.strip()
        if content.startswith("```"):
            parts = content.split("\n")
            if len(parts) >= 3:
                content = "\n".join(parts[1:-1])
        result = json.loads(content)
        if not isinstance(result, dict) or response_field not in result:
            return {"error": "parse_failed"}
        if isinstance(result[response_field], str):
            result[response_field] = [result[response_field]]
        return result
    except requests.Timeout:
        return None
    except Exception:
    # reason: 调用失败返回显式 {error: call_failed}：上层按错误呈现，不当成空态
        return {"error": "call_failed"}


def _v4_prompt(triggered_rules, user_msg):
    rules_text = ", ".join(triggered_rules)
    return f"""扫描用户最新消息，只判以下规则：{rules_text}
最新消息：「{user_msg}」
规则文案参考（必须使用以下文案，不可自创）：
{RULES_REFERENCE}
逐条判，确认触发→输出该条的⚡文案，不触发→跳过。
{{"tags": ["⚡ ..."]}}"""


def _log_scan(session_id, outcome, triggered, tags, scan_model="pro"):
    try:
        os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
        entry = json.dumps({
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "session_id": str(session_id),
            "outcome": outcome,
            "triggered": triggered or [],
            "tags": tags or [],
            "scan_model": scan_model,
        })
        with open(LOG_PATH, "a") as f:
            f.write(entry + "\n")
    except Exception:
    # reason: 写 audit 日志失败不抛：审计写盘属旁路，失败只在下次巡检补
        pass
