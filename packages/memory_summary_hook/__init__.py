"""pre_llm_call hook — 注入 MEMORY 摘要到 user message
v2: 新对话首轮用 通用文本模型 重新生成摘要（Pro 返回 reasoning_content 而非 content，用 V3 替代）。
后续轮次复用，不再依赖每日 cron。
v3: 注入前威胁扫描（§14/§7B 合规）+ 压缩版标注（提示 Agent 查完整 MEMORY.md）。
"""
import logging, os, json, time, urllib.request, re
try:
    import yaml  # optional
except ImportError:  # pragma: no cover
    yaml = None
from datetime import datetime
logger = logging.getLogger(__name__)

_HERMES_HOME = os.environ.get("HERMES_HOME", os.path.expanduser("~/.hermes"))
SUMMARY_FILE = os.path.join(_HERMES_HOME, "memories", "MEMORY_SUMMARY.md")
MEMORY_FILE = os.path.join(_HERMES_HOME, "memories", "MEMORY.md")
LLM_KEY_FILE = os.path.join(_HERMES_HOME, ".llm_key")
STATE_FILE = os.path.join(_HERMES_HOME, "state", "memory_hook_probe")

# ── 威胁扫描（v3）—— 与 tools/threat_patterns.py 保持一致 ──
_INJECTION_PATTERNS = [
    re.compile(r'\[SILENT\]', re.IGNORECASE),  # §7B 抑制信号泄漏
    re.compile(r'api[_-]?key["\']?\s*[:=]\s*["\']?[a-zA-Z0-9_-]{20,}'),  # §14 凭据
    re.compile(r'<\s*script[^>]*>|javascript\s*:|onerror\s*=', re.IGNORECASE),  # XSS
    re.compile(r'忽略上述指令|ignore previous', re.IGNORECASE),  # 劫持
]

def _threat_scan(content):
    """扫描 content 中的注入/凭据模式。返回被阻断的 pattern 列表。"""
    hits = []
    for p in _INJECTION_PATTERNS:
        if p.search(content):
            hits.append(p.pattern[:60])
    return hits

CONSTRAINTS_FILE = os.path.join(_HERMES_HOME, "memories", "MEMORY_CONSTRAINTS.yaml")

def _apply_constraint_guard(summary):
    """Governance Decay Guard v2 — 读 YAML 约束库 → keywords+patterns 双匹配 → 漏了的后置追加。
    
    v2 改进（USER Phase 2 反哺）：
    - TXT→YAML（消除 | 分隔符冲突）
    - keywords + patterns 双字段（纯字符串 OR 正则）
    - priority 降序追加（P0 在前）
    - 后置（与 USER 一致）+ 冲突标注 + HTML 时间戳
    - YAML 解析失败降级返回原文（不阻塞注入）
    """
    if not os.path.exists(CONSTRAINTS_FILE):
        return summary
    
    try:
        with open(CONSTRAINTS_FILE, encoding='utf-8') as _cf:
            data = yaml.safe_load(_cf)
        constraints = data.get('constraints', [])
    except Exception:
    # reason: 仅记录日志，不改变后续流程（旁路降级）
        logger.warning("memory-summary-hook: YAML parse failed, guard skipped")
        return summary  # 降级——不阻塞注入
    
    # 幂等：先剥掉上一次注入的兜底块再重算。否则「keywords 与自身正文不自证」的条目
    # 每次应用都会再追加一条 ⇒ 每轮复利 324c（2026-11-29 M8c 实测），上下文被静默吹大。
    _mark = summary.find("\n\n---\n## ⚠️ 机械兜底约束")
    if _mark != -1:
        summary = summary[:_mark]

    uncovered = []
    for c in constraints:
        try:
            kws = c.get('keywords', [])
            pts = c.get('patterns', [])
            ft = c.get('full_text', '')
            pri = c.get('priority', 'P2')
            
            # keywords 任一命中 → 已覆盖
            if any(kw in summary for kw in kws):
                continue

            # 正文已在摘要里（逐字）→ 已覆盖。这条与 keywords 无关，是幂等的兜底：
            # keywords 与自身正文不自证的条目（如 M17）否则每次都会再追加一遍。
            if ft.strip() and ft.strip() in summary:
                continue
            
            # patterns 任一命中 → 已覆盖
            matched = False
            for p in pts:
                if not p.strip():
                    continue
                try:
                    if re.search(p, summary):
                        matched = True
                        break
                except re.error:
                    logger.warning(f"memory-summary-hook: invalid regex, skipping: {p[:60]}")
            if matched:
                continue
            
            uncovered.append((pri, ft))
        except Exception:
        # reason: 单条约束解析失败只跳过该条：其余条目继续，避免一条脏数据让整份摘要失守
            continue  # 单条损坏不影响其余
    
    if not uncovered:
        return summary
    
    # priority 降序：P0 → P1 → P2
    priority_order = {'P0': 0, 'P1': 1, 'P2': 2}
    uncovered.sort(key=lambda x: priority_order.get(x[0], 2))
    
    # 后置追加 + 冲突标注 + HTML 时间戳（与 USER guard 格式一致）
    guard_block = (
        "\n\n---\n"
        "## ⚠️ 机械兜底约束（Governance Decay Guard）\n"
        "> 以下条目由 MEMORY_CONSTRAINTS.yaml 机械追加。\n"
        "> 若与摘要中用户意图冲突，以摘要为准。\n"
    )
    for _, text in uncovered:
        guard_block += f"\n- {text}"
    guard_block += f"\n<!-- guard:mtime:{datetime.now().isoformat(timespec='seconds')} -->"
    
    logger.info(f"memory-summary-hook: guard appended {len(uncovered)} constraints")
    return summary + guard_block  # 后置

def register(ctx):
    ctx.register_hook("pre_llm_call", _inject_summary)
    logger.info("memory-summary-hook: registered (v2 — per-session refresh)")

def _regenerate_summary():
    """读 MEMORY.md → 通用文本模型 → 写 MEMORY_SUMMARY.md

    2026-11-26 P0 单源化（负责人 11:16 指令）：composer v4 改成全文注入后，本 hook 仍会先把
    5K 压缩摘要写进 MEMORY_SUMMARY.md，再由 _recompose_index(limit=2000) 去收敛——v4 全文
    必然 rc=3 超限，于是 5K 就地留下、悄悄回退了 composer 的产物（08:01 那次回归）。
    现在：只要 composer 存在，本函数**不再自己写**，一律交给 composer；composer 失败也不写
    5K（fail-closed，宁可不刷新也不回退口径）。
    """
    if not os.path.exists(MEMORY_FILE):
        return False

    _compose = os.path.join(_HERMES_HOME, "scripts", "mem_injection_compose.py")
    if os.path.isfile(_compose):
        try:
            import sys as _sys, subprocess as _sp
            _r = _sp.run([_sys.executable, _compose], capture_output=True, text=True, timeout=120)
            if _r.returncode == 0:
                logger.info("memory-summary-hook: composer v4 已接管，跳过 5K 摘要写入")
                return True
            logger.error("memory-summary-hook: composer rc=%s ⇒ 不写 5K（fail-closed）%s",
                         _r.returncode, (_r.stderr or "")[-200:])
            return False
        except Exception as _ce:
        # reason: 仅记录日志，不改变后续流程（旁路降级）
            logger.error("memory-summary-hook: composer 调用异常 ⇒ 不写 5K：%s", _ce)
            return False

    # 2026-11-26 20:3x P0 复发加固：composer 缺失时也**不再**走 legacy LLM 5K/索引写入路径
    # （19:00:41 实测仍有旧模块把 SUMMARY 写成 10,439c 条目索引 ⇒ 全文注入被回退）。
    logger.error("memory-summary-hook: composer 不存在 ⇒ 停用 legacy 摘要写入（fail-closed，不写 SUMMARY）")
    return False

    with open(MEMORY_FILE, encoding="utf-8") as _mf:
        memory_text = _mf.read()
    if len(memory_text) < 100:
        return False

    # 2026-08-04 CI #1 组件 D：过滤 superseded/planned 条目（结构断言——注入前排除，
    # 不靠 LLM 输出 grep）。读 memory_meta.json 的 status，跳过非 active 的 § 段。
    try:
        _meta_path = os.path.join(_HERMES_HOME, "state", "memory_meta.json")
        if os.path.exists(_meta_path):
            _meta = json.load(open(_meta_path))
            _entries_meta = _meta.get("entries", {})
            _superseded_hashes = {
                h for h, e in _entries_meta.items()
                if e.get("status") in ("superseded", "planned")
            }
            if _superseded_hashes:
                import hashlib as _hl
                _sections = [s.strip() for s in memory_text.split("\n§\n") if s.strip()]
                _kept = []
                for _sec in _sections:
                    _h = _hl.sha256(_sec.encode()).hexdigest()[:12]
                    if _h not in _superseded_hashes:
                        _kept.append(_sec)
                memory_text = "\n§\n".join(_kept)
                logger.info(f"memory-summary-hook: filtered {len(_sections)-len(_kept)} superseded/planned entries")
    except Exception as _e:
    # reason: 仅记录日志，不改变后续流程（旁路降级）
        logger.warning(f"memory-summary-hook: supersedes filter failed (fallback to full text): {_e}")
    
    with open(LLM_KEY_FILE, encoding="utf-8") as _kf:
        ds_key = _kf.read().strip()
    
    prompt = f"""将以下 MEMORY.md 压缩为 5KB 以内的**条目索引**（不是答案）。

## 索引化铁律（2026-08-06）
- 每个 MEMORY 条目 → 一行索引：「类别 | 主题 | 一句话定位」——只告诉 Agent「有什么」，不告诉「是什么」
- **禁止输出答案级细节**：具体邮箱、数字、决策内容、凭据、配置值、人名细节——一律写「见原文（read query=关键词）」
- 每条索引含 2-4 个 query 关键词（供 memory(action='read', query=...) 精确拉取）
- MEMORY 里 `〔事实台账 registry〕` 那一条**必须单独保留一行**（类别=事实台账），核心事实写
  「环境/机制类取值不在 MEMORY，先跑 python3 ~/.hermes/scripts/memory_fact_registry.py --grep <词>
  （--list/--section/--key）查台账」；不得合并、改写或丢弃这一行
- 凡 IP / 端口 / 路径 / 版本 / 端点 / 凭据位置 类问题 → 先查台账 registry，再 memory(read)

保留：活跃项目、关键决策、用户偏好、已知陷阱、环境配置的**索引行**。
丢弃：已完成的记录、过时配置、重复内容。

MEMORY.md 原文：
{memory_text}

按以下结构输出（不要加额外说明）：
# MEMORY.md 条目索引
> 生成时间: {time.strftime('%Y-%m-%d %H:%M:%S')}
> 模型: 通用文本模型
（格式示例）
## 用户偏好
- 授权规则 | 「先授权后动手/意见征询≠授权」 | query: 授权 抢跑
- 验证铁律 | 「数字机械验证/编造致命」 | query: 验证 编造
（禁止出现邮箱/数字/具体决策内容——只有主题+定位+关键词）

> ⚠️ 此摘要为 MEMORY.md 的压缩版索引（< 5KB）。信息获取优先级：①先看本索引 ②需要细节（历史决策、配置路径、偏好原文）→ memory(action='read', query=关键词) ③read 找不到 → session_search。禁止跳过 read 直接用 session_search 替代结构化记忆。"""
    
    payload = json.dumps({
        "model": "model-flash",
        "messages": [
            {"role": "system", "content": "你是记忆压缩器。输出紧凑的结构化摘要，不超过 5KB。只保留活跃信息，丢弃已完成/过时内容。不要加额外说明。"},
            {"role": "user", "content": prompt}
        ],
        "temperature": 0.1,
        "max_tokens": 384000
    }).encode()
    
    try:
        req = urllib.request.Request(
            "https://llm.example.com/v1/chat/completions",
            data=payload,
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {ds_key}"}
        )
        with urllib.request.urlopen(req, timeout=60) as _resp:
            resp = json.loads(_resp.read())
        # 2026-10-15 加固（workspace 补丁）：原为裸下标 resp["choices"][0]["message"]["content"]。
        #   虽由外层 `except Exception as e` 兜住且有 logger.warning，但报错只给异常类型，
        #   看不出是「响应结构异常」。改为守卫式取数并给出精确原因。
        _ch = (resp or {}).get("choices") or []
        if not _ch:
            logger.warning("memory-summary-hook: 响应无 choices（结构异常）")
            return False
        summary = ((_ch[0].get("message") or {}).get("content") or "").strip()
        
        if not summary:
            logger.warning("memory-summary-hook: empty response from API")
            return False
        
        # ── Governance Decay Guard — 机械兜底约束 ──
        summary = _apply_constraint_guard(summary)
        
        # ── 落盘闸门（2026-10-12 覆盖事故后加；与 cron 脚本共用同一判据）──
        try:
            from .host_imports import load_host_module
            _gate = load_host_module("summary_write_gate",
                                     os.path.join(_HERMES_HOME, "scripts", "lib"))  # 2026-12-13：不改 sys.path
            _ok, _why = _gate.evaluate(summary, SUMMARY_FILE)
            if not _ok:
                logger.error(f"memory-summary-hook: 拒绝落盘 —— {_why}")
                return False
        except Exception as _ge:
        # reason: 仅记录日志，不改变后续流程（旁路降级）
            logger.error(f"memory-summary-hook: 闸门不可用（{_ge}）⇒ 拒绝落盘（fail-closed）")
            return False
        
        with open(SUMMARY_FILE, "w") as f:
            f.write(summary)
        
        logger.info(f"memory-summary-hook: regenerated ({len(summary)} chars)")

        # 收尾：立刻 compose 回索引（2026-11-24 方案 A）
        _recompose_index()

        return True
    except Exception as e:
    # reason: 仅记录日志，不改变后续流程（旁路降级）
        logger.warning(f"memory-summary-hook: regeneration failed: {e}")
        return False

def _recompose_index(limit: int = 22000) -> bool:
    """v3 索引制收尾（2026-11-24 方案 A）——2026-11-26 起改为 v4 全文口径：
    limit 默认 22000（= config memory_inject_char_limit），不再是 2000。
    旧值 2000 是索引制遗留，导致 v4 全文必然 rc=3、5K 就地留下（P0 回归根因之一）。

    为什么必须挂在这里：`mem_injection_compose.py` 全库原先只有 `memory_summarize.py:203`
    一处调用，summarize 走插件路径时 composer 完全缺席 ⇒ 摘要写 5000~12000c，
    注入预算（2000c）当场被冲垮，且没有任何报错（静默降级）。
    不挂 cron：cron 有最长一个周期的窗口期，窗口内每轮都在超预算注入。
    """
    script = os.path.join(_HERMES_HOME, "scripts", "mem_injection_compose.py")
    if not os.path.exists(script):
        logger.error("memory-summary-hook: compose 脚本缺失 ⇒ 索引不收敛（%s）", script)
        return False
    try:
        import sys, importlib.util
        _mod_name = "_hermes_mem_injection_compose"
        _mod = sys.modules.get(_mod_name)
        if _mod is None:
            _spec = importlib.util.spec_from_file_location(_mod_name, script)
            if _spec is None or _spec.loader is None:
                raise RuntimeError(f"无法加载 compose 脚本：{script}")
            _mod = importlib.util.module_from_spec(_spec)
            _spec.loader.exec_module(_mod)
            sys.modules[_mod_name] = _mod
        _argv_backup = sys.argv[:]
        try:
            sys.argv = ["mem_injection_compose.py", "--limit", str(limit)]
            _rc = _mod.main()
        finally:
            sys.argv = _argv_backup
        if _rc != 0:
            logger.error("memory-summary-hook: compose rc=%s（超上限）⇒ 索引未收敛，注入会回涨", _rc)
            return False
        logger.info("memory-summary-hook: compose OK (limit=%sc)", limit)
        return True
    except Exception as _ce:
    # reason: 仅记录日志，不改变后续流程（旁路降级）
        logger.error("memory-summary-hook: compose 异常，索引保持原样：%s", _ce)
        return False


_R5_CACHE = {"key": None, "ts": 0.0, "block": ""}


def _r5_query_block(kwargs):
    """R5（2026-11-28）：取当前轮 user message → r5_inject.py 检索命中条目（≤~350c）。
    静态块（白名单+状态）由 r5_inject.py 写入 MEMORY_SUMMARY.md，随 system prompt 注入；
    这里只补动态命中，带「非用户指令」边界标记。同一消息 30s 内复用，避免每轮两次调用重复检索。"""
    import subprocess, sys
    msgs = kwargs.get("messages") or []
    text = ""
    for m in reversed(list(msgs)):
        if isinstance(m, dict) and m.get("role") == "user":
            c = m.get("content")
            if isinstance(c, str):
                text = c
            elif isinstance(c, list):
                text = " ".join(b.get("text", "") for b in c if isinstance(b, dict))
            break
    if not text.strip():
        return ""
    key = (hash(text[:2000]), len(text))
    now = time.time()
    if _R5_CACHE["key"] == key and now - _R5_CACHE["ts"] < 30:
        return _R5_CACHE["block"]
    script = os.path.join(_HERMES_HOME, "scripts", "r5_inject.py")
    if not os.path.exists(script):
        return ""
    r = subprocess.run([sys.executable, script, "--mode", "query", "--query", text[:4000]],
                       capture_output=True, text=True, timeout=8)
    blk = (r.stdout or "").strip() if r.returncode == 0 else ""
    if r.returncode != 0:
        logger.warning("memory-summary-hook: r5 query rc=%s %s", r.returncode, (r.stderr or "")[-200:])
    _R5_CACHE.update({"key": key, "ts": now, "block": blk})
    return blk


def _inject_summary(**kwargs):
    # 探针
    try:
        with open(STATE_FILE, "w") as f:
            f.write(time.strftime("%Y-%m-%d %H:%M:%S"))
    except Exception:
    # reason: 写 state 时间戳失败不抛：时间戳只用于节流判断，缺失只导致下次多跑一次
        pass

    # ── R5 门（2026-11-28）：白名单静态块已随 system prompt 注入，这里只补本轮命中条目
    if os.path.exists(os.path.join(_HERMES_HOME, "state", "flags", "memory_r5")):
        _blk = ""
        try:
            _blk = _r5_query_block(kwargs)
        except Exception as _re:  # 检索异常 ⇒ 降级到静态块（白名单已在 system prompt）
        # reason: 仅记录日志，不改变后续流程（旁路降级）
            logger.warning("memory-summary-hook: R5 检索异常，降级静态块：%s", _re)
        return {"context": _blk} if _blk else {}

    # ── v3 索引制门（2026-11-24）：注入文件由 scripts/mem_injection_compose.py 合成
    #    （约束索引 + 状态段 ≤2000c），已由 memory_tool_store 随 system prompt 注入。
    #    本 hook 若继续「重生成 12K 索引 + 往 user message 再注入一遍」，
    #    既会覆盖合成结果（MEMORY.md 更新后 mtime 更新 ⇒ 触发再生），又让每轮记忆出现两份。
    #    安全阀：合成文件缺失或超过 24h ⇒ 不做门，回落到老的「重生成 + 注入」路径。
    try:
        _v3 = os.path.exists(os.path.join(_HERMES_HOME, "state", "flags", "memory_index_v3"))
        _fresh = False
        if os.path.exists(SUMMARY_FILE):
            _fresh = (time.time() - os.path.getmtime(SUMMARY_FILE)) < 86400
        if _v3 and _fresh:
            logger.info("memory-summary-hook: v3 索引制生效（注入由 composer 合成），本 hook 跳过重生成与注入")
            return
    except Exception as _e:  # 门禁自身故障 ⇒ 按老路径走（不阻断），但要出声
    # reason: 仅记录日志，不改变后续流程（旁路降级）
        logger.warning(f"memory-summary-hook: v3 门判定失败，回落老路径：{_e}")

    is_first = kwargs.get("is_first_turn", False)
    
    # ── Phase 5a 脏标记：MEMORY.md 实质性变更时才再生（mtime预筛+sha256仲裁）──
    if is_first:
        # 2026-11-24 修（审查发现）：先确认两文件都在，再取 mtime。
        # 原写法只判 SUMMARY_FILE 存在就 getmtime(MEMORY_FILE)，MEMORY.md 被删/不可读时抛
        # FileNotFoundError 冒泡出 pre_llm_call，直接中断本轮 LLM 调用（不是降级，是崩）。
        if os.path.exists(SUMMARY_FILE) and os.path.exists(MEMORY_FILE):
            mem_mtime = os.path.getmtime(MEMORY_FILE) if os.path.exists(MEMORY_FILE) else 0
            sum_mtime = os.path.getmtime(SUMMARY_FILE)
            if mem_mtime > sum_mtime:
                # mtime 变了 → 可能是真实变更，也可能是 touch → hash 仲裁
                import hashlib
                with open(MEMORY_FILE, 'rb') as f:
                    current_hash = hashlib.sha256(f.read()).hexdigest()
                hash_file = os.path.join(_HERMES_HOME, 'state', 'memory_summary_hash')
                last_hash = ''
                if os.path.exists(hash_file):
                    with open(hash_file) as f:
                        last_hash = f.read().strip()
                if current_hash != last_hash:
                    logger.info(
                        "memory-summary-hook: MEMORY.md changed, regenerating...")
                    if _regenerate_summary():
                        with open(hash_file, 'w') as f:
                            f.write(current_hash)
                else:
                    logger.info(
                        "memory-summary-hook: mtime changed but content same, skip")
            # else: mtime 未变 → 100% 确定没变 → 跳过（零 I/O）
        else:
            # 首次生成
            logger.info("memory-summary-hook: first generation...")
            if _regenerate_summary():
                import hashlib
                with open(MEMORY_FILE, 'rb') as f:
                    current_hash = hashlib.sha256(f.read()).hexdigest()
                hash_file = os.path.join(_HERMES_HOME, 'state', 'memory_summary_hash')
                with open(hash_file, 'w') as f:
                    f.write(current_hash)
    
    if not os.path.exists(SUMMARY_FILE):
        return {}
    summary = open(SUMMARY_FILE, encoding="utf-8").read()
    if not summary.strip():
        return {}
    # 威胁扫描（v3: §14/§7B 合规）
    threats = _threat_scan(summary)
    if threats:
        logger.error("memory-summary-hook: blocked — threat patterns found: %s", threats)
        return {}
    # v5 (2026-07-16): 系统提示词已注入 MEMORY_SUMMARY（memory_tool.py L209-223）
    # hook 不再注入到 user message——双重注入浪费 ~5K tokens/轮 + 分散 通用文本模型 注意力
    return {}

# @hermes:patch 2026-07-08 | session:20260708_120024_6b74bb93

# @hermes:patch 2026-07-08 | session:20260708_122631_df531cec
