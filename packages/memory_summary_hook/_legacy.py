"""memory_summary_hook._legacy — composer 接管前遗留的 5K 摘要写入路径（原样搬入）。

2026-12-13 F2：从 __init__.py::_regenerate_summary 的 `return False` 之后逐字节搬出
（原 L160-282）。判定顺序、文案、日志、返回结构均未改动；调用点仍留在
_regenerate_summary 的 return 之后 ⇒ 运行期不可达，仅作历史保留（存量代码不删）。
"""

import json
import os
import urllib.request


def legacy_summary_via_llm():
    """原 _regenerate_summary 的 legacy 分支：LLM 生成 5K 索引并写 SUMMARY_FILE。"""
    from . import LLM_KEY_FILE, MEMORY_FILE, SUMMARY_FILE  # 调用时解析：插件加载器按目录 exec 时父模块尚未注册
    with open(MEMORY_FILE, encoding="utf-8") as _mf:
        memory_text = _mf.read()
    if len(memory_text) < 100:
        return False
    memory_text = _superseded_filtered_text(memory_text)
    with open(LLM_KEY_FILE, encoding="utf-8") as _kf:
        ds_key = _kf.read().strip()
    prompt = _index_prompt(memory_text)
    return _call_llm_and_write(prompt, ds_key)


def _call_llm_and_write(prompt, ds_key):
    """原 L222-282：调 LLM → 守卫式取数 → 兜底约束 → 落盘闸门 → 写 SUMMARY → 回索引。"""
    from . import SUMMARY_FILE, _HERMES_HOME, _apply_constraint_guard, _recompose_index, logger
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

def _superseded_filtered_text(memory_text):
    """原 L165-188：过滤 superseded/planned 条目（读 memory_meta.json 的 status）。"""
    from . import logger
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
                memory_text = _drop_superseded_sections(memory_text, _superseded_hashes)
    except Exception as _e:
    # reason: 仅记录日志，不改变后续流程（旁路降级）
        logger.warning(f"memory-summary-hook: supersedes filter failed (fallback to full text): {_e}")
    return memory_text


def _drop_superseded_sections(memory_text, _superseded_hashes):
    """原 L165-188 内层：按 12 位 sha 前缀丢掉 superseded/planned 段。"""
    from . import logger
    import hashlib as _hl
    _sections = [s.strip() for s in memory_text.split("\n§\n") if s.strip()]
    _kept = []
    for _sec in _sections:
        _h = _hl.sha256(_sec.encode()).hexdigest()[:12]
        if _h not in _superseded_hashes:
            _kept.append(_sec)
    memory_text = "\n§\n".join(_kept)
    logger.info(f"memory-summary-hook: filtered {len(_sections)-len(_kept)} superseded/planned entries")
    return memory_text


def _index_prompt(memory_text):
    """原 L193-220：legacy 5K 条目索引提示词。"""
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
    return prompt
