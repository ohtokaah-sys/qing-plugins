"""checks.gate — NAS 闸门规则、post_tool 钩子、子Agent产出落盘（S3 切片）。

源：__init__.py L774-1125（蓝图标 S3；行号漂移，按符号匹配取当前 L150-499），下文逐字节。
依赖方向：paths.* → checks.gate，本模块不 import 根（无环）。
可变状态：_DELEG_MAP / _nas_gate_cache 只就地修改、不重绑定，from-import 快照安全。
前向引用：_write_topic_snapshot / _mark_memory_read / _record_memory_access 属 S6（会话状态），
  落地前在调用处 `from .. import …` 延迟解析——仅此 2 行偏差，逻辑零改动。
"""

import datetime
import json
import os
import re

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

from ..paths.nas import _DELEG_MAP, _DELEG_PREFIX, _OUTPUT_DIR
from ..paths.rules import _path_within, logger


def _deleg_map_read():
    """读取 deleg_map.json → dict。不存在/损坏/顶层不是 object 一律返回 {}。

    2026-10-21 审查修（队列 ea678bd3）：原实现只兜 FileNotFoundError/JSONDecodeError，
    文件被写成 list/string（合法 JSON）时返回非 dict，下游 .get/.items 抛 AttributeError
    被外层 except 吞掉 ⇒ 子Agent产出落盘与清理静默失效（产出丢失）。
    """
    try:
        import json as _json
        with open(_DELEG_MAP, "r") as f:
            data = _json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return {}
    except OSError:
        return {}
    if not isinstance(data, dict):
        logger.warning("l0-safety-guard: %s 顶层不是 object（%s）⇒ 按空映射处理",
                       _DELEG_MAP, type(data).__name__)
        return {}
    return data


def _deleg_map_write(deleg_id, entry):
    """原子写入：读 → 改 → temp → rename。"""
    import json as _json
    m = _deleg_map_read()
    m[deleg_id] = entry
    tmp = _DELEG_MAP + ".tmp"
    with open(tmp, "w") as f:
        _json.dump(m, f, ensure_ascii=False, indent=2)
    os.replace(tmp, _DELEG_MAP)


def _deleg_map_delete(deleg_id):
    """删除条目。"""
    import json as _json
    m = _deleg_map_read()
    if deleg_id in m:
        del m[deleg_id]
        tmp = _DELEG_MAP + ".tmp"
        with open(tmp, "w") as f:
            _json.dump(m, f, ensure_ascii=False, indent=2)
        os.replace(tmp, _DELEG_MAP)


def _deleg_map_cleanup(max_hours=72):
    """清理超过 max_hours 且 state=pending 的残留条目。"""
    import json as _json
    cutoff = __import__('time').time() - (max_hours * 3600)
    m = _deleg_map_read()
    cleaned = False
    for k, v in list(m.items()):
        if v.get("state") != "pending":
            continue
        try:
            disp_ts = __import__('time').mktime(
                __import__('time').strptime(v.get("dispatched_at", "2000-01-01 00:00:00"), '%Y-%m-%d %H:%M:%S'))
        except (ValueError, OSError):
            disp_ts = 0
        if disp_ts < cutoff:
            del m[k]
            logger.info("l0-safety-guard: deleg_map cleanup expired %s (%s)", k, v.get("dispatched_at"))
            cleaned = True
    if cleaned:
        tmp = _DELEG_MAP + ".tmp"
        with open(tmp, "w") as f:
            _json.dump(m, f, ensure_ascii=False, indent=2)
        os.replace(tmp, _DELEG_MAP)


def _safe_slug(text, max_chars=30):
    """goal → 安全文件名片段。去特殊字符，截断在多字节边界。"""
    slug = re.sub(r'[^\w\u4e00-\u9fff\-]', '-', text)
    slug = re.sub(r'-+', '-', slug).strip('-')
    # 按字符截断（非字节），避免中文被切碎
    if len(slug) > max_chars:
        slug = slug[:max_chars].rstrip('-')
    return slug or "subagent"


def _write_output(filename, content):
    """写产出文件——目录不存在则创建，文件名冲突加 (N) 后缀。"""
    os.makedirs(_OUTPUT_DIR, exist_ok=True)
    # 2026-10-16 加固（S19）：filename 由 session_id 拼成，未过滤分隔符时可用 ../
    # 写到 _OUTPUT_DIR 之外。最后一道防线：取 basename + 清洗非法字符。
    _safe = re.sub(r'[^0-9A-Za-z_\u4e00-\u9fff.\-()]', '_', os.path.basename(str(filename)))
    path = os.path.join(_OUTPUT_DIR, _safe)
    # 去重：同名文件加 (1), (2)...
    base, ext = os.path.splitext(path)
    n = 1
    while os.path.exists(path):
        path = f"{base}({n}){ext}"
        n += 1
    with open(path, "w") as f:
        f.write(content)
    logger.info("l0-safety-guard: saved subagent output → %s", path)


def _save_subagent_result_if_match(user_msg, session_id):
    """检测子Agent异步产出消息 → 查 deleg_map → 落盘 → 删条目。"""
    m = _DELEG_PREFIX.search(user_msg)
    if not m:
        return
    deleg_id = m.group(1)
    entry = _deleg_map_read().get(deleg_id)
    if not entry:
        return  # 无映射——可能是同步路径或已清理
    ts = __import__('time').strftime('%Y%m%d_%H%M%S')
    goal = entry.get("goal", "子Agent")
    slug = _safe_slug(goal)
    filename = f"{session_id}_{ts}_{slug}.md"
    content = (
        f"---\n"
        f"session_id: {session_id}\n"
        f"delegation_id: {deleg_id}\n"
        f"dispatched_at: {entry.get('dispatched_at', '?')}\n"
        f"completed_at: {__import__('time').strftime('%Y-%m-%dT%H:%M:%S')}\n"
        f"task_goal: \"{goal}\"\n"
        f"---\n\n"
        f"# 子 Agent 产出：{goal}\n\n"
        f"{user_msg}"
    )
    _write_output(filename, content)
    _deleg_map_delete(deleg_id)


# ═══════════════════════════════════════════════════════
# Hook 函数
# ═══════════════════════════════════════════════════════


def _inject_quote_reminder(**kwargs):
    """pre_llm_call hook：①引用确认 ②子Agent产出落盘。
    
    引用确认：检测用户消息含 [引用: → 注入提醒。
    子Agent产出：检测 [ASYNC DELEGATION BATCH COMPLETE 前缀 → 落盘。"""
    from .. import _write_topic_snapshot  # S6 前向引用：调用时解析（模块头注）
    user_msg = kwargs.get("user_message", "")
    session_id = kwargs.get("session_id", "")

    # ── 话题快照（2026-11-24）：供 memory_access.jsonl 的 topic 字段回填 ──
    # 必须在 `if not user_msg: return {}` 之前，且 best-effort（不抛）。
    _write_topic_snapshot(user_msg, session_id)
    
    # ── 子Agent产出落盘 ──
    # 2026-10-16 加固（L7）：落盘可能抛 OSError（目录不可写/磁盘满/权限），
    # 原来会冒泡出去让 pre_llm_call 崩掉、进而中断用户这次请求。护栏不得影响主链。
    try:
        _save_subagent_result_if_match(user_msg, session_id)
    except Exception as _e:
    # reason: 仅记录日志，不改变后续流程（旁路降级）
        logger.warning("l0-safety-guard: 子Agent产出落盘失败（不影响回复）: %s", _e)
    
    if not user_msg:
        return {}
    # 检测引用消息标记
    if re.search(r'\[引用[:：\uFF1A]|\[引用消息\]|\\[引用[:：\uFF1A]', user_msg):
        return {"context": "用户消息含引用。在回复开头输出「📌 已读引用」确认收到，然后照常回答用户问题。"}
    return {}


def _post_tool_call(tool_name: str, args: dict, result, **kwargs):
    """post_tool_call hook：memory 访问检测 + delegate_task 拦截。"""
    from .. import _mark_memory_read, _record_memory_access  # S6 前向引用：调用时解析
    session_id = kwargs.get("session_id", "")

    # ── P2-①: Memory access detection ──
    if tool_name == "memory":
        action = args.get("action", "")
        if action == "read":
            _mark_memory_read(session_id)
            _record_memory_access("🟢", "memory(read) called", session_id)

    if tool_name != "delegate_task":
        return None
    try:
        import json as _json
        parsed = _json.loads(result) if isinstance(result, str) else (result or {})
        session_id = kwargs.get("session_id", "")
        ts = __import__('time').strftime('%Y-%m-%d %H:%M:%S')
        
        if parsed.get("status") == "dispatched":
            # 正常异步路径 → 存映射，等 pre_llm_call 落盘
            deleg_id = parsed.get("delegation_id", "")
            goals = parsed.get("goals", [])
            if deleg_id and goals:
                _deleg_map_write(deleg_id, {
                    "goal": goals[0] if len(goals) == 1 else ", ".join(goals),
                    "session_id": session_id,
                    "dispatched_at": ts,
                    "state": "pending",
                })
        elif "tasks" in parsed:
            # 同步 fallback（池满）→ 直接落盘
            # 2026-10-16 加固（L10）：tasks=[] 时 [0] 抛 IndexError，被外层 except
            # 吞掉 → 池满同步产出静默丢失、无日志。
            _tasks = parsed.get("tasks") or []
            _t0 = _tasks[0] if _tasks and isinstance(_tasks[0], dict) else {}
            goal = _t0.get("goal", "同步子Agent")
            slug = _safe_slug(goal)
            filename = f"{session_id}_sync_{ts.replace(' ','_').replace(':','')}_{slug}.md"
            content = f"---\nsession_id: {session_id}\ndispatched_at: {ts}\ntask_goal: {goal}\nnote: 同步执行（池满）\n---\n\n{_json.dumps(parsed, ensure_ascii=False, indent=2)}"
            _write_output(filename, content)
        
        # 惰性清理：超过 72h 的 pending 条目
        _deleg_map_cleanup(72)
    except Exception:
    # reason: 仅记录日志，不改变后续流程（旁路降级）
        logger.debug("l0-safety-guard: _post_tool_call error", exc_info=True)
    return None


# ═══════════════════════════════════════════════════════════════
# 🚧 NAS 闸门护栏（2026-09-25 · 补「拼接路径绕过」缺口）
#
# 背景：2026-09-25 早 Agent 未查 ~/.hermes/.skip_nas_copy 闸门，直连 NAS 跑 restic copy
#   （路径用字符串拼接规避 NAS_ROOT 字面量检测）⇒ 在用户「NAS 备份停到周日、我在跑任务」
#   窗口内给 NAS 加了负载。既有 NAS_PREFIX 字面量检查看不见拼接写法。
# 设计：闸门存在时，扫本次工具调用的全部字符串入参——命中 ≥min_fragments 个 NAS 片段
#   且 ≥1 个写信号 ⇒ 命中。mode=warn 只记日志（两阶段部署第一阶段）；mode=block 拦截。
# 外部配置：~/.hermes/config/nas_gate_rules.yaml（按 mtime 热加载，改 mode 无需重启）。
# 边界（诚实声明）：这是「防遗忘」的文本护栏，不是「防对抗」的强隔离——刻意规避仍可绕过。
# ═══════════════════════════════════════════════════════════════
NAS_GATE_RULES_PATH = os.path.expanduser("~/.hermes/config/nas_gate_rules.yaml")
_nas_gate_cache = {"mtime": 0.0, "rules": None}


def _load_nas_gate_rules():
    """按 mtime 热加载外部规则；读不到/坏掉 ⇒ 返回 None。

    2026-10-21 审查修（队列 2b5c470d）：`yaml.safe_load(f) or {}` 没有 isinstance 校验——
      rules 顶层写成 list/标量（YAML 合法）时 `rules.get(...)` 抛 AttributeError，被
      _pre_tool_call 的 except 吞成「放行」⇒ 暂停窗口内整道闸门静默 fail-open。
      现按 _load_l0_hosts 同构处理：非 mapping ⇒ 记 bad=True，由 _nas_gate_check
      在闸门存在时改用内置兜底规则（mode=block），不让坏配置开出绿灯。
    """
    try:
        m = os.path.getmtime(NAS_GATE_RULES_PATH)
    except OSError:
        return None
    if _nas_gate_cache.get("bad") and _nas_gate_cache["mtime"] == m:
        return None
    if _nas_gate_cache["rules"] is not None and _nas_gate_cache["mtime"] == m:
        return _nas_gate_cache["rules"]
    try:
        with open(NAS_GATE_RULES_PATH, encoding="utf-8") as f:
            rules = yaml.safe_load(f) or {}
        if not isinstance(rules, dict):
            logger.error("l0-safety-guard: nas_gate 规则顶层不是 mapping（%s）⇒ 闸门走内置兜底",
                         type(rules).__name__)
            _nas_gate_cache.update({"mtime": m, "rules": None, "bad": True})
            return None
        _nas_gate_cache.update({"mtime": m, "rules": rules, "bad": False})
        return rules
    except Exception as e:
    # reason: NAS 规则读失败把缓存标 bad=True：下次强制重读，不沿用坏缓存
        _nas_gate_cache.update({"mtime": m, "rules": None, "bad": True})
        logger.error("l0-safety-guard: nas_gate 规则加载失败（⇒ 内置兜底）: %s", e)
        return None


# 规则文件损坏时的内置兜底（只在「闸门文件存在」的窗口内生效；mode=block）
_NAS_GATE_FALLBACK_RULES = {
    "gate_file": "~/.hermes/.skip_nas_copy",
    "hit_log": "~/.hermes/state/nas_gate_hits.jsonl",
    "nas_fragments": ["mnt", "nas", "talkoo", "restic-daily-repo", "restic-kaah-repo",
                      "mnt-nas.automount", "cifs"],
    "min_fragments": 2,
    # 兜底信号比生产规则更宽一点：坏配置时宁可多拦（cp/mv/rm 在命令首位也命中）
    "write_signals": ["restic copy", "restic backup", "restic prune", "restic forget",
                      "restic init", "restic key", "restic migrate", "restic rewrite",
                      "restic tag", "restic unlock", " cp ", "cp ", "mv ", "rm ",
                      "rsync", "mount", "umount", "mkdir", "touch", "dd if=", "shutil",
                      "os.remove", "os.rename", "os.makedirs", "open(", "'w'", '"w"',
                      ">", "tee "],
    "exempt_path_prefixes": [],
    "mode": "block",
}


def _gate_payload_strings(args) -> str:
    """递归收集入参里的所有字符串，拼成一个 blob 供扫描。"""
    if args is None:
        return ""
    buf, stack = [], [args]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            buf.append(cur)
        elif isinstance(cur, dict):
            stack.extend(cur.values())
        elif isinstance(cur, (list, tuple)):
            stack.extend(cur)
    return "\n".join(buf)


def _nas_gate_check(tool_name: str, args: dict):
    """闸门存在时的 NAS 写拦截。返回 block directive 或 None。"""
    rules = _gate_rules_or_fallback()
    if not rules:
        return None
    gate = os.path.expanduser(str(rules.get("gate_file", "~/.hermes/.skip_nas_copy")))
    if not os.path.exists(gate):
        return None                      # 闸门不存在 ⇒ 整段不生效（不留僵尸门禁）
    blob = _gate_payload_strings(args)
    if not blob:
        return None
    # 2026-10-21 审查修（队列 4e3a4c53）：原判据「blob 里出现豁免路径子串就 return None」——
    #   在任意入参里塞一段调试路径，就能给整次 NAS 写开绿灯。现只看**本次写入目标**
    #   （path/source/destination）是否落在豁免前缀内。
    if _gate_exempt_target(rules, args):
        return None              # 防调试期改插件/规则时自我拦截
    frags = [str(x) for x in (rules.get("nas_fragments") or [])]
    sigs = [str(x) for x in (rules.get("write_signals") or [])]
    hit_frags = [f for f in frags if f in blob]
    if len(hit_frags) < int(rules.get("min_fragments", 2)):
        return None
    hit_sigs = [s for s in sigs if s in blob]
    if not hit_sigs:
        return None                      # 纯读操作（df/ls/restic snapshots）放行
    mode = str(rules.get("mode", "warn")).lower()
    _gate_log_hit(os.path.expanduser(str(rules.get("hit_log", ""))), mode,
                  tool_name, hit_frags, hit_sigs, blob)
    if mode != "block":
        logger.warning("l0-safety-guard: [warn] NAS 闸门命中（未拦）tool=%s frags=%s sigs=%s",
                       tool_name, hit_frags[:6], hit_sigs[:4])
        return None
    return {
        "action": "block",
        "message": (
            "🚫 NAS 闸门护栏：当前存在 ~/.hermes/.skip_nas_copy（NAS 备份暂停窗口，"
            "恢复不早于 2026-09-27 00:00），禁止对 NAS 发起写操作。\n"
            f"命中片段: {', '.join(hit_frags[:6])}；命中写信号: {', '.join(hit_sigs[:4])}\n"
            "确需执行（如恢复检测）请先移除闸门或走人工授权。"
        ),
    }


def _gate_rules_or_fallback():
    """规则加载：好规则原样返回 / 坏配置用内置兜底 / 闸门不存在返回 None。"""
    rules = _load_nas_gate_rules()
    if rules:
        return rules
    if not _nas_gate_cache.get("bad"):
        return None
    logger.warning("l0-safety-guard: nas_gate 规则不可用 ⇒ 改用内置兜底规则（mode=block）")
    return dict(_NAS_GATE_FALLBACK_RULES)


def _gate_exempt_target(rules, args):
    """豁免判据：只看本次写入目标（path/source/destination）是否落在豁免前缀内。"""
    _write_targets = [args.get(_k) for _k in ("path", "source", "destination")]
    for pref in (rules.get("exempt_path_prefixes") or []):
        if not pref:
            continue
        for _tgt in _write_targets:
            if isinstance(_tgt, str) and _tgt and _path_within(_tgt, str(pref)):
                return True
    return False


def _gate_log_hit(log_path, mode, tool_name, hit_frags, hit_sigs, blob):
    """命中留痕（写盘失败只记 debug，不影响裁决）。"""
    if not log_path:
        return
    try:
        os.makedirs(os.path.dirname(log_path), exist_ok=True)
        with open(log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps({
                "ts": datetime.datetime.now().isoformat(timespec="seconds"),
                "mode": mode, "tool": tool_name,
                "frags": hit_frags[:6], "sigs": hit_sigs[:4],
                "head": blob[:300],
            }, ensure_ascii=False) + "\n")
    except Exception as e:
    # reason: 仅记录日志，不改变后续流程（旁路降级）
        logger.debug("l0-safety-guard: nas_gate 落痕失败: %s", e)
