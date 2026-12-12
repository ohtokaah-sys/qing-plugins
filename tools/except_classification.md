# Q2 宽 except 分类盘点（自动生成，待逐处补 reason）

- 总数 **126**（口径：`except:` / `except Exception:` / `except BaseException:`，含 `as e` 形态）
- 已有 `# reason:` **0** 处

| 类别 | 条数 | 处置 |
|---|---|---|
| 预期-日志降级 | 60 | 补 reason 说明为何只记录 |
| 防御-返回默认 | 7 | 逐处判断：返回默认是否会让裁决变宽 |
| 吞异常-静默 | 24 | **必须**改 fail-closed 或显式降级 + 告警 |
| 其他-需人读 | 35 | 逐处读上下文再定 |

## 明细

| 文件:行 | 类别 | 处理体首句 |
|---|---|---|
| `packages/claim-verify-gate/__init__.py:31` | 预期-日志降级 | `logger.warning(f"claim-verify-gate: scan failed — {e}")` |
| `packages/conclusion-anchor/__init__.py:62` | 预期-日志降级 | `logger.warning("conclusion-anchor: failed to load MEMORY.md")` |
| `packages/conclusion-anchor/__init__.py:96` | 其他-需人读 | `return {"error": str(e)}` |
| `packages/conclusion-anchor/__init__.py:194` | 预期-日志降级 | `logger.warning(f"conclusion-anchor: failed to load entity whitelist: {` |
| `packages/conclusion-anchor/__init__.py:309` | 预期-日志降级 | `logger.warning(f"conclusion-anchor: context filter DB error: {e}")` |
| `packages/conclusion-anchor/__init__.py:493` | 吞异常-静默 | `pass` |
| `packages/conclusion-anchor/__init__.py:533` | 预期-日志降级 | `logger.warning(f"conclusion-anchor: direct send exception: {e}")` |
| `packages/conclusion-anchor/__init__.py:540` | 预期-日志降级 | `logger.error(f"conclusion-anchor: background verify crashed: {e}", exc` |
| `packages/conclusion-anchor/__init__.py:596` | 吞异常-静默 | `pass` |
| `packages/conclusion-anchor/__init__.py:612` | 预期-日志降级 | `logger.error(f"conclusion-anchor: hook setup failed: {e}", exc_info=Tr` |
| `packages/cron-create-gate/__init__.py:37` | 其他-需人读 | `_gate_lib = None` |
| `packages/cron-create-gate/__init__.py:142` | 预期-日志降级 | `logger.warning("cron-create-gate: 台账写入失败（不影响建 job）: %s", exc)` |
| `packages/cron-create-gate/__init__.py:145` | 预期-日志降级 | `logger.warning("cron-create-gate: _record_preflight_absence 异常（放过）: %s` |
| `packages/destructive-gate/evaluators/cost.py:150` | 其他-需人读 | `return None, f"账本查询失败：{type(exc).__name__}: {str(exc)[:80]}"` |
| `packages/destructive-gate/evaluators/cost.py:178` | 防御-返回默认 | `return 0.0` |
| `packages/destructive-gate/evaluators/cost.py:207` | 其他-需人读 | `bad += 1` |
| `packages/destructive-gate/evaluators/cost.py:288` | 其他-需人读 | `out.update(why="authz_unparseable", detail=f"{type(exc).__name__}: {ex` |
| `packages/destructive-gate/evaluators/cost_verify.py:111` | 其他-需人读 | `return None, None, f"计价失败：{type(exc).__name__}"` |
| `packages/destructive-gate/evaluators/cost_verify.py:179` | 其他-需人读 | `profile = "default"` |
| `packages/destructive-gate/evaluators/cost_verify.py:288` | 吞异常-静默 | `pass` |
| `packages/destructive-gate/evaluators/cost_verify.py:290` | 预期-日志降级 | `_cost_say(f"[COST-001] 熔断计数不可得：{type(exc).__name__}: {exc}")` |
| `packages/destructive-gate/evaluators/cost_verify.py:314` | 其他-需人读 | `return "?"` |
| `packages/destructive-gate/evaluators/cost_verify.py:324` | 预期-日志降级 | `_cost_say(f"[COST-001] 台账写入失败：{type(exc).__name__}: {exc}")` |
| `packages/destructive-gate/evaluators/cost_verify.py:338` | 预期-日志降级 | `_cost_say(f"[COST-001] 规则自身异常（本次放行，需修）：{type(exc).__name__}: {exc}")` |
| `packages/destructive-gate/evaluators/push_guard.py:59` | 其他-需人读 | `slugs = {}` |
| `packages/destructive-gate/guard_protocol.py:44` | 其他-需人读 | `return GuardVerdict("block", f"适配器异常，按 fail-closed 处理：{exc}",` |
| `packages/destructive-gate/hooks/__init__.py:48` | 预期-日志降级 | `logger.error("destructive-gate: at 队列侧复检异常（已提交作业未复检，需人工 atq）", exc_inf` |
| `packages/destructive-gate/hooks/__init__.py:77` | 预期-日志降级 | `logger.debug("destructive-gate self mode read failed: %s", exc)` |
| `packages/destructive-gate/rules/cost_table.py:69` | 其他-需人读 | `_COST_CACHE["lib_err"] = f"{type(exc).__name__}: {exc}"` |
| `packages/destructive-gate/rules/cost_table.py:89` | 其他-需人读 | `_COST_CACHE["ledger_err"] = f"{type(exc).__name__}: {exc}"` |
| `packages/destructive-gate/rules/cost_table.py:105` | 吞异常-静默 | `pass` |
| `packages/destructive-gate/rules/cost_table.py:127` | 预期-日志降级 | `_cost_say(f"[COST-001] 读 policy 失败（用默认值）：{type(exc).__name__}: {exc}")` |
| `packages/destructive-gate/rules/cost_table.py:139` | 吞异常-静默 | `pass` |
| `packages/destructive-gate/rules/cost_table.py:193` | 预期-日志降级 | `_cost_say(f"[COST-001] 价目表读取失败（{path}）：{exc}")` |
| `packages/destructive-gate/rules/cost_table.py:210` | 预期-日志降级 | `_cost_say(f"[COST-001] Pricer 构造失败：{type(exc).__name__}: {exc}")` |
| `packages/destructive-gate/rules/patterns.py:126` | 预期-日志降级 | `logger.error("destructive-gate: failed to load patterns from %s: %s", ` |
| `packages/destructive-gate/rules/patterns.py:144` | 预期-日志降级 | `logger.error("destructive-gate: fallback also failed: %s", e2)` |
| `packages/destructive-gate/shell/bodies.py:250` | 其他-需人读 | `# 2026-11-28 审查（tri10）：原为静默 [] —— 提取失败等于「这行没有写目标」，` |
| `packages/destructive-gate/state/atq.py:115` | 预期-日志降级 | `logger.warning("destructive-gate: GW-002 补扫读脚本正文失败", exc_info=True)` |
| `packages/destructive-gate/state/atq.py:185` | 其他-需人读 | `# 2026-11-12（t_7a2279ef / D9）：原来静默 pass ⇒ 写目标解析器内部异常时本规则` |
| `packages/destructive-gate/state/atq.py:209` | 预期-日志降级 | `logger.warning("destructive-gate: GW-002 脚本正文写目标解析失败", exc_info=True)` |
| `packages/destructive-gate/state/dirwide.py:306` | 预期-日志降级 | `logger.warning("destructive-gate: dirwide-s2d guard internal error, fa` |
| `packages/destructive-gate/state/dirwide.py:343` | 预期-日志降级 | `logger.warning("destructive-gate: unparsed-prefix guard internal error` |
| `packages/destructive-gate/state/dirwide.py:378` | 预期-日志降级 | `logger.warning("destructive-gate: relocate-s2d guard internal error, f` |
| `packages/destructive-gate/state/s2d.py:202` | 预期-日志降级 | `logger.debug("destructive-gate: 读框架 hook 上限失败（%s），批量预算用默认 %.0fs",` |
| `packages/destructive-gate/state/s2d.py:270` | 防御-返回默认 | `return False` |
| `packages/destructive-gate/state/store.py:56` | 预期-日志降级 | `logger.warning("destructive-gate: atrm-s2d guard internal error, fail-` |
| `packages/destructive-gate/state/store.py:174` | 吞异常-静默 | `continue` |
| `packages/destructive-gate/state/xcopy.py:277` | 其他-需人读 | `failures.append(f"{root}: find 起不来（{type(e).__name__}）")` |
| `packages/injection-guard/__init__.py:225` | 预期-日志降级 | `logger.warning("injection-guard: cannot append %s: %s", path.name, exc` |
| `packages/injection-guard/__init__.py:236` | 预期-日志降级 | `logger.error("injection-guard: cannot write error log: %s", exc)` |
| `packages/injection-guard/__init__.py:270` | 预期-日志降级 | `logger.warning("injection-guard: probe write failed: %s", exc)` |
| `packages/injection-guard/__init__.py:306` | 预期-日志降级 | `logger.warning("injection-guard: apply_mode 失败（fail-secure）：%s", exc)` |
| `packages/injection-guard/__init__.py:312` | 预期-日志降级 | `logger.warning("injection-guard: append_dec 失败（不阻断）：%s", exc)` |
| `packages/injection-guard/__init__.py:346` | 其他-需人读 | `return {"risk": "error", "type": "ERROR", "reason": "L1 扫描器异常: %s" % e` |
| `packages/injection-guard/__init__.py:362` | 预期-日志降级 | `logger.error("injection-guard: failed to read API key: %s", exc)` |
| `packages/injection-guard/__init__.py:400` | 吞异常-静默 | `pass` |
| `packages/injection-guard/__init__.py:476` | 其他-需人读 | `return None, "审查异常: %s" % exc` |
| `packages/injection-guard/__init__.py:486` | 其他-需人读 | `return {"risk": "error", "type": "ERROR", "reason": "审查 prompt 加载失败: %` |
| `packages/injection-guard/__init__.py:556` | 防御-返回默认 | `return None` |
| `packages/injection-guard/__init__.py:669` | 其他-需人读 | `parsed = _PARSE_FAILED` |
| `packages/injection-guard/__init__.py:708` | 预期-日志降级 | `logger.warning("injection-guard: cannot realpath %r: %s", raw, exc)` |
| `packages/injection-guard/__init__.py:715` | 吞异常-静默 | `continue` |
| `packages/injection-guard/__init__.py:796` | 其他-需人读 | `parsed = None` |
| `packages/injection-guard/__init__.py:837` | 其他-需人读 | `try:` |
| `packages/injection-guard/__init__.py:840` | 防御-返回默认 | `return None` |
| `packages/injection-guard/__init__.py:879` | 预期-日志降级 | `logger.warning("injection-guard: whitelist check failed, screening any` |
| `packages/injection-guard/__init__.py:884` | 其他-需人读 | `try:` |
| `packages/injection-guard/__init__.py:887` | 其他-需人读 | `return _UNAVAILABLE_LITERAL` |
| `packages/injection-guard/__init__.py:910` | 预期-日志降级 | `logger.warning("injection-guard: 无法给结构化结果加注（%s）：%s", tool_name, exc)` |
| `packages/injection-guard/__init__.py:929` | 预期-日志降级 | `logger.warning("injection-guard: whitelist check failed, screening any` |
| `packages/injection-guard/__init__.py:939` | 其他-需人读 | `try:` |
| `packages/injection-guard/__init__.py:942` | 其他-需人读 | `return _UNAVAILABLE_LITERAL` |
| `packages/intent-drift-guard/__init__.py:98` | 吞异常-静默 | `pass` |
| `packages/intent-drift-guard/__init__.py:100` | 其他-需人读 | `try:` |
| `packages/intent-drift-guard/__init__.py:103` | 吞异常-静默 | `pass` |
| `packages/intent-drift-guard/__init__.py:199` | 吞异常-静默 | `pass` |
| `packages/intent-drift-guard/__init__.py:201` | 吞异常-静默 | `pass` |
| `packages/intent-drift-guard/__init__.py:208` | 吞异常-静默 | `pass` |
| `packages/intent-drift-guard/__init__.py:218` | 防御-返回默认 | `return None` |
| `packages/l0-safety-guard/audit/model.py:42` | 防御-返回默认 | `return {}` |
| `packages/l0-safety-guard/audit/model.py:196` | 吞异常-静默 | `pass` |
| `packages/l0-safety-guard/audit/model.py:198` | 吞异常-静默 | `pass` |
| `packages/l0-safety-guard/audit/model.py:236` | 防御-返回默认 | `return None` |
| `packages/l0-safety-guard/audit/model.py:242` | 吞异常-静默 | `pass` |
| `packages/l0-safety-guard/audit/model.py:338` | 其他-需人读 | `return {"error": "call_failed"}` |
| `packages/l0-safety-guard/audit/model.py:365` | 吞异常-静默 | `pass` |
| `packages/l0-safety-guard/checks/gate.py:170` | 预期-日志降级 | `logger.warning("l0-safety-guard: 子Agent产出落盘失败（不影响回复）: %s", _e)` |
| `packages/l0-safety-guard/checks/gate.py:226` | 预期-日志降级 | `logger.debug("l0-safety-guard: _post_tool_call error", exc_info=True)` |
| `packages/l0-safety-guard/checks/gate.py:273` | 其他-需人读 | `_nas_gate_cache.update({"mtime": m, "rules": None, "bad": True})` |
| `packages/l0-safety-guard/checks/gate.py:358` | 预期-日志降级 | `logger.debug("l0-safety-guard: nas_gate 落痕失败: %s", e)` |
| `packages/l0-safety-guard/checks/pre_tool.py:59` | 预期-日志降级 | `logger.warning("l0-safety-guard: nas_gate 检查异常（放行）: %s", e)` |
| `packages/l0-safety-guard/checks/pre_tool.py:312` | 预期-日志降级 | `logger.warning("l0-safety-guard: apply_mode 失败（fail-secure）：%s", exc)` |
| `packages/l0-safety-guard/checks/pre_tool.py:318` | 预期-日志降级 | `logger.warning("l0-safety-guard: append_dec 失败（不阻断）：%s", exc)` |
| `packages/l0-safety-guard/guard_protocol.py:41` | 其他-需人读 | `return GuardVerdict("block", f"适配器异常，按 fail-closed 处理：{exc}",` |
| `packages/l0-safety-guard/media/gate.py:53` | 吞异常-静默 | `pass` |
| `packages/l0-safety-guard/media/gate.py:105` | 预期-日志降级 | `logger.debug("l0-safety-guard: 话题快照落盘失败: %s", _e)` |
| `packages/l0-safety-guard/media/gate.py:117` | 预期-日志降级 | `logger.debug("l0-safety-guard: 话题快照读取失败: %s", _e)` |
| `packages/l0-safety-guard/media/gate.py:143` | 吞异常-静默 | `pass` |
| `packages/l0-safety-guard/media/gate.py:168` | 吞异常-静默 | `pass` |
| `packages/l0-safety-guard/media/gate.py:180` | 吞异常-静默 | `pass` |
| `packages/l0-safety-guard/media/gate.py:194` | 吞异常-静默 | `pass` |
| `packages/l0-safety-guard/media/gate.py:352` | 预期-日志降级 | `logger.warning("l0-safety-guard: MEDIA Gate 校验异常 %s: %s", type(e).__na` |
| `packages/l0-safety-guard/output/post.py:234` | 其他-需人读 | `parts.append(str(v))` |
| `packages/l0-safety-guard/output/post.py:300` | 其他-需人读 | `_AUDIT_UNAVAILABLE["why"] = "%s: %s: %s" % (_key_path_raw, type(exc)._` |
| `packages/l0-safety-guard/output/post.py:360` | 其他-需人读 | `# 2026-10-21 二轮审查修（队列 13f58669）：原来这里静默 return []，只有「读不到 key」` |
| `packages/l0-safety-guard/paths/nas.py:297` | 其他-需人读 | `_vpn_last_fail_time = _time.time()` |
| `packages/l0-safety-guard/paths/nas.py:323` | 预期-日志降级 | `logger.warning("l0-safety-guard: 后台 VPN 连接异常: %s", e)` |
| `packages/l0-safety-guard/paths/nas.py:335` | 其他-需人读 | `# DB-058（2026-11-15）：旧实现先 set 再 start，start() 抛异常（典型：线程数打满` |
| `packages/l0-safety-guard/paths/nas.py:379` | 预期-日志降级 | `logger.warning("l0-safety-guard: 读取 %s 失败(%s) ⇒ 子Agent产出目录回退 %s",` |
| `packages/l0-safety-guard/paths/rules.py:90` | 预期-日志降级 | `logger.error("l0-safety-guard: 读取 %s 失败(%s) → 无主机被放行（fail-closed）", _L` |
| `packages/l0-safety-guard/paths/rules.py:121` | 其他-需人读 | `return set()` |
| `packages/memory_summary_hook/__init__.py:51` | 预期-日志降级 | `logger.warning("memory-summary-hook: YAML parse failed, guard skipped"` |
| `packages/memory_summary_hook/__init__.py:93` | 吞异常-静默 | `continue  # 单条损坏不影响其余` |
| `packages/memory_summary_hook/__init__.py:144` | 预期-日志降级 | `logger.error("memory-summary-hook: composer 调用异常 ⇒ 不写 5K：%s", _ce)` |
| `packages/memory_summary_hook/__init__.py:179` | 预期-日志降级 | `logger.warning(f"memory-summary-hook: supersedes filter failed (fallba` |
| `packages/memory_summary_hook/__init__.py:257` | 预期-日志降级 | `logger.error(f"memory-summary-hook: 闸门不可用（{_ge}）⇒ 拒绝落盘（fail-closed）")` |
| `packages/memory_summary_hook/__init__.py:270` | 预期-日志降级 | `logger.warning(f"memory-summary-hook: regeneration failed: {e}")` |
| `packages/memory_summary_hook/__init__.py:310` | 预期-日志降级 | `logger.error("memory-summary-hook: compose 异常，索引保持原样：%s", _ce)` |
| `packages/memory_summary_hook/__init__.py:356` | 吞异常-静默 | `pass` |
| `packages/memory_summary_hook/__init__.py:364` | 预期-日志降级 | `logger.warning("memory-summary-hook: R5 检索异常，降级静态块：%s", _re)` |
| `packages/memory_summary_hook/__init__.py:381` | 预期-日志降级 | `logger.warning(f"memory-summary-hook: v3 门判定失败，回落老路径：{_e}")` |
| `packages/system_prompt_stability/__init__.py:46` | 预期-日志降级 | `logger.warning("system-prompt-stability: load baseline failed: %s", e)` |
| `packages/system_prompt_stability/__init__.py:65` | 预期-日志降级 | `logger.warning("system-prompt-stability: save baseline failed: %s", e)` |
| `packages/system_prompt_stability/__init__.py:80` | 预期-日志降级 | `logger.warning("system-prompt-stability: append event failed: %s", e)` |
| `packages/system_prompt_stability/__init__.py:131` | 预期-日志降级 | `logger.warning("system-prompt-stability: hook error: %s", e)` |
