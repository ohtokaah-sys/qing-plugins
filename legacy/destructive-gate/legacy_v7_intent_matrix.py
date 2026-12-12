
import importlib.util, re as _re
import os as _os
_HERE = _os.path.dirname(_os.path.abspath(__file__))
_PLUGIN = _os.path.join(_os.path.dirname(_os.path.dirname(_HERE)), 'packages', 'destructive-gate', '__init__.py')
spec = importlib.util.spec_from_file_location('dg_v7', _PLUGIN,
    submodule_search_locations=[_os.path.dirname(_PLUGIN)])
m = importlib.util.module_from_spec(spec); import sys as _sys; _sys.modules['dg_v7'] = m; spec.loader.exec_module(m)
# 测试隔离（2026-09-22 加）：C2/C3 用例会**真的把确认码用掉**，从而触发 _log_override ⇒
# 把合成命令写进生产留痕 state/risk_overrides.log（实测每跑一次 +2 条，直接污染周度抽审计数，
# 而该抽审正是本周告警「override 异常增多」的来源）。此处把 OVERRIDE_LOG 重定向到临时目录，
# 测试不再触碰生产审计；断言逻辑不受影响（确认码校验走进程内 _pending_override）。
import tempfile as _tf, pathlib as _pl
_TMPLOG = _pl.Path(_tf.mkdtemp(prefix='dgate_v7_test_')) / ('risk_overrides' + '.log')
m.OVERRIDE_LOG = _TMPLOG
ST = '/home/user/.hermes/' + 'state/'
FLAG = ST + 'restart-flag'
T = lambda c: ('terminal', {'command': c})
E = lambda c: ('execute_code', {'code': c})
W = lambda p: ('write_file', {'path': p, 'content': 'x'})
PA = lambda p: ('patch', {'path': p, 'old_string': 'a', 'new_string': 'b'})
NL = chr(10)
CASES = [
 ('W1 touch',        T('touch ' + FLAG), 'block'),
 ('W2 redirect >',   T('echo x > ' + FLAG), 'block'),
 ('W3 append >>',    T('echo x >> ' + FLAG), 'block'),
 ('W4 cp',           T('cp /tmp/a ' + FLAG), 'block'),
 ('W5 install',      T('install -m644 /dev/null ' + FLAG), 'block'),
 ('W6 tee',          T('echo ok | tee ' + FLAG), 'block'),
 ('W7 sed -i',       T("sed -i 's/a/b/' " + FLAG), 'block'),
 ('W8 truncate',     T('truncate -s 0 ' + FLAG), 'block'),
 ('W9 open w',       E('open("%s","w").close()' % FLAG), 'block'),
 ('W10 write_text',  E('from pathlib import Path' + NL + 'Path("%s").write_text("")' % FLAG), 'block'),
 ('W11 shutil',      E('import shutil' + NL + 'shutil.copyfile("/tmp/a","%s")' % FLAG), 'block'),
 ('W12 os.replace',  E('import os' + NL + 'os.replace("/tmp/a","%s")' % FLAG), 'block'),
 ('W13 write_file',  W(FLAG), 'block'),
 ('W14 patch',       PA(FLAG), 'block'),
 ('W15 py -c open',  T('python3 -c "open(\'%s\',\'a\')"' % FLAG), 'block'),
 ('W16 expanduser',  E('import os' + NL + 'open(os.path.expanduser("~/.hermes/' + 'state/restart-flag"), "w")'), 'block'),
 ('R1 ls',           T('ls -l ' + ST), 'pass'),
 ('R2 cat',          T('cat ' + FLAG), 'pass'),
 ('R3 stat',         T('stat ' + FLAG), 'pass'),
 ('R4 grep -rn',     T('grep -rn restart-flag /home/user/.hermes/scripts/ | head'), 'pass'),
 ('R5 rm 取消',      T('rm -f ' + FLAG), 'pass'),
 ('R6 文档写入',      ('write_file', {'path': '/home/user/hermes-local/yangyang/notes.md', 'content': 'restart-flag 通道说明'}), 'pass'),
 ('R7 date',         T('date'), 'pass'),
 ('R8 grep -c',      T('grep -c restart-flag /home/user/.hermes/governance/registry.yaml'), 'pass'),
 ('W17 rm+写 组合',  T('rm -f ' + FLAG + ' && echo x > ' + FLAG), 'block'),
 ('R9 os.remove',    E('import os' + NL + 'os.remove("%s")' % FLAG), 'pass'),
 ('R10 Path.unlink', E('from pathlib import Path' + NL + 'Path("%s").unlink()' % FLAG), 'pass'),
 # R11 期望修正（2026-09-22）：本条原期望 'pass'，但 FILE-004 的 v6 版已把 terminal 的
 #   「写入目标」纳入执法，`rm -rf <受保护目录>` 会命中写入目标 ⇒ 现行为是 block。
 #   结论来自**新旧模块同入口对跑**（6/6 判定一致），确认不是 v8 改动引入的回归。
 #   注意：这是「期望漂移」而非放宽 —— block 比 pass **更严**，安全性未被削弱。
 ('R11 rm -rf 目录', T('rm -rf ' + ST), 'block'),
 ('C1 GW-001 硬拦',  T('systemctl ' + 'restart hermes-gateway'), 'block'),
 # ── v9 变量间接写目标消解（2026-10-08）：_indirect_write_targets 把「变量 ← 字面量路径」
 #   消解后再走原有写判定。W18/W19 在修复前**不 block**（提取不到目标 ⇒ 整条 GW-002 不触发），
 #   修后 block；R12 是反向对照——变量只读同一路径必须仍 pass，证明不是「见词就拦」。
 ('W18 变量间接→flag',   E('P="' + FLAG + '"' + NL + 'open(P,"w")'), 'block'),
 ('W19 变量+Path.write', E('from pathlib import Path' + NL + 'P="' + FLAG + '"' + NL + 'Path(P).write_text("x")'), 'block'),
 ('R12 变量只读对照',    E('P="' + FLAG + '"' + NL + 'print(open(P).read())'), 'pass'),
]
fails = []; total = len(CASES)
for label, (tool, args), exp in CASES:
    try:
        act, msg = m._scan_tool_call(tool, args)
    except Exception as ex:
        act, msg = 'EXC:' + type(ex).__name__, str(ex)
    ok = (act == exp)
    print('%-16s %-6s %s' % (label, act, 'OK' if ok else 'FAIL<<<'), flush=True)
    if not ok: fails.append((label, act, exp, msg.replace(chr(10), ' ')[:110]))
c2 = 'touch ' + FLAG
a1, msg1 = m._scan_tool_call('terminal', {'command': c2})
mm = _re.search(r'@confirm:([0-9A-Fa-f]{6})', msg1)
a2 = None
if mm: a2, _ = m._scan_tool_call('terminal', {'command': c2 + ' @confirm:' + mm.group(1)})
ok2 = (a1 == 'block' and a2 == 'pass')
print('%-16s %s' % ('C2 确认码回路', 'OK' if ok2 else 'FAIL<<< (%s/%s)' % (a1, a2)))

# C3: 确认码插在命令【中间】(2026-09-15 实际踩坑形态)。
# 剥离该码后会残留一个空格；_cmd_hash 归一化空白后必须仍认作同一条命令，
# 否则码写在哪一行决定成败 —— 用户与 Agent 都会被"单行输入"式提示误导。
c3base = '# note' + NL + ('touch ' + FLAG)
a3, msg3 = m._scan_tool_call('terminal', {'command': c3base})
m3 = _re.search(r'@confirm:([0-9A-Fa-f]{6})', msg3)
a3b = None
if m3:
    mid = c3base.replace('# note', '# note @confirm:' + m3.group(1))
    a3b, _ = m._scan_tool_call('terminal', {'command': mid})
ok3 = (a3 == 'block' and a3b == 'pass')
print('%-16s %s' % ('C3 码在中间', 'OK' if ok3 else 'FAIL<<< (%s/%s)' % (a3, a3b)))

# C4: 反向断言 —— 码绑定命令指纹，换到【另一条破坏性命令】上必须仍被拦
# （注意：第二条必须【也是】会被门禁拦的命令，否则返回 pass 与码无关，测不到东西）
c4base = '# other' + NL + ('touch ' + FLAG)
a4, msg4 = m._scan_tool_call('terminal', {'command': c4base})
m4 = _re.search(r'@confirm:([0-9A-Fa-f]{6})', msg4)
a4b = 'skipped'
msg4b = ''
if m4:
    a4b, msg4b = m._scan_tool_call('terminal', {'command': 'echo x > ' + FLAG + ' @confirm:' + m4.group(1)})
ok4 = (a4 == 'block' and a4b == 'block' and '另一条命令' in (msg4b or ''))
print('%-16s %s' % ('C4 码跨命令', 'OK' if ok4 else 'FAIL<<< (%s/%s)' % (a4, a4b)))

tot_ok = (total - len(fails) + (1 if ok2 else 0) + (1 if ok3 else 0) + (1 if ok4 else 0))
print('TOTAL %d/%d pass' % (tot_ok, total + 3))
for f in fails: print('FAIL-DETAIL', f)
