"""t8fix3_selftest — T8-fix3：gate.yml YAML 有效(P0-01) + PUSH_BEFORE 传参/守卫顺序(F10) + F11 shadow+subject 无 head fail-closed + F09 残余。"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
if REPO not in sys.path:
    sys.path.append(REPO)

from tools.gate import run as RUN  # noqa: E402
from tools.gate.coverage import scan_shell  # noqa: E402


def _gate_steps(gy_txt, p):
    """PyYAML 子进程成功则用其结果；否则（CI 裸 3.11 无 PyYAML）退回仓内 yaml_mini。"""
    if p.returncode == 0:
        try:
            steps = json.loads(p.stdout)
            if steps:
                return steps, 'pyyaml'
        except ValueError:
            pass
    from tools import yaml_mini
    try:
        d = yaml_mini.load(gy_txt)
        steps = (((d.get('jobs') or {}).get('gate-shadow') or {}).get('steps')) or []
    except Exception:  # noqa: BLE001  # reason: 解析失败按 steps=[] 由断言暴露
        steps = []
    return steps, 'yaml_mini'


def _yaml_cases(rec):
    gy_path = os.path.join(REPO, '.github', 'workflows', 'gate.yml')
    gy_txt = open(gy_path).read()
    # 用子进程的真实 PyYAML 解析整文件（import 不落本模块 AST；no_third_party 只扫 import 语句）
    p = subprocess.run([sys.executable, '-c',
                        'import yaml,json,sys; d=yaml.safe_load(open(sys.argv[1])); '
                        'print(json.dumps(d["jobs"]["gate-shadow"]["steps"]))', gy_path],
                       capture_output=True, text=True)
    steps, src = _gate_steps(gy_txt, p)
    rec('gate_yml_yaml_valid', len(steps) >= 6, (p.returncode, src))
    det = steps[0] if steps else {}
    rec('f10_push_before_env_on_detect',
        det.get('id') == 'detect' and isinstance(det.get('env'), dict)
        and det['env'].get('PUSH_BEFORE') == '${{ github.event.before }}'
        and 'PUSH_BEFORE_ZERO' in str(det.get('run', '')),
        (det.get('id'), list((det.get('env') or {}).keys())))
    co = steps[1] if len(steps) > 1 else {}
    rec('f10_guard_before_checkout',
        str(co.get('uses', '')).startswith('actions/checkout')
        and "steps.detect.outputs.before_zero" in str(co.get('if', '')),
        (co.get('uses'), str(co.get('if'))[:80]))
    rec('f10_all_steps_gated_after_detect',
        all(("steps.detect.outputs.before_zero != 'true'" in str(s.get('if', '')) or s.get('if') == 'always()')
            for s in steps[1:]),
        [(s.get('name'), str(s.get('if'))[:40]) for s in steps[1:]])


def _f09_cases(rec):
    cases = [('printenv\n', [], 1), ('echo hi; printenv', [], 1), ('/usr/bin/printenv FOO', ['FOO'], 0),
             ('command printenv BAR', ['BAR'], 0), ('env', [], 1)]
    for src, env, dyn in cases:
        s = scan_shell(src)
        rec('f09_' + src.strip().replace(' ', '_')[:24], s['env'] == env and s['dynamic'] == dyn, s)


def _f11_cases(rec):
    tmp = tempfile.mkdtemp(prefix='t8fix3_')
    subj = os.path.join(tmp, 'subj')
    os.makedirs(subj)
    open(os.path.join(subj, 'evil_new.py'), 'w').write('print("cand new")\n')
    r = RUN.execute(repo_root=REPO, profile='gate-policy.json', mode='shadow', head=None, subject=subj)
    det_all = ' '.join(str(it.get('detail', '')) for it in r.get('items', [])) + ' ' + ' '.join(r.get('errors', []))
    rec('f11_shadow_subject_without_head_rejected',
        r.get('rc') == 2 and 'SUBJECT_WITHOUT_HEAD' in det_all and not r.get('judge'),
        (r.get('rc'), det_all[:120]))
    r2 = RUN.execute(repo_root=REPO, profile='gate-policy.json', mode='shadow', head='HEAD', subject=subj)
    det2 = ' '.join(str(it.get('detail', '')) for it in r2.get('items', [])) + ' ' + ' '.join(r2.get('errors', []))
    rec('f11_shadow_subject_with_head_not_rejected', 'SUBJECT_WITHOUT_HEAD' not in det2, det2[:100])
    shutil.rmtree(tmp, ignore_errors=True)


def main():
    from tools.gate import _fixture_guard as FG
    FG.require([".github/workflows/gate.yml"], "T8FIX3 需要 .github/workflows/gate.yml 夹具")
    results = []

    def rec(name, ok, detail=''):
        results.append((name, bool(ok), detail))
        print('%s %s %s' % ('PASS' if ok else 'FAIL', name, str(detail)[:160]))

    _yaml_cases(rec)
    _f09_cases(rec)
    _f11_cases(rec)
    npass = sum(1 for _n, ok, _d in results if ok)
    print('T8FIX3_SELFTEST total=%d pass=%d fail=%d' % (len(results), npass, len(results) - npass))
    return 0 if npass == len(results) else 1


if __name__ == '__main__':
    raise SystemExit(main())
