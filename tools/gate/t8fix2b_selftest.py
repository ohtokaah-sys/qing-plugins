"""t8fix2b_selftest — T8-fix2b：F08 exclude expiry / F09 shell 展开补漏 / F10 push before=全0。"""
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
if REPO not in sys.path:
    sys.path.append(REPO)

from tools.gate import context as CTX  # noqa: E402
from tools.gate import coverage as C  # noqa: E402
from tools.gate.coverage import scan_shell  # noqa: E402


def _repo(tmp):
    r = os.path.join(tmp, 'r')
    os.makedirs(os.path.join(r, 'excl'))
    open(os.path.join(r, 'a.py'), 'w').write('print(1)\n')
    open(os.path.join(r, 'excl', 'b.py'), 'w').write('print(2)\n')
    subprocess.run(['git', '-C', r, 'init', '-q'], check=True)
    subprocess.run(['git', '-C', r, 'add', '-A'], check=True)
    subprocess.run(['git', '-C', r, '-c', 'user.name=t', '-c', 'user.email=t@t.invalid', 'commit', '-qm', 'c'], check=True)
    sha = subprocess.run(['git', '-C', r, 'rev-parse', 'HEAD'], capture_output=True, text=True).stdout.strip()
    return r, sha


def _pol(excl):
    return {'scope': {'include': ['**/*.py'], 'name_aliases': ['ZZ'], 'exclude': excl},
            'env': {'allow_no_env_reads': {'reason': 'fixture no env', 'owner': 'tester', 'expiry': '2027-06-30'}}}


def main():
    from tools.gate import _fixture_guard as FG
    FG.require([".github/workflows/gate.yml"], "T8FIX2B 需要 .github/workflows/gate.yml 夹具")
    results = []

    def rec(name, ok, detail=''):
        results.append((name, bool(ok), detail))
        print('%s %s %s' % ('PASS' if ok else 'FAIL', name, str(detail)[:150]))

    tmp = tempfile.mkdtemp(prefix='t8fix2b_')
    r, sha = _repo(tmp)

    o = C.compute(r, sha, _pol([{'glob': 'excl/**', 'reason': 'r', 'owner': 'o', 'expiry': '2020-01-01'}]))
    rec('f08_expired_exclude_unverified',
        o['verdict']['rc'] == 2 and any('exclude-expired' in x for x in o['verdict']['reasons']), o['verdict'])
    o = C.compute(r, sha, _pol([{'glob': 'excl/**', 'reason': 'r', 'owner': 'o', 'expiry': '2099-01-01'}]))
    rec('f08_future_exclude_pass', o['verdict']['rc'] == 0 and o['files_in_scope'] == 1,
        (o['verdict'], o['files_in_scope']))
    o = C.compute(r, sha, _pol([{'glob': 'excl/**', 'reason': 'r', 'owner': 'o'}]))
    rec('f08_missing_expiry_unverified',
        o['verdict']['rc'] == 2 and any('exclude-missing-expiry' in x for x in o['verdict']['reasons']), o['verdict'])

    s = scan_shell('echo ${!NAME}')
    rec('f09_indirect_dynamic', s['dynamic'] == 1 and s['env'] == [], s)
    s = scan_shell('echo ${#HOME}')
    rec('f09_len_env', s['env'] == ['HOME'], s)
    s = scan_shell('printenv FOO BAR')
    rec('f09_printenv_args_env', s['env'] == ['BAR', 'FOO'], s)
    s = scan_shell('printenv')
    rec('f09_printenv_noargs_dynamic', s['dynamic'] == 1 and s['env'] == [], s)

    clone = os.path.join(tmp, 'c')
    subprocess.run(['git', 'clone', '-q', REPO, clone], check=True)
    csha = subprocess.run(['git', '-C', clone, 'rev-parse', 'HEAD'], capture_output=True, text=True).stdout.strip()
    try:
        ctx = CTX.build_context(clone, mode='push-main', head=csha,
                                event={'before': '0' * 40, 'after': csha, 'ref': 'refs/heads/main'},
                                ci_trusted=True, policy_path='gate-policy.json')
        errs = ' '.join(str(x) for x in (ctx.errors or []))
        rec('f10_before_zero_fail_closed',
            getattr(ctx, 'error_rc', None) == 2 and ('ZERO' in errs),
            (getattr(ctx, 'error_rc', None), errs[:90]))
    except Exception as e:  # noqa: BLE001  # reason: 夹具失败原因直接回报
        rec('f10_before_zero_fail_closed', False, '%s:%s' % (type(e).__name__, str(e)[:100]))

    gy = open(os.path.join(REPO, '.github', 'workflows', 'gate.yml')).read()
    rec('f02_f10_gate_yml_annotated',
        'T8-fix2b F02' in gy and 'T8-fix2b F10' in gy and 'exit 0' in gy and 'PUSH_BEFORE' in gy,
        ('F02' in gy, 'PUSH_BEFORE' in gy))

    shutil.rmtree(tmp, ignore_errors=True)
    npass = sum(1 for _n, ok, _d in results if ok)
    print('T8FIX2B_SELFTEST total=%d pass=%d fail=%d' % (len(results), npass, len(results) - npass))
    return 0 if npass == len(results) else 1


if __name__ == '__main__':
    raise SystemExit(main())
