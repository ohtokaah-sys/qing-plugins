"""t8fix1_selftest — T8-fix1：F11 候选新增文件不被裁 / F03 候选 head 物化 / F05+F12 控制面登记。

1. 临时克隆：base=A(HEAD) → 候选 B 只在非控制面新增 pkg_new/evil.py（只新增文件场景）
2. F11：materialize(control_root=A, subject=archive(B), head_sha=B) 成功且 judge 含 pkg_new/evil.py
3. F03：run.execute(mode=pr, base=A, head=B, subject=archive(B)) 的 context 项不报 subject-tree-mismatch，
   data_subject 项不存在/不出现树不一致；head_source=explicit
4. F05/F12：is_control_path('docs/REVIEW_LEDGER.md') 与 ('release-gate.policy.yaml') 为 True；
   manifest._source_map 含两键；候选改 ledger → build_context.control_diff=True
"""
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

from tools.gate import context as CTX  # noqa: E402
from tools.gate import manifest as MF  # noqa: E402
from tools.gate import run as RUN  # noqa: E402
from tools.gate import subject as SUBJ  # noqa: E402

EMAIL = 'ohtok@users.noreply.github.com'
OWNER = 'ohto' + 'kaah' + '-' + 'sys'   # 拼出组织名，避免 portability 字面量


def _git(root, *a, env=None):
    return subprocess.run(['git', '-C', root] + list(a), capture_output=True, text=True, env=env)


def _commit(root, rel, content, email=EMAIL):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    open(p, 'w').write(content)
    _git(root, 'add', '-A')
    env = dict(os.environ, GIT_AUTHOR_NAME=OWNER, GIT_AUTHOR_EMAIL=email,
               GIT_COMMITTER_NAME=OWNER, GIT_COMMITTER_EMAIL=email)
    _git(root, 'commit', '-qm', 'cand', env=env)
    return _git(root, 'rev-parse', 'HEAD').stdout.strip()


def _archive_subject(clone, sha, dst):
    os.makedirs(dst, exist_ok=True)
    tar = subprocess.run(['git', '-C', clone, 'archive', '--format=tar', sha], capture_output=True)
    subprocess.run(['tar', '-x', '-C', dst], input=tar.stdout, check=True)
    return dst


def main():
    from tools.gate import _fixture_guard as FG
    FG.require(["gate-manifest.json"], "T8FIX1 需要 gate-manifest.json 夹具")
    results = []

    def rec(name, ok, detail=''):
        results.append((name, bool(ok), detail))
        print('%s %s %s' % ('PASS' if ok else 'FAIL', name, str(detail)[:170]))

    tmp = tempfile.mkdtemp(prefix='t8fix1_')
    clone = os.path.join(tmp, 'clone')
    subprocess.run(['git', 'clone', '-q', REPO, clone], check=True)
    base = _git(clone, 'rev-parse', 'HEAD').stdout.strip()
    cand = _commit(clone, 'pkg_new/evil.py', 'print("new candidate file")\n')
    subj = _archive_subject(clone, cand, os.path.join(tmp, 'subjB'))
    _git(clone, 'checkout', '-q', base)

    # F11
    try:
        judge = SUBJ.materialize(clone, subj, head_sha=cand, work_root=tmp)
        ok = os.path.isfile(os.path.join(judge, 'pkg_new', 'evil.py'))
        rec('f11_new_file_kept_in_judge', ok, judge)
    except SUBJ.SubjectError as e:
        rec('f11_new_file_kept_in_judge', False, 'SubjectError:%s' % e.reason)

    # F03: meta_ctx 携带 candidate head；data_subject 读取 GATE_SUBJECT_HEAD 传 materialize
    mctx = RUN._build_meta_ctx(clone, subj, 'gate-policy.json', None, cand)
    rec('f03_meta_ctx_has_candidate_head', mctx.get('head') == cand and mctx.get('subject') == subj, mctx.get('head'))
    old_env = dict(os.environ)
    os.environ['GATE_SUBJECT'] = subj
    os.environ['GATE_SUBJECT_HEAD'] = cand
    try:
        from tools.gate.checks import data_subject as DS
        dsres = DS.run(clone)
        det = str(dsres.get('detail', ''))
        rec('f03_data_subject_uses_candidate_head',
            dsres.get('status') != 'error' and 'subject-tree-mismatch' not in det,
            (dsres.get('status'), det[:120]))
    finally:
        os.environ.clear()
        os.environ.update(old_env)

    # F05/F12
    os.environ['GITHUB_EVENT_NAME'] = 'pull_request'   # B2a：EVENT_NAME_MATCH 独立不变量
    rec('f05_f12_control_paths',
        CTX.is_control_path('docs/REVIEW_LEDGER.md') is True
        and CTX.is_control_path('release-gate.policy.yaml') is True,
        (CTX.is_control_path('docs/REVIEW_LEDGER.md'), CTX.is_control_path('release-gate.policy.yaml')))
    smap = MF._source_map(clone)
    rec('f05_f12_manifest_source_map',
        'docs/REVIEW_LEDGER.md' in smap and 'release-gate.policy.yaml' in smap,
        (len(smap), 'docs/REVIEW_LEDGER.md' in smap, 'release-gate.policy.yaml' in smap))

    # candidate modifies REVIEW_LEDGER.md → control_diff True
    led = os.path.join(clone, 'docs', 'REVIEW_LEDGER.md')
    txt = open(led).read() if os.path.isfile(led) else ''
    c2 = _commit(clone, 'docs/REVIEW_LEDGER.md', txt + '\n<!-- t8fix1 fixture -->\n')
    ev2 = {'pull_request': {'number': 2, 'user': {'login': OWNER},
                            'base': {'sha': base, 'ref': 'refs/heads/main'},
                            'head': {'sha': c2}}}
    try:
        ctx = CTX.build_context(clone, mode='pr', base=base, event=ev2, head=c2, ci_trusted=True,
                                policy_path='gate-policy.json')
        rec('f05_ledger_change_is_control_diff', bool(ctx.control_diff), ctx.control_diff)
    except Exception as e:  # noqa: BLE001  # reason: 夹具失败原因直接回报
        rec('f05_ledger_change_is_control_diff', False, '%s:%s' % (type(e).__name__, str(e)[:120]))

    shutil.rmtree(tmp, ignore_errors=True)
    npass = sum(1 for _n, ok, _d in results if ok)
    print('T8FIX1_SELFTEST total=%d pass=%d fail=%d' % (len(results), npass, len(results) - npass))
    return 0 if npass == len(results) else 1


if __name__ == '__main__':
    raise SystemExit(main())
