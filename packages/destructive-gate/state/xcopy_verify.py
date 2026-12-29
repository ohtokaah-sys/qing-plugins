"""跨盘副本内容级校验（sha256 / 条目数+字节数 / s2d 二次判定；自 __init__.py 按符号名无损搬移）。

判据：候选发现见 xcopy；本模块只负责「副本与目标是否内容一致」，返回 ok/mismatch/absent/unknown。
"""
import hashlib
import os
import subprocess
import sys
import time

from .s2d_bridge import s2d_disabled_note, s2d_enabled, s2d_gate_path
from .xcopy import _XCOPY_VERIFY_BUDGET, _xcopy_kind, _xcopy_shape
from .xcopy import _xcopy_declared_copies, _xcopy_roots, _xcopy_search, _xcopy_volatile_note


def _xcopy_sha(path: str, deadline: float):
    h = hashlib.sha256()
    try:
        with open(path, 'rb') as f:
            while True:
                if time.time() > deadline:
                    return None
                chunk = f.read(1 << 20)
                if not chunk:
                    break
                h.update(chunk)
    except OSError:
        return None
    return h.hexdigest()


def _xcopy_deep_judge(target: str, cand: str):
    """目录副本的二次内容判定：直接问 s2d_gate is-valid-backup（口径只留那一份）。

    返回 ('valid'|'invalid'|'unavailable', 输出)。判据取不到时返回 unavailable，
    调用方退回「条目数 + 字节数」判定并在放行文案里留痕（不假装做过二次判定）。
    """
    gate = s2d_gate_path()
    if not s2d_enabled():
        return 'unavailable', f'§2D 集成未启用（{s2d_disabled_note()}）'
    if not gate or not os.path.exists(gate):
        return 'unavailable', f's2d_gate 不存在：{gate}'
    try:
        r = subprocess.run([sys.executable, gate, "is-valid-backup", target, cand],
                           capture_output=True, text=True, timeout=_XCOPY_VERIFY_BUDGET)
    except (subprocess.TimeoutExpired, OSError) as e:
        return 'unavailable', f'is-valid-backup 调用失败：{type(e).__name__}'
    out = ((r.stdout or '') + (r.stderr or '')).strip()
    if 'S2D-VALID-BACKUP' in out:
        return 'valid', out
    if 'S2D-INVALID-BACKUP' in out:
        return 'invalid', out
    return 'unavailable', f'is-valid-backup 无判定标记 rc={r.returncode} {out[:120]}'
def _xcopy_verify(target: str, cand: str, deadline: float):
    """内容级证明。返回 (status, detail)；status ∈ ok / mismatch / absent / unknown。"""
    if not os.path.exists(cand):
        return 'absent', f'副本尚未产生/不存在：{cand}'
    t_dir, c_dir = os.path.isdir(target), os.path.isdir(cand)
    t_file, c_file = os.path.isfile(target), os.path.isfile(cand)
    if t_dir and c_dir:
        return _xcopy_verify_dir(target, cand, deadline)
    if t_file and c_file:
        return _xcopy_verify_file(target, cand, deadline)

    return 'mismatch', (f'副本类型不同：目标 {os.path.abspath(os.path.expanduser(target))} 是'
                        f'{_xcopy_kind(target)}，候选 {cand} 是{_xcopy_kind(cand)}')


def _xcopy_verify_dir(target: str, cand: str, deadline: float):
    """目录副本：条目数+总字节 → s2d_gate 二次判定 → TOCTOU 复取状态。"""

    try:
        pre_t = os.stat(target)
        pre_c = os.stat(cand)
    except OSError as e:
        return 'unknown', f'取目录状态失败：{type(e).__name__}'
    s1 = _xcopy_shape(target, deadline)
    s2 = _xcopy_shape(cand, deadline)
    if s1 is None or s2 is None:
        return 'unknown', f'目录条目统计未完成/超时：{cand}'
    d1 = f'{s1[0]} 个文件 / {s1[1]} 字节'
    d2 = f'{s2[0]} 个文件 / {s2[1]} 字节'
    if s1 != s2:
        return 'mismatch', f'目录条目不一致：目标 {d1} vs 副本 {d2}（{cand}）'
    st, out = _xcopy_deep_judge(target, cand)
    if st == 'invalid':
        return 'mismatch', f'目录内容二次判定不一致：{out[:200]}（目标 {d1} / 副本 {d2}；{cand}）'
    # 审查发现 f064537d8（TOCTOU）：目录根的 mtime 只反映直接子项变化 ⇒ 弱校验，
    #   但与文件分支口径一致（算完再复取状态，变了就判不了）。
    try:
        post_t = os.stat(target)
        post_c = os.stat(cand)
    except OSError as e:
        return 'unknown', f'统计完条目后重取目录状态失败：{type(e).__name__}'
    if ((post_t.st_mtime_ns, post_t.st_ino) != (pre_t.st_mtime_ns, pre_t.st_ino)
            or (post_c.st_mtime_ns, post_c.st_ino) != (pre_c.st_mtime_ns, pre_c.st_ino)):
        return 'unknown', f'条目统计期间目标/副本目录被并发改动（TOCTOU），判不了：{cand}'
    note = '' if st == 'valid' else f'［s2d_gate 二次判定不可用（{out[:60]}），仅按条目数+字节数判定］'
    return 'ok', f'目录副本一致：目标 {d1} = 副本 {d2}{note}（{cand}）'


def _xcopy_verify_file(target: str, cand: str, deadline: float):
    """文件副本：大小 → sha256 逐字节 → TOCTOU 复取状态。"""

    try:
        pre_t = os.stat(target)
        pre_c = os.stat(cand)
    except OSError as e:
        return 'unknown', f'取文件状态失败：{type(e).__name__}'
    if pre_t.st_size != pre_c.st_size:
        return 'mismatch', (f'副本大小不同：目标 {pre_t.st_size} 字节 vs 副本 '
                            f'{pre_c.st_size} 字节（{cand}）')
    h1 = _xcopy_sha(target, deadline)
    h2 = _xcopy_sha(cand, deadline)
    if h1 is None or h2 is None:
        return 'unknown', f'sha256 未算完/超时，无法判定：{cand}'
    if h1 != h2:
        return 'mismatch', f'副本内容不一致：目标 sha256={h1} vs 副本 sha256={h2}（{cand}）'
    # 审查发现 f064537d8（TOCTOU）：算 sha 期间文件被并发改写 → 判不了，不许放行
    try:
        post_t = os.stat(target)
        post_c = os.stat(cand)
    except OSError as e:
        return 'unknown', f'算完 sha 后重取状态失败：{type(e).__name__}'
    if ((post_t.st_size, post_t.st_mtime_ns) != (pre_t.st_size, pre_t.st_mtime_ns)
            or (post_c.st_size, post_c.st_mtime_ns) != (pre_c.st_size, pre_c.st_mtime_ns)):
        return 'unknown', f'sha256 校验期间目标/副本被并发改动（TOCTOU），判不了：{cand}'
    return 'ok', f'副本 sha256 一致：{h1}（目标=副本，{pre_t.st_size} 字节；{cand}）'


def _xcopy_backup_verdict(target: str, scan_text: str = "") -> dict:
    """跨盘副本是否构成「合格备份」。

    返回 {status, detail, roots, candidates, target}：
      ok       → 内容级证明通过（detail 里带 sha / 条目数+字节数）
      mismatch → **本次命令自己声明的**副本校验不通过（真备份错了，不是缺）
      unknown  → 判不了（find 超时 / 读失败）
      missing  → 没找到内容一致的副本（缺）；同名但内容不同的只作补充说明

    候选分两级（2026-11-23 t_c9e9f463）：
      ① 声明副本：本次命令文本里 cp/rsync 的落点 —— 优先级最高，校验通过即放行；
      ② 同名搜索：只作**补充**。同名只证明名字撞了，不证明「备份对了」也不证明「备份错了」，
         所以它的不一致不进 'mismatch' 结论，只在 missing 文案里报「另有 N 个同名目录内容不同」。
         旧实现把两级候选混在一个列表里、任一 mismatch 就整体判 'mismatch'，后果是拿
         `<external-disk>/pstest/t`（历史残留、恰好同名）当副本比对，把人往「你备份错了」上误导。
    """
    info = {'status': 'missing', 'detail': '', 'roots': [], 'candidates': [],
            'target': target}
    if not target or not os.path.exists(target):
        info['status'] = 'unknown'
        info['detail'] = f'目标不存在或不可读，无法比对：{target}'
        return info
    deadline = time.time() + _XCOPY_VERIFY_BUDGET
    roots = _xcopy_roots(target)
    info['roots'] = roots
    _cache: dict = {}

    def _verify(c: str):
        if c not in _cache:
            _cache[c] = _xcopy_verify(target, c, deadline)
        return _cache[c]
    declared, found, failures, blind = _xcopy_candidate_lists(target, scan_text, roots, _verify)
    bn = _xcopy_blind_note(blind)
    cands = _xcopy_merge_cands(declared, found)
    info['candidates'] = cands
    info['declared'] = declared
    _hit, _buckets = _xcopy_scan_cands(info, cands, declared, _verify, failures)
    if _hit is not None:
        return _hit
    return _xcopy_verdict_tail(info, _buckets, roots, bn)



def _xcopy_candidate_lists(target: str, scan_text: str, roots: list, _verify):
    """① 命令自己声明的副本（去重）② 同名搜索交给判定器（浅层全不合格会继续往深扫）。"""

    declared: list = []
    for c in _xcopy_declared_copies(target, scan_text):
        if c not in declared:
            declared.append(c)
    # 同名搜索交给判定器：浅层候选全不合格时会继续往深扫，不拿同名无关目录凑结论。
    found, failures, blind = _xcopy_search(target, roots,
                                           is_ok=lambda c: _verify(c)[0] == 'ok')
    return declared, found, failures, blind


def _xcopy_blind_note(blind: list) -> str:
    """搜索盲区提示：无读权限、未被搜索覆盖的子目录，避免「没搜到 = 不存在」的假结论。"""

    return ('；搜索盲区（下列子目录无读权限、未被搜索覆盖，请自查是否有副本落在里面'
          + (f'；共 {len(blind)} 处，仅列前 2 处' if len(blind) > 2 else '')
          + '）：' + '、'.join(blind[:2])) if blind else ''


def _xcopy_merge_cands(declared: list, found: list) -> list:
    """声明副本在前、同名搜索结果在后（去重，保持发现顺序）。"""
    cands = list(declared)

    for c in found:
        if c not in cands:
            cands.append(c)
    return cands


def _xcopy_buckets(mism_d: list, mism_f: list, unknown: list, absent: list,
                   failures: list) -> dict:
    """把三类证据收成一个包裹（与 _xcopy_backup_verdict 的局部变量同名，便于原文搬运）。"""
    return {'mism_d': mism_d, 'mism_f': mism_f, 'unknown': unknown,
            'absent': absent, 'failures': failures}


def _xcopy_scan_cands(info: dict, cands: list, declared: list, _verify, failures: list):
    """按候选顺序找第一个内容一致的副本 → (info, buckets)；都不 ok → (None, buckets)。"""
    mism_d, mism_f, unknown, absent = [], [], [], []

    for c in cands:
        st, detail = _verify(c)
        tag = _xcopy_volatile_note(c)
        if st == 'ok':
            info['status'] = 'ok'
            info['detail'] = detail + (('；' + tag) if tag else '')
            info['matched'] = c
            info['volatile'] = bool(tag)
            info['declared_hit'] = c in declared
            return info, _xcopy_buckets(mism_d, mism_f, unknown, absent, failures)
        if st == 'mismatch':
            (mism_d if c in declared else mism_f).append((c, detail))
        elif st == 'unknown':
            unknown.append(detail)
        else:
            absent.append(detail)
    return None, _xcopy_buckets(mism_d, mism_f, unknown, absent, failures)


def _xcopy_verdict_tail(info: dict, buckets: dict, roots: list, bn: str) -> dict:
    """无 ok 候选 → mismatch / unknown / missing 三选一（语义见 _xcopy_backup_verdict 文档）。"""
    mism_d = buckets['mism_d']
    mism_f = buckets['mism_f']
    unknown = buckets['unknown']
    absent = buckets['absent']
    failures = buckets['failures']

    if mism_d:
        # 只有「命令自己声明的副本」不一致才算备份错了（'mismatch' 语义）。
        items = [d for _, d in mism_d]
        more = f'（另有 {len(items) - 3} 个声明副本同样不一致）' if len(items) > 3 else ''
        info['status'] = 'mismatch'
        info['detail'] = '；'.join(items[:3]) + more
        if mism_f or absent:
            extra = []
            if mism_f:
                extra.append(f"{len(mism_f)} 个同名条目内容不同")
            if absent:
                extra.append(f"{len(absent)} 个未找到（含声明副本不存在/同名条目不存在；明细见上）")
            info['detail'] += '；另有 ' + '、'.join(extra)
        return info
    if unknown or failures:
        info['status'] = 'unknown'
        info['detail'] = '；'.join((unknown + failures)[:3]) + bn
        return info
    root_desc = ', '.join(roots[:4]) + ('…' if len(roots) > 4 else '') if roots else '无可用搜索根'
    info['status'] = 'missing'
    if mism_f:
        # 关键：不许把「同名目录内容不同」说成「副本校验不通过」（会被读成"你备份错了"）。
        kind = '同名目录' if all(os.path.isdir(c) for c, _ in mism_f) else '同名条目'
        paths = '、'.join(c for c, _ in mism_f[:3])
        info['detail'] = (f'未找到内容一致的副本（另有 {len(mism_f)} 个{kind}内容不同：{paths}）'
                          f'；搜索根 {len(roots)} 个：{root_desc}；例：{mism_f[0][1]}') + bn
        return info
    info['detail'] = f'未找到内容一致的副本（搜索根 {len(roots)} 个：{root_desc}）'
    if absent:
        info['detail'] += '；' + absent[0]
    info['detail'] += bn
    return info


