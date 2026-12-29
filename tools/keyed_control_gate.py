#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""T12-5：基控制面 keyed 检查驱动（name-hygiene + declarations，不执行候选代码）。

信任边界：
  - 入口脚本、检查器、policy、tools/gate/** 全部来自 BASE checkout；
  - 候选 head 先由 base `subject.materialize` 校验只读数据快照（symlink/路径逃逸/大小/树哈希），
    再由本驱动另建一份**未叠加 control overlay** 的候选扫描树（仅把 base policy 作别名表），
    因此候选改 tools/gate/** 等控制面文件也不会从名称卫生扫描里消失；
  - 候选 Makefile / ci_entry / check_name_hygiene 等永不执行、也不上 sys.path；
  - 唯一密钥 `GATE_NAME_ALIAS_KEY` 只存在于本进程 env（由 gate.yml 的基控制面 step 注入），
    不写日志、不传给任何候选代码。

退出码：0=keyed 检查全过；1=真实违规（命中/声明不一致）；2=UNVERIFIED（无 key/错 key/subject 不可用）。
在 gate.yml:gate-keyed 中直接传播非零（不套 shadow 的 exit 0），因此真实 fail 会红。
"""
import argparse
import os
import shutil
import sys
import tempfile


def _import_base(repo):
    """只从 BASE repo 载入检查模块（judge/候选目录永不进 sys.path）。"""
    repo = os.path.abspath(repo)
    if repo not in sys.path:
        sys.path.insert(0, repo)
    from tools import check_name_hygiene as nh
    from tools import gen_declarations as gd
    from tools.gate import subject as subject_mod
    return subject_mod, nh, gd


def _materialize(subject_mod, repo, subject, head):
    """subject 只读快照 → judge view（校验树哈希/特殊项）；失败返回 (None, 原因码)。"""
    try:
        return subject_mod.materialize(repo, subject, head_sha=head), ""
    except subject_mod.SubjectError as exc:
        return None, exc.reason
    except Exception as exc:  # noqa: BLE001 - 材料化失败必须 fail-closed（调用方 rc2，不崩成绿）
        return None, "materialize-error:%r" % (exc,)


def _scan_view(subject_mod, repo, subject, head):
    """候选树 → 独立扫描 git 仓（不叠加 control overlay，仅换入 base policy 别名表）。"""
    tmp = tempfile.mkdtemp(prefix="keyed_scan_")
    scan_root = os.path.join(tmp, "candidate")
    try:
        shutil.copytree(os.path.abspath(subject), scan_root, symlinks=True,
                        ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc"))
        subject_mod._prune_to_tracked(repo, head, scan_root)
        base_policy = os.path.join(repo, "release-gate.policy.yaml")
        if os.path.isfile(base_policy):
            shutil.copy2(base_policy, os.path.join(scan_root, "release-gate.policy.yaml"))
        subject_mod._init_git_commit(scan_root, "candidate-scan")
        return scan_root, tmp
    except Exception:
        shutil.rmtree(tmp, ignore_errors=True)
        raise


def _probe_name_hygiene(nh, scan_root):
    rc, lines = nh._scan(scan_root)
    return {"name": "name_hygiene", "rc": rc, "lines": list(lines)}


def _probe_declarations(gd, repo, scan_root):
    doc = os.path.join(scan_root, "KNOWN_LIMITS.md")
    rc, msg = gd.check_doc(doc, repo)
    return {"name": "declarations", "rc": rc, "lines": [msg]}


def _safe_probe(name, fn):
    """探针自身异常 → rc2 unverified（fail-closed，不崩成绿也不伪装 fail）。"""
    try:
        return fn()
    except Exception as exc:  # noqa: BLE001 - 探针崩溃按不可验证处理
        return {"name": name, "rc": 2, "lines": ["UNVERIFIED(probe-error)：%r" % (exc,)]}


def _verdict(probes):
    """1=有真实 fail；2=有 unverified 且无 fail；0=全过。"""
    rcs = [p["rc"] for p in probes]
    if 1 in rcs:
        return 1
    if any(rc != 0 for rc in rcs):
        return 2
    return 0


def _print_probes(probes):
    for p in probes:
        for ln in p["lines"][:20]:
            print("[%s rc=%d] %s" % (p["name"], p["rc"], ln))


def _counts(probes, rc):
    return {
        "pass": sum(1 for p in probes if p["rc"] == 0),
        "fail": sum(1 for p in probes if p["rc"] == 1),
        "unverified": sum(1 for p in probes if p["rc"] not in (0, 1)),
        "rc": rc,
    }


def _unverified(reason):
    print("UNVERIFIED(%s)" % reason)
    return 2, {"pass": 0, "fail": 0, "unverified": 1, "rc": 2}


def run(repo, subject, head):
    """执行基控制面 keyed 检查 → (rc, summary dict)。"""
    repo = os.path.abspath(repo)
    if not os.path.isdir(subject):
        return _unverified("subject-missing")
    try:
        subject_mod, nh, gd = _import_base(repo)
    except Exception as exc:  # noqa: BLE001 - base 控制面导入失败必须 fail-closed
        return _unverified("base-import:%r" % (exc,))
    judge, err = _materialize(subject_mod, repo, os.path.abspath(subject), head)
    if judge is None:
        return _unverified("judge-view:%s" % err)
    try:
        scan_root, scan_tmp = _scan_view(subject_mod, repo, os.path.abspath(subject), head)
    except Exception as exc:  # noqa: BLE001 - 扫描树构建失败必须 fail-closed
        shutil.rmtree(os.path.dirname(judge), ignore_errors=True)
        return _unverified("scan-view:%r" % (exc,))
    try:
        probes = [
            _safe_probe("name_hygiene", lambda: _probe_name_hygiene(nh, scan_root)),
            _safe_probe("declarations", lambda: _probe_declarations(gd, repo, scan_root)),
        ]
    finally:
        shutil.rmtree(scan_tmp, ignore_errors=True)
        shutil.rmtree(os.path.dirname(judge), ignore_errors=True)
    _print_probes(probes)
    rc = _verdict(probes)
    counts = _counts(probes, rc)
    print("SUMMARY keyed-control pass=%d fail=%d unverified=%d rc=%d"
          % (counts["pass"], counts["fail"], counts["unverified"], rc))
    return rc, counts


def main(argv=None):
    ap = argparse.ArgumentParser(prog="tools/keyed_control_gate.py")
    ap.add_argument("--repo", default=".", help="BASE checkout（控制面代码/policy 的唯一来源）")
    ap.add_argument("--subject", required=True, help="候选 head 的只读数据快照目录（不执行其中代码）")
    ap.add_argument("--head", required=True, help="候选 head sha（用于对象/树哈希校验）")
    args = ap.parse_args(argv)
    rc, _counts = run(args.repo, args.subject, args.head)
    return rc


if __name__ == "__main__":
    sys.exit(main())
