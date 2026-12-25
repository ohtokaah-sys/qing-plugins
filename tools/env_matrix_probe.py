#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""环境矩阵探针（迭代6-Q S1）：在一个给定 env/cwd 下打印三档不变量的实测值。

由 tools/env_matrix.py 在每一格里 `env -i … python3 tools/env_matrix_probe.py --repo <克隆>` 调用。
只做只读判定，不写仓内文件：

  · repo_file_redirect    仓内 write_file 目标是否被 /tmp 产出重定向放行（必须 None）
  · tmp_report_redirect   仓外 /tmp/report_*.md 是否仍被重定向（必须非 None ⇒ S3_tmp_output 语义）
  · repo_file_s2d_exempt  仓内路径是否被 §2D 的 /tmp 豁免放行（必须 False）
  · tmp_file_s2d_exempt   仓外 /tmp 普通路径是否仍豁免（必须 True —— 保持原语义）
"""
from __future__ import annotations

import argparse
import json
import os
import sys


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", required=True)
    args = ap.parse_args()
    repo = os.path.realpath(args.repo)
    pkg = os.path.join(repo, "packages", "destructive-gate")
    # 包目录名带连字符，必须按 spec 载入成包（与 test_claim_fixtures 同一手法）
    import importlib
    import importlib.util
    mod_name = "dg_envm_pkg"
    spec = importlib.util.spec_from_file_location(
        mod_name, os.path.join(pkg, "__init__.py"), submodule_search_locations=[pkg])
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    push_guard = importlib.import_module(mod_name + ".evaluators.push_guard")
    s2d = importlib.import_module(mod_name + ".state.s2d")
    _output_redirect = push_guard._output_redirect
    _s2d_exempt = s2d._s2d_exempt

    repo_file = os.path.join(repo, "README.md")
    tmp_report = "/tmp/report_envmatrix_20261226.md"
    tmp_plain = "/tmp/envmatrix_plain_input.txt"
    red_repo, _ = _output_redirect("write_file", {"path": repo_file})
    red_tmp, _ = _output_redirect("write_file", {"path": tmp_report})
    print(json.dumps({
        "repo": repo,
        "repo_file_redirect": red_repo,
        "tmp_report_redirect": red_tmp,
        "repo_file_s2d_exempt": _s2d_exempt(repo_file),
        "tmp_file_s2d_exempt": _s2d_exempt(tmp_plain),
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
