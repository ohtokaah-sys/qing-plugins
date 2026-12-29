#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""迭代8 G3：`DG_INTERNAL_HOSTS` 配置分支 + 缺配置退化关键字的行为锁。

背景（2026-12-15 外部评审红项）：`rules/cost_table.py` 原先直写雇主内网域名，
改为「环境变量 / 本地文件驱动 + 默认空」；缺配置时退化到 `intranet|内网`
关键字与固定局域网端点（偏保守，宁可按外网计价）。

本文件锁四件事（之前一条用例都没有）：
  1) 缺配置时退化关键字仍然生效（内网 / intranet 命中）
  2) 缺配置时不猜内网：未配置的域名与公网 FQDN 一律不命中
  3) `DG_INTERNAL_HOSTS` 配置的内部主机名 / 裸 IP 必须命中
  4) `~/.hermes/config/intranet_hosts.txt` 文件配置也必须命中

变异验收：删掉退化关键字 `|intranet|内网` → 1) 必须红；删掉文件回退 → 4) 必须红。

用法：python3 test_internal_hosts.py   （run_pkg_tests 会自动发现 test_*.py）
"""
from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(os.environ.get("DG_REPO_ROOT") or
                    pathlib.Path(__file__).resolve().parents[3]).resolve()   # 公开仓根；DG_REPO_ROOT 仅供变异验收指向副本

# 子进程探针：在指定 HOME / 环境变量下加载包，回显内网正则对样本的判定
_CHILD = r'''
import importlib.util, json, os, sys, pathlib
root = pathlib.Path(sys.argv[1]); home = pathlib.Path(sys.argv[2])
samples = json.loads(sys.argv[3])
os.environ["HOME"] = str(home)
pkg = root / "packages" / "destructive-gate"
spec = importlib.util.spec_from_file_location("dg_g3_probe", str(pkg / "__init__.py"),
                                              submodule_search_locations=[str(pkg)])
m = importlib.util.module_from_spec(spec)
sys.modules["dg_g3_probe"] = m
spec.loader.exec_module(m)
rx = m._COST_INTERNAL_SIGNAL_RE
print("::" + json.dumps({s: bool(rx.search(s)) for s in samples}, ensure_ascii=False))
'''


def _probe(home: pathlib.Path, samples: list, hosts_env):
    env = dict(os.environ)
    env["HOME"] = str(home)
    env["HERMES_HOME"] = str(home / ".hermes")  # G3：配置路径走 HERMES_HOME → 必须与沙箱 HOME 一致
    if hosts_env is None:
        env.pop("DG_INTERNAL_HOSTS", None)
    else:
        env["DG_INTERNAL_HOSTS"] = hosts_env
    p = subprocess.run([sys.executable, "-c", _CHILD, str(ROOT), str(home), json.dumps(samples)],
                       capture_output=True, text=True, env=env)
    if p.returncode != 0:
        raise RuntimeError("子进程加载失败 RC=%s: %s" % (p.returncode, (p.stderr or "")[-300:]))
    line = [ln for ln in p.stdout.splitlines() if ln.startswith("::")]
    if len(line) != 1:
        raise RuntimeError("子进程输出不可解析：%r" % (p.stdout[-200:],))
    return json.loads(line[0][2:])


def _home(prefix: str) -> pathlib.Path:
    import pwd as _pwd
    base = pathlib.Path(_pwd.getpwuid(os.getuid()).pw_dir) / ".hermes" / "cache" / "test-tmp"
    base.mkdir(parents=True, exist_ok=True)
    return pathlib.Path(tempfile.mkdtemp(prefix="dg_g3_%s_" % prefix, dir=str(base)))


def main() -> int:
    passes, fails = [], []

    def check(cid: str, cond: bool, detail: str):
        (passes if cond else fails).append((cid, detail))
        print("%s %s %s" % ("PASS" if cond else "FAIL", cid, detail))

    # ---- 状态 1：缺配置（无环境变量、无配置文件）→ 退化关键字
    home_a = _home("noconf")
    samples = ["内网", "intranet", "api.public.example.com", "https://llm.corp.internal:8080/v1"]
    got = _probe(home_a, samples, None)
    check("G3-1a 缺配置 → 中文关键字 内网 命中", got.get("内网") is True, "got=%r" % got.get("内网"))
    check("G3-1b 缺配置 → 英文关键字 intranet 命中", got.get("intranet") is True, "got=%r" % got.get("intranet"))
    check("G3-1c 缺配置 → 公网 FQDN 不命中", got.get("api.public.example.com") is False,
          "got=%r" % got.get("api.public.example.com"))
    check("G3-1d 缺配置 → 未配置域名不猜内网（偏保守）",
          got.get("https://llm.corp.internal:8080/v1") is False,
          "got=%r" % got.get("https://llm.corp.internal:8080/v1"))

    # ---- 状态 2：DG_INTERNAL_HOSTS 配置内部域名 + 裸 IP
    home_b = _home("env")
    samples_b = ["https://llm.corp.internal:8080/v1", "203.0.113.7", "api.public.example.com", "内网"]
    got_b = _probe(home_b, samples_b, "llm.corp.internal, 203.0.113.7")
    check("G3-2a 配置内部域名 → 命中", got_b.get("https://llm.corp.internal:8080/v1") is True,
          "got=%r" % got_b.get("https://llm.corp.internal:8080/v1"))
    check("G3-2b 配置裸 IP → 命中", got_b.get("203.0.113.7") is True, "got=%r" % got_b.get("203.0.113.7"))
    check("G3-2c 配置了内网 → 公网 FQDN 仍不命中", got_b.get("api.public.example.com") is False,
          "got=%r" % got_b.get("api.public.example.com"))
    check("G3-2d 配置态下关键字仍生效（退化与配置叠加，不互斥）", got_b.get("内网") is True,
          "got=%r" % got_b.get("内网"))

    # ---- 状态 3：本地文件 ~/.hermes/config/intranet_hosts.txt
    home_c = _home("file")
    cfg = home_c / ".hermes" / "config"
    cfg.mkdir(parents=True)
    (cfg / "intranet_hosts.txt").write_text("repo.host.internal\n", encoding="utf-8")
    samples_c = ["https://repo.host.internal/v1", "api.public.example.com"]
    got_c = _probe(home_c, samples_c, None)
    check("G3-3a 文件配置 → 命中", got_c.get("https://repo.host.internal/v1") is True,
          "got=%r" % got_c.get("https://repo.host.internal/v1"))
    check("G3-3b 文件配置 → 公网 FQDN 不命中", got_c.get("api.public.example.com") is False,
          "got=%r" % got_c.get("api.public.example.com"))

    print("SUMMARY pass=%d fail=%d" % (len(passes), len(fails)))
    if fails:
        print("FAILED: " + ", ".join(c for c, _ in fails))
        return 1
    print("ALL PASS (%d cases)" % len(passes))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa: BLE001  # reason: 子进程加载失败等基础设施问题必须显式红，不许静默当绿
        print("FAIL 基础设施：%r" % (exc,))
        print("SUMMARY pass=0 fail=1")
        sys.exit(1)
