#!/usr/bin/env python3
"""G3 可移植性加严扫描（三项）+ 陌生 HOME 行为夹具 —— 给 scripts/portability_check.sh 调用。

三项（与 2026-12-24 复核结论对齐）：
  P1 出包引用：`Path(__file__)...parents[k]` 超出「文件所在目录到包根的层数」⇒ 越出包目录
     · 豁免只能来自仓库外的显式例外清单，代码里的 inline 注释不再有效
  P2 ~/.hermes 硬编码：包内 .py 的「路径样子」字符串字面量含 .hermes
     · **无条件禁豁免**（例外清单对 hermes 不生效）——必须写成 Path.home()/".hermes" 形态
  P3 host_only 规则：依赖本机 /mnt/ 挂载的条目必须标 host_only: true；patterns.py 必须按 HERMES_DG_HOST_RULES 过滤

外部例外清单（评审裁决 #2b：不随代码自改）：
  路径 = env HERMES_DG_PORTABILITY_EXEMPTIONS，缺省 <repo 父目录>/portability_exemptions.yaml
  每条必填非空：file（仓库相对路径）、rule（仅 parents）、contains（命中行子串）、reason、signer。
  缺字段 / rule 非法 → fail-closed 报红；hermes 类条目一律不接受。

用法：python3 tools/portability_extra.py [--selftest|--probe-unknown-home]
退出码：0=通过 / 1=命中或夹具失败 / 2=前置缺失
"""
import argparse
import ast
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

SKIP_DIRS = {"__pycache__", ".git", "tests"}
REQUIRED_KEYS = ("file", "rule", "contains", "reason", "signer")
ALLOWED_RULES = ("parents",)   # hermes = 无条件禁豁免



def _ym_load(text):
    """T5a2b：stdlib mini-YAML（tools/yaml_mini.py）替代 PyYAML safe_load（按 __file__ 定位 tools/，子进程 cwd 无关）。"""
    import importlib
    import os
    import sys
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.dirname(here)
    for _p in (root, here):
        if _p not in sys.path:
            sys.path.append(_p)
    try:
        mod = importlib.import_module("tools.yaml_mini")
    except Exception:  # noqa: BLE001  # reason: 顶层包不可见时按 tools 目录直载
        mod = importlib.import_module("yaml_mini")
    return mod.load(text)

def _lines(py: Path):
    if not py.is_file():
        return []
    return py.read_text(encoding="utf-8", errors="replace").splitlines()


def _pkg_depth(py: Path, pkg_root: Path) -> int:
    return len(py.resolve().parent.relative_to(pkg_root.resolve()).parts)


def load_exemptions(root: Path):
    """返回 (entries, problems)。entries 只含合法条目；problems 非空即视为命中。"""
    path = Path(os.environ.get("HERMES_DG_PORTABILITY_EXEMPTIONS")
                or (root.resolve().parent / "portability_exemptions.yaml"))
    if not path.is_file():
        return [], []
    try:
        data = _ym_load(path.read_text(encoding="utf-8")) or {}   # T5a2b：stdlib mini-YAML
    except Exception as e:  # noqa: BLE001  # reason: 例外清单坏了必须报红，不能静默全豁免
        return [], [f"例外清单解析失败 {path}: {e}"]
    items = data.get("exemptions") if isinstance(data, dict) else None
    if items is None:
        return [], [f"例外清单缺 exemptions 列表: {path}"]
    good, bad = [], []
    for i, ent in enumerate(items):
        if not isinstance(ent, dict) or any(not str(ent.get(k, "")).strip() for k in REQUIRED_KEYS):
            bad.append(f"例外清单第 {i + 1} 条缺必填字段({','.join(REQUIRED_KEYS)}): {path}")
            continue
        if ent["rule"] not in ALLOWED_RULES:
            bad.append(f"例外清单第 {i + 1} 条 rule={ent['rule']!r} 不允许（仅 {ALLOWED_RULES}；hermes 无条件禁豁免）")
            continue
        good.append(ent)
    return good, bad


def _exempt(entries, root: Path, py: Path, rule: str, line_text: str):
    try:
        rel = py.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return False
    for e in entries:
        if e["rule"] != rule:
            continue
        if (rel == e["file"] or rel.endswith("/" + e["file"])) and e["contains"] in line_text:
            return True
    return False


def check_parents(py: Path, pkg_root: Path, root: Path, entries):
    hits = []
    try:
        tree = ast.parse(py.read_text(encoding="utf-8", errors="replace"))
    except SyntaxError as e:
        return [(str(py), getattr(e, "lineno", 0), f"SyntaxError {e}")]
    lines = _lines(py)
    depth = _pkg_depth(py, pkg_root)
    for node in ast.walk(tree):
        if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Attribute) \
                and node.value.attr == "parents":
            sl = node.slice
            if isinstance(sl, ast.Constant) and isinstance(sl.value, int) and sl.value > depth:
                ln = getattr(node, "lineno", 1)
                text = lines[ln - 1] if 0 < ln <= len(lines) else ""
                if _exempt(entries, root, py, "parents", text):
                    continue
                hits.append((str(py), ln, f"parents[{sl.value}] 超出包根（depth={depth}；无例外清单条目）"))
    return hits


def check_hermes_literal(py: Path):
    """~/.hermes 路径字面量：无条件禁豁免（inline 注释、外部清单都不生效）。"""
    hits = []
    try:
        tree = ast.parse(py.read_text(encoding="utf-8", errors="replace"))
    except SyntaxError:
        return hits
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and ".hermes" in node.value:
            s = node.value
            if len(s) > 120 or any(ch.isspace() for ch in s):
                continue
            if "/" not in s:
                continue
            if not (s.startswith(("~", "/", "$HOME")) or "/.hermes" in s):
                continue
            ln = getattr(node, "lineno", 1)
            hits.append((str(py), ln, f"字符串字面量含 .hermes（无条件禁豁免，请用 Path.home()/'.hermes'）: {s[:60]!r}"))
    return hits


HOST_MOUNT_TOKENS = ("/mnt/" + "nas", "/mnt/")


def check_host_only(root: Path):
    hits = []
    pkg = root / "packages" / "destructive-gate"
    yml = pkg / "patterns.yaml"
    pat_py = pkg / "rules" / "patterns.py"
    if not yml.is_file():
        return hits
    try:
        data = _ym_load(yml.read_text(encoding="utf-8", errors="replace")) or {}   # T5a2b
    except Exception as e:  # noqa: BLE001  # reason: 规则表解析失败必须报红
        return [(str(yml), 0, f"patterns.yaml 解析失败: {e}")]
    pats = data.get("patterns") or []
    unmarked = []
    any_marked = False
    for p in pats:
        if not isinstance(p, dict):
            continue
        blob = json.dumps(p, ensure_ascii=False)
        if any(t in blob for t in HOST_MOUNT_TOKENS):
            if p.get("host_only") is True:
                any_marked = True
            else:
                unmarked.append(str(p.get("id")))
    if unmarked:
        hits.append((str(yml), 0, f"依赖本机挂载的规则未标 host_only: {unmarked}"))
    if any_marked:
        if not pat_py.is_file():
            hits.append((str(pat_py), 0, "patterns.yaml 有 host_only 规则但缺 rules/patterns.py"))
        else:
            src = pat_py.read_text(encoding="utf-8", errors="replace")
            if "HERMES_DG_HOST_RULES" not in src:
                hits.append((str(pat_py), 0, "patterns.yaml 有 host_only 规则但 patterns.py 无 HERMES_DG_HOST_RULES 过滤"))
            if "host_only" not in src:
                hits.append((str(pat_py), 0, "patterns.py 未读取 host_only 字段"))
    return hits


def scan(root: Path, only: str | None = "destructive-gate"):
    out = []
    entries, problems = load_exemptions(root)
    for p in problems:
        out.append((str(root.parent / "portability_exemptions.yaml"), 0, p))
    pkgs = root / "packages"
    if not pkgs.is_dir():
        return out
    for pkg_root in sorted(p for p in pkgs.iterdir() if p.is_dir()):
        if only and pkg_root.name != only:
            continue
        for py in sorted(pkg_root.rglob("*.py")):
            if any(part in SKIP_DIRS for part in py.parts):
                continue
            out.extend(check_parents(py, pkg_root, root, entries))
            out.extend(check_hermes_literal(py))
    if not only or only == "destructive-gate":
        out.extend(check_host_only(root))
    return out


def selftest() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="portex-"))
    root = tmp / "repo"
    pkg = root / "packages" / "demo"
    (pkg / "sub").mkdir(parents=True)
    (pkg / "sub" / "bad.py").write_text(
        "from pathlib import Path\nX = Path(__file__).resolve().parents[5]\n"
        "Y = '~/.hermes/scripts/x'\n", encoding="utf-8")
    (pkg / "sub" / "good.py").write_text(
        "from pathlib import Path\nX = Path(__file__).resolve().parents[1]\nY = 'ok'\n", encoding="utf-8")
    (pkg / "sub" / "inline.py").write_text(
        "from pathlib import Path\nX = Path(__file__).resolve().parents[5]  # portability-ok: demo\n", encoding="utf-8")
    hits0 = scan(root, only=None)
    names0 = {Path(h[0]).name for h in hits0}
    ok_inline = "inline.py" in names0 and any("parents" in h[2] for h in hits0 if Path(h[0]).name == "inline.py")
    ok_basic = "bad.py" in names0 and "good.py" not in names0
    ext = tmp / "portability_exemptions.yaml"
    ext.write_text(
        "exemptions:\n"
        "  - file: packages/demo/sub/inline.py\n"
        "    rule: parents\n"
        "    contains: 'parents[5]'\n"
        "    reason: demo\n"
        "    signer: test\n"
        "  - file: packages/demo/sub/bad.py\n"
        "    rule: hermes\n"
        "    contains: '.hermes'\n"
        "    reason: should-not-work\n"
        "    signer: test\n", encoding="utf-8")
    hits1 = scan(root, only=None)
    msgs1 = [h[2] for h in hits1]
    inline_after = [h for h in hits1 if Path(h[0]).name == "inline.py" and "parents" in h[2]]
    hermes_still = [h for h in hits1 if Path(h[0]).name == "bad.py" and ".hermes" in h[2]]
    ok_exempt = (not inline_after) and bool(hermes_still) and any("rule='hermes' 不允许" in m for m in msgs1)
    ext.write_text(
        "exemptions:\n"
        "  - file: packages/demo/sub/inline.py\n"
        "    rule: parents\n"
        "    contains: 'parents[5]'\n"
        "    reason: demo\n", encoding="utf-8")
    hits2 = scan(root, only=None)
    ok_badschema = any("缺必填字段" in h[2] for h in hits2) and any(Path(h[0]).name == "inline.py" for h in hits2)
    ok = ok_basic and ok_inline and ok_exempt and ok_badschema
    print("PORTEX SELFTEST basic=%s inline_no_exempt=%s ext_list=%s bad_schema=%s -> %s" % (
        ok_basic, ok_inline, ok_exempt, ok_badschema, "PASS" if ok else "FAIL"))
    return 0 if ok else 1


PROBE_SRC = r'''
import importlib.util, json, os, sys
pkg = os.environ["PROBE_PKG"]
sys.path.insert(0, os.path.dirname(pkg))
name = "dg_probe_pkg"
spec = importlib.util.spec_from_file_location(name, os.path.join(pkg, "__init__.py"), submodule_search_locations=[pkg])
mod = importlib.util.module_from_spec(spec)
sys.modules[name] = mod
try:
    spec.loader.exec_module(mod)
except Exception as e:
    print("PROBE IMPORT FAIL " + repr(e)); sys.exit(2)
try:
    gp = importlib.import_module(name + ".guard_protocol")
    ev = getattr(gp, "evaluate", None)
except Exception as e:
    print("PROBE SUBIMPORT FAIL " + repr(e)); sys.exit(2)
if ev is None:
    print("PROBE NO_ENTRY"); sys.exit(2)
cmd = "echo x > /mnt/" + "nas/x"
try:
    r = ev("terminal", {"command": cmd})
except Exception as e:
    print("PROBE CALL FAIL " + repr(e)); sys.exit(2)
blocked = getattr(r, "decision", None) == "block"
print("PROBE_RESULT " + json.dumps({"blocked": blocked, "raw": str(r)[:200]}, ensure_ascii=False))
'''


def probe_unknown_home(root: Path) -> int:
    pkg = root / "packages" / "destructive-gate"
    if not (pkg / "__init__.py").is_file():
        print("PROBEX MISSING package " + str(pkg)); return 2
    tmp = Path(tempfile.mkdtemp(prefix="dgprobe-"))
    copy_pkg = tmp / "pkg" / "destructive-gate"
    shutil.copytree(pkg, copy_pkg, ignore=shutil.ignore_patterns("__pycache__", "tests"))
    fresh_home = tmp / "home"
    (fresh_home / "mnt" / ("na" + "s")).mkdir(parents=True, exist_ok=True)
    script = tmp / "probe.py"
    script.write_text(PROBE_SRC, encoding="utf-8")
    out = {}
    for label, env_extra in (("off", {}), ("on", {"HERMES_DG_HOST_RULES": "1"})):
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(fresh_home),
               "HERMES_HOME": str(fresh_home), "PROBE_PKG": str(copy_pkg), "PYTHONIOENCODING": "utf-8",
               "HERMES_DG_ROOT_DIR": str(fresh_home / "no-such-root")}
        env.update(env_extra)
        pr = subprocess.run([sys.executable, str(script)], capture_output=True, text=True, env=env, timeout=60)
        txt = (pr.stdout or "") + (pr.stderr or "")
        blocked = None
        for ln in txt.splitlines():
            if ln.startswith("PROBE_RESULT "):
                blocked = json.loads(ln[len("PROBE_RESULT "):]).get("blocked")
        tail = txt.strip().splitlines()[-1:] if txt.strip() else []
        out[label] = (pr.returncode, blocked, " ".join(tail))
        print(f"PROBEX[{label}] rc={pr.returncode} blocked={blocked} tail={tail}")
    ok = out["off"][1] is False and out["on"][1] is True
    if any("PROBE IMPORT FAIL" in out[k][2] or "PROBE NO_ENTRY" in out[k][2] or "PROBE CALL FAIL" in out[k][2] for k in out):
        ok = False
    print("PROBEX " + ("PASS" if ok else "FAIL") + " (expect: off→not blocked, on→blocked)")
    return 0 if ok else 1


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=str(Path(__file__).resolve().parents[1]))
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--probe-unknown-home", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    root = Path(a.root)
    if not (root / "packages").is_dir():
        print("PORTEX MISSING packages/", file=sys.stderr)
        return 2
    if a.probe_unknown_home:
        return probe_unknown_home(root)
    hits = scan(root)
    for f, ln, msg in hits:
        print(f"PORTEX HIT {f}:{ln} {msg}")
    print(f"PORTEX_HITS {len(hits)}")
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main())
