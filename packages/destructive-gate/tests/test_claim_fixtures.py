"""G4 claim 级夹具：README 里声明的每个规则 id 必须 1 正例(block) + 1 负例(pass)。

数据：tests/claim_fixtures.json（build_fixtures.py 生成）；规则 regex 取自包内 patterns.yaml。
跑法：python3 packages/destructive-gate/tests/test_claim_fixtures.py
"""
import importlib.util
import json
import os
import re
import sys
import tempfile

PKG_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NAME = "claimfix_destructive_gate"
HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(HERE, "claim_fixtures.json")

RULE_ID = re.compile(r"\b(?!SHA-)[A-Z]{2,}-\d{3}\b")


def _load():
    spec = importlib.util.spec_from_file_location(
        NAME, os.path.join(PKG_DIR, "__init__.py"), submodule_search_locations=[PKG_DIR])
    if spec is None or spec.loader is None:
        raise SystemExit("无法构造 spec")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[NAME] = mod
    spec.loader.exec_module(mod)
    return mod


def _pattern_regexes():
    """解析包内 patterns.yaml：id -> regex 字符串（不依赖 PyYAML，用极简行扫）。"""
    out = {}
    cur = None
    path = os.path.join(PKG_DIR, "patterns.yaml")
    with open(path, encoding="utf-8") as f:
        for ln in f:
            m = re.match(r"^- id:\s*(\S+)", ln)
            if m:
                cur = m.group(1).strip('"\'')
                continue
            m = re.match(r"^\s+regex:\s*(.+?)\s*$", ln)
            if m and cur:
                raw = m.group(1)
                try:
                    out[cur] = json.loads(raw if raw.startswith('"') else '"' + raw.replace('\\', '\\\\').replace('"', '\\"') + '"')
                except Exception:  # noqa: BLE001  # reason: 正则 JSON 解析失败时回退 raw 字符串（夹具自检会暴露匹配失败）
                    out[cur] = raw.strip("'\"")
    return out


def _prepare_env() -> str:
    """夹具与运行环境隔离：tmp 落包内 tests/、放 §2D 助手占位并开 host 规则。"""
    tmp = tempfile.mkdtemp(prefix="claimfix-", dir=HERE)
    os.environ["HERMES_HOME"] = tmp
    helper_dir = os.path.join(tmp, "scripts")
    os.makedirs(helper_dir, exist_ok=True)
    helper = os.path.join(helper_dir, "s2d_gate.py")
    with open(helper, "w", encoding="utf-8") as f:
        f.write("# 夹具用 §2D 助手占位（只证明助手存在；判据走包内 ledger）\n")
    os.environ["HERMES_DG_HOST_RULES"] = "1"   # NAS-001/002 host_only 规则夹具显式开启
    os.environ["HERMES_DG_S2D"] = "on"
    os.environ["HERMES_DG_S2D_GATE"] = helper
    os.environ.pop("HERMES_DG_NATIVE_APPROVAL", None)
    return tmp


def _seed_path(item, args):
    if item.get("setup") == "touch_path":
        p = args.get("path")
        if p:
            os.makedirs(os.path.dirname(p), exist_ok=True)
            if not os.path.exists(p):
                with open(p, "w", encoding="utf-8") as f:
                    f.write("seed\n")


def _judge_case(m, rx, rid, side, item, tmp):
    args = json.loads(json.dumps(item["args"]).replace("{TMP}", tmp))
    _seed_path(item, args)
    text = args.get("command") or args.get("path") or args.get("code") or ""
    matched = bool(rx.search(text))
    try:
        verdict = m._scan_tool_call(item["tool"], args)
        dec = verdict[0] if isinstance(verdict, (list, tuple)) and verdict else str(verdict)
    except Exception as e:  # noqa: BLE001  # reason: 用例异常记红继续跑，不许整份静默绿
        dec = "EXC:%r" % (e,)
    if side == "positive":
        # 软确认规则（block:false）在有人可答的宿主里升级原生审批（escalate）也算拦住，
        # 只要不是 pass。#173487 第 2 条起确认码不再由模型自答，block/escalate 均为未授权。
        ok = matched and (dec == "block" or dec == "escalate")
    else:
        # FILE-004 regex 是 catch-all（.+），负例放行靠 §2D 豁免判据，不靠正则不命中
        ok = dec == "pass" and (not matched or rid == "FILE-004")
    return ("%s %s match=%s dec=%s" % (rid, side, matched, dec), ok, "")


def _run_fixtures(m, fixtures, regs, tmp, checks):
    for rid in sorted(set(fixtures) & set(regs)):
        ent = fixtures[rid]
        rx = re.compile(regs[rid])
        for side in ("positive", "negative"):
            checks.append(_judge_case(m, rx, rid, side, ent[side], tmp))


def main():
    tmp = _prepare_env()
    try:
        fixtures = json.load(open(FIX, encoding="utf-8"))
        want = set(RULE_ID.findall(open(os.path.join(PKG_DIR, "README.md"), encoding="utf-8").read()))
        have = set(fixtures)
        m = _load()
        # T12-6b：regex 经 policy.contract.production_assets 渲染（patterns.yaml 存模板占位）
        regs = {p["id"]: p["regex"] for p in m._patterns}
        checks = [
            ("README 声明 ⊆ 夹具", want <= have, "missing=%s" % sorted(want - have)),
            ("夹具 ⊆ patterns.yaml", have <= set(regs), "extra=%s" % sorted(have - set(regs))),
            ("双向一致 README==夹具==patterns", want == have == set(regs),
             "r/h=%s h/r=%s p/h=%s h/p=%s" % (sorted(want - have), sorted(have - want),
                                               sorted(set(regs) - have), sorted(have - set(regs)))),
        ]
        _run_fixtures(m, fixtures, regs, tmp, checks)
    finally:
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)
    bad = [l for l, ok, _ in checks if not ok]
    for l, ok, note in checks:
        if not ok:
            print("FAIL " + l + (" " + note if note else ""))
    print("SUMMARY claim_fixtures pass=%d fail=%d rules=%d readme_claims=%d" % (
        len(checks) - len(bad), len(bad), len(have), len(want)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
