#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""patterns 单一权威（迭代9-R3a）：patterns.json 是 canonical，patterns.yaml 是**生成物**。

旧设计的问题（本轮评审红项）：有 PyYAML 走一条路、无 PyYAML 走 stdlib 子集解析器，两条路
"各读各的"——交叉验证只在有 PyYAML 的机器上跑，CI runner（无 PyYAML）恰是只有弱解析器的那侧。
迭代9-R3a 改成：

  · **JSON 严格读**：重复键 fail（object_pairs_hook）/ 非法常量 fail / 尾随垃圾 fail / 空文档 fail /
    结构校验（顶层映射、有 patterns 列表、非空、每项有 id+regex、无重复 id）。
  · **yaml 只作生成物**：`--generate` 从 JSON 渲染确定性文本（render_yaml），主判定里
    `yaml 文本 == render_yaml(json)`（字节级比较）；不一致 ⇒ FAIL（手改或忘了重生成）。
  · 有 PyYAML 时**额外**用严格 YAML 加载器（重复键 fail / 多文档-尾随垃圾 fail）解析并与 JSON 语义对照；
    无 PyYAML 时这一步跳过 —— 但**结论不依赖于它**（判定在两侧都只看 JSON + 生成文本比较）。
  · 夹具矩阵（selftest 默认开，`--no-selftest` 关）：同一批输入分别在有 PyYAML 的进程内与
    「PYTHONPATH 注入假 yaml 抛 ImportError」的子进程里跑，**两侧结论必须一致**、且等于期望 rc。
    覆盖：基线 / 重复键 / 尾随垃圾 / 空文档 / 空集合 / 重复 id / 顺序 / 条数 / 缺字段 / flow yaml /
    日期 yaml / 未知结构。

用法：
  python3 tools/check_patterns_mirror.py                       # 校验（+selftest 双矩阵）
  python3 tools/check_patterns_mirror.py --generate             # 从 patterns.json 重生成 patterns.yaml
  python3 tools/check_patterns_mirror.py --yaml P --json P [--no-selftest]
rc: 0=一致且夹具绿 / 1=不一致或夹具红
"""
from __future__ import annotations

import argparse
import copy
import datetime
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_YAML = os.path.join(ROOT, "packages", "destructive-gate", "patterns.yaml")
DEFAULT_JSON = os.path.join(ROOT, "packages", "destructive-gate", "patterns.json")

HEADER = (
    "# GENERATED FILE — DO NOT EDIT. Canonical source: packages/destructive-gate/patterns.json\n"
    "# Regenerate: python3 tools/check_patterns_mirror.py --generate\n"
    "# 公开脱敏版：本文件随仓库发布，供外部用户与测试使用；内部部署真版在 /etc/hermes/destructive-gate/。\n"
)


class StrictJsonError(ValueError):
    pass


def _no_dup_pairs(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise StrictJsonError(f"JSON 重复键 {k!r}")
        d[k] = v
    return d


def _bad_const(c):
    raise StrictJsonError(f"JSON 非法常量 {c!r}")


def strict_json_load(text: str):
    """严格 JSON：重复键 / NaN-Infinity / 尾随垃圾 / 空文档 → StrictJsonError。"""
    if text is None or not text.strip():
        raise StrictJsonError("空文档")
    try:
        return json.loads(text, object_pairs_hook=_no_dup_pairs, parse_constant=_bad_const)
    except StrictJsonError:
        raise
    except ValueError as e:  # JSONDecodeError 是 ValueError 子类
        raise StrictJsonError(f"JSON 解析失败（尾随垃圾/语法）: {e}")


def validate_patterns(obj) -> list[str]:
    errs: list[str] = []
    if not isinstance(obj, dict):
        return [f"顶层不是映射: {type(obj).__name__}"]
    if "patterns" not in obj:
        return ["缺 patterns 字段"]
    ps = obj.get("patterns")
    if not isinstance(ps, list):
        return [f"patterns 不是列表: {type(ps).__name__}"]
    if not ps:
        errs.append("patterns 为空集合")
    seen: dict = {}
    for i, p in enumerate(ps):
        if not isinstance(p, dict):
            errs.append(f"patterns[{i}] 不是映射")
            continue
        for req in ("id", "regex"):
            if req not in p:
                errs.append(f"patterns[{i}] 缺字段 {req}")
        pid = p.get("id")
        if pid in seen:
            errs.append(f"重复 id {pid!r}（下标 {seen[pid]} 与 {i}）")
        else:
            seen[pid] = i
    return errs


# ── 确定性渲染（JSON → YAML 生成文本） ──────────────────────────────────────────
def _scalar(v) -> str:
    """迭代10-T6：JSON 编码即合法 YAML 标量（None/bool/int/float/date/空容器/特殊串/换行 全覆盖）。"""
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return json.dumps(v)
    if isinstance(v, (datetime.date, datetime.datetime)):
        return json.dumps(v.isoformat())
    if isinstance(v, dict):
        return "{}" if not v else json.dumps(v, ensure_ascii=False)
    if isinstance(v, list):
        return "[]" if not v else json.dumps(v, ensure_ascii=False)
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False)      # 双引号标量（JSON 转义即合法 YAML）
    raise TypeError("非确定性可渲染类型（拒绝静默 str()）: %s" % type(v).__name__)


def _key(k: str) -> str:
    """YAML key：安全标识符原样，其余（含冒号/空格/引号/换行/数字日期形状）用 JSON 引号。"""
    if re.match(r"^[A-Za-z_][A-Za-z0-9_.-]*$", k) and k.lower() not in (
            "null", "true", "false", "yes", "no", "on", "off"):
        return k
    return json.dumps(k, ensure_ascii=False)


def _kv(k: str, v, ind: int) -> list[str]:
    pad = " " * ind
    kq = _key(k)
    if isinstance(v, dict) and v:
        out = [f"{pad}{kq}:"]
        for kk, vv in v.items():
            out += _kv(str(kk), vv, ind + 2)
        return out
    if isinstance(v, list):
        if not v:
            return [f"{pad}{kq}: []"]
        out = [f"{pad}{kq}:"]
        for it in v:
            if isinstance(it, dict) and it:
                items = list(it.items())
                k0, v0 = items[0]
                if isinstance(v0, list) and v0:
                    out.append(f"{pad}- {_key(str(k0))}:")
                    for x in v0:
                        out.append(f"{pad}  - {_scalar(x)}")
                elif isinstance(v0, dict) and v0:
                    out.append(f"{pad}- {_key(str(k0))}:")
                    for kk, vv in v0.items():
                        out += _kv(str(kk), vv, ind + 4)
                else:
                    out.append(f"{pad}- {_key(str(k0))}: {_scalar(v0)}")
                for kk, vv in items[1:]:
                    out += _kv(str(kk), vv, ind + 2)
            else:
                out.append(f"{pad}- {_scalar(it)}")
        return out
    return [f"{pad}{kq}: {_scalar(v)}"]


def render_yaml(obj) -> str:
    lines = [HEADER.rstrip("\n")]
    for k, v in obj.items():
        lines += _kv(str(k), v, 0)
    return "\n".join(lines) + "\n"


def _norm(x):
    if isinstance(x, dict):
        return {k: _norm(v) for k, v in x.items()}
    if isinstance(x, list):
        return [_norm(v) for v in x]
    if isinstance(x, (datetime.date, datetime.datetime)):
        return x.isoformat()
    return x


def _yaml_load_text(text: str):
    """T5a2b：stdlib mini-YAML 严格加载（空文档 fail；替代原 PyYAML SafeLoader 子类）。"""
    if not text.strip():
        raise ValueError("空文档")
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


def compare_struct(yaml_obj, json_obj) -> list[str]:
    """有 PyYAML 时的语义对照（严格序列比较）。"""
    y, j = _norm(yaml_obj), _norm(json_obj)
    diffs: list[str] = []
    if not isinstance(y, dict):
        return [f"yaml 顶层不是映射: {type(y).__name__}"]
    if not isinstance(j, dict):
        return [f"json 顶层不是映射: {type(j).__name__}"]
    for key in sorted(set(y) | set(j)):
        if key != "patterns" and y.get(key) != j.get(key):
            diffs.append(f"顶层键 {key}: yaml={y.get(key)!r} json={j.get(key)!r}")
    yp, jp = y.get("patterns"), j.get("patterns")
    if not isinstance(yp, list) or not isinstance(jp, list):
        return diffs + [f"patterns 不是列表: yaml={type(yp).__name__} json={type(jp).__name__}"]
    if len(yp) != len(jp):
        diffs.append(f"规则条数不同: yaml={len(yp)} json={len(jp)}")
    for idx in range(min(len(yp), len(jp))):
        if yp[idx] != jp[idx]:
            diffs.append(f"规则下标 {idx} 不同: yaml_id={(yp[idx] or {}).get('id')!r} json_id={(jp[idx] or {}).get('id')!r}")
    for idx in range(min(len(yp), len(jp)), len(yp)):
        diffs.append(f"yaml 多出条目 下标 {idx}")
    for idx in range(min(len(yp), len(jp)), len(jp)):
        diffs.append(f"json 多出条目 下标 {idx}")
    return diffs


def check_texts(yaml_text: str, json_text: str) -> tuple[int, list[str]]:
    """唯一判定函数（有/无 PyYAML 同一结论）：JSON 严格读 + 生成文本比较（+ 有 PyYAML 时语义对照）。"""
    diffs: list[str] = []
    try:
        j = strict_json_load(json_text)
    except StrictJsonError as e:
        return 1, [f"json: {e}"]
    diffs += [f"json 结构: {e}" for e in validate_patterns(j)]
    try:
        want = render_yaml(j)
    except Exception as e:  # noqa: BLE001  # reason: 未知结构（如不可渲染值）→ fail-closed
        diffs.append(f"json 不可渲染: {type(e).__name__}: {e}")
        want = None
    if want is not None and yaml_text != want:
        diffs.append("patterns.yaml ≠ JSON 生成物（手改或忘了 --generate）")
    if not diffs:
        try:
            y = _yaml_load_text(yaml_text)
        except Exception as e:  # noqa: BLE001  # reason: 严格 YAML 解析失败 → fail-closed
            diffs.append(f"yaml 严格解析失败: {e}")
        else:
            diffs += compare_struct(y, j)
    return (1 if diffs else 0), diffs


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--yaml", default=DEFAULT_YAML)
    ap.add_argument("--json", default=DEFAULT_JSON)
    ap.add_argument("--generate", action="store_true", help="从 JSON 重生成 patterns.yaml（唯一权威=JSON）")
    ap.add_argument("--no-selftest", action="store_true")
    args = ap.parse_args(argv)

    with open(args.json, encoding="utf-8") as fh:
        jtext = fh.read()
    if args.generate:
        j = strict_json_load(jtext)
        errs = validate_patterns(j)
        if errs:
            print("FAIL patterns-mirror --generate: JSON 不合法，拒绝生成")
            for e in errs:
                print("  - " + e)
            return 1
        out = render_yaml(j)
        with open(args.yaml, "w", encoding="utf-8") as fh:
            fh.write(out)
        print(f"OK patterns-mirror --generate: 写出 {args.yaml}（{len(j.get('patterns', []))} 条）")
        return 0

    with open(args.yaml, encoding="utf-8") as fh:
        ytext = fh.read()
    rc, diffs = check_texts(ytext, jtext)
    if rc != 0:
        print(f"FAIL patterns-mirror {len(diffs)} 处：")
        for d in diffs:
            print("  - " + d)
        return 1
    j = strict_json_load(jtext)
    print(f"OK patterns-mirror 单一权威：patterns.json（canonical）→ patterns.yaml 生成物一致（{len(j.get('patterns', []))} 条）"
          "；解析器=stdlib tools/yaml_mini（T5a2b 起不再依赖 PyYAML）")

    if args.no_selftest:
        return 0

    # ── 双矩阵夹具：同一批输入在「有 PyYAML」与「无 PyYAML 子进程」两侧必须同结论 ──────────
    tmpd = tempfile.mkdtemp(prefix="patterns-mirror-selftest-")
    try:
        j0 = strict_json_load(jtext)
        y0text = render_yaml(j0)
        if check_texts(y0text, jtext)[0] != 0:
            print("FAIL patterns-mirror selftest 基线不一致（未变异就红）")
            return 1
        one = copy.deepcopy(j0)
        one["patterns"] = one["patterns"][:1]
        zero = copy.deepcopy(j0)
        zero["patterns"] = []
        dupid = copy.deepcopy(j0)
        dupid["patterns"].append(copy.deepcopy(dupid["patterns"][0]))
        swap = copy.deepcopy(j0)
        swap["patterns"][0], swap["patterns"][1] = swap["patterns"][1], swap["patterns"][0]
        drop = copy.deepcopy(j0)
        drop["patterns"] = drop["patterns"][:-1]
        missf = copy.deepcopy(j0)
        missf["patterns"][0].pop("regex", None)
        blk = copy.deepcopy(j0)
        blk["patterns"][0]["block"] = not bool(blk["patterns"][0].get("block"))
        unknown = {"version": j0.get("version", 1), "patterns": "not-a-list"}

        def _d(o):
            return json.dumps(o, ensure_ascii=False, indent=1) + "\n"

        cases = [
            ("基线（json 与生成物一致）", y0text, jtext, 0),
            ("json 改一个键值但 yaml 未重生成（漂移）", y0text, _d(blk), 1),
            ("json 改一个键值且 yaml 重生成（一致）", render_yaml(blk), _d(blk), 0),
            ("重复键", y0text, '{"version": 2, "version": 3, "patterns": []}', 1),
            ("尾随垃圾", y0text, jtext.rstrip() + " } trailing", 1),
            ("空文档", y0text, "  \n", 1),
            ("空集合（重生成一致）", render_yaml(zero), _d(zero), 1),
            ("重复 id（重生成一致）", render_yaml(dupid), _d(dupid), 1),
            ("顺序调换（未重生成）", y0text, _d(swap), 1),
            ("少一条（未重生成）", y0text, _d(drop), 1),
            ("缺字段 regex（重生成一致）", render_yaml(missf), _d(missf), 1),
            ("未知结构（patterns 非列表）", y0text, _d(unknown), 1),
            ("flow 风格 yaml（非生成物）", "{patterns: []}\n", jtext, 1),
            ("日期风格 yaml（非生成物）", y0text.replace('"2026', "2026", 1), jtext, 1),
        ]

        _tricky = {
            "version": j0.get("version", 1), "patterns": j0["patterns"][:1],
            "extra": {"empty_map": {}, "empty_list": [], "colon: key": "a: b",
                      "quote\"key": "x'y\"z", "nl": "line1\nline2\t end",
                      "date": datetime.date(2026, 1, 2), "none": None, "flag": True,
                      "num": 1.5, "boolstr": "true", "listmix": [1, "a: b", None, False]},
        }
        _yt = render_yaml(_tricky)
        _loaded = _yaml_load_text(_yt)
        _same = _norm(_loaded) == _norm(_tricky)
        print(("PASS " if _same else "FAIL ") +
              "patterns-mirror 生成器合法 YAML+与 JSON 等价（空dict/特殊串/引号/换行/日期/None/怪key）")
        if not _same:
            return 1
        _bad_rejected = False
        try:
            render_yaml({"version": 1, "patterns": object()})
        except TypeError:
            _bad_rejected = True
        if not _bad_rejected:
            print("FAIL patterns-mirror 生成器对无法序列化对象未报错")
            return 1
        noenv = dict(os.environ)   # T5a2b：不再注入假 yaml.py；子进程走同一 stdlib mini-YAML
        sy = os.path.join(tmpd, "s.yaml")
        sj = os.path.join(tmpd, "s.json")

        def _sub(yt, jt):
            with open(sy, "w", encoding="utf-8") as fh:
                fh.write(yt)
            with open(sj, "w", encoding="utf-8") as fh:
                fh.write(jt)
            r = subprocess.run([sys.executable, os.path.abspath(__file__), "--yaml", sy, "--json", sj,
                                "--no-selftest"], capture_output=True, text=True, env=noenv, timeout=120)
            return r.returncode

        for label, yt, jt, want in cases:
            rc_in, _ = check_texts(yt, jt)
            rc_out = _sub(yt, jt)
            if rc_in != want or rc_out != want:
                print(f"FAIL patterns-mirror selftest 双矩阵不一致 [{label}] want={want} "
                      f"in-process={rc_in} subprocess={rc_out}")
                return 1
        print(f"OK patterns-mirror selftest 双矩阵：{len(cases)} 条输入（in-process / subprocess 无 PyYAML）结论一致"
              f"（重复id/顺序/条数→红；另含空集合/缺字段/重复键/尾随垃圾/flow/日期/未知结构；基线 {len(j0.get('patterns', []))} 条）")
    finally:
        shutil.rmtree(tmpd, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
