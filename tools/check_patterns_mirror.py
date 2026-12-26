#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""patterns.yaml ↔ patterns.json 语义一致检查（迭代6-Q S4 + 迭代7-Q 严格序列比较）。

`packages/destructive-gate/rules/patterns.py` 的注释承诺「与 patterns.yaml 同源，由 CI 校验一致」。
本脚本就是那个 CI 校验：

  · 严格序列比较（迭代7-Q：旧实现按 id 建 dict，重复 id 被后项覆盖、列表顺序漂移看不见；
    现在比条数、顺序、重复 id、以及每项全部字段的语义相等；YAML date 归一成 ISO 字符串）。
  · 迭代8-R4c：**缺 PyYAML 不再 SKIP**（GitHub runner 没有 PyYAML → 旧 rc=77 让 meta_r3 红、profile
    front-door CI 红）。改为回落到**stdlib 最小 YAML 子集解析器**（parse_yaml_subset，覆盖本仓
    patterns.yaml 用到的结构：块映射/缩进序列/序列项内嵌映射/双引号续行转义/单引号/行内注释/
    bool·int·date 标量）；有 PyYAML 时仍优先用它，并**交叉验证**两套读法 _norm 后等价（分歧即红）。
    子集解析器遇到不支持的结构抛 YamlSubsetError（fail-closed），不静默返回空。
  · 自带变异夹具（默认开，`--no-selftest` 可关）：拿一份临时副本改 patterns.json 任一键值
    ⇒ 同一比较函数必须报红（rc=1）；还原 ⇒ 必须转绿（rc=0）。这是为了让「检查会红」
    本身有夹具，不是只写在文档里。

实测背景：加这条检查时立刻抓到真漂移——yaml 有 33 条、json 只有 32 条（缺 REDIR-001，
零依赖环境读 json 会少一条规则）。修复是把 json 从 yaml 逐条重生成（diff 仅新增 REDIR-001）。

用法：python3 tools/check_patterns_mirror.py [--yaml P] [--json P] [--no-selftest]
rc：0=一致且夹具绿 / 1=漂移或夹具红 / 77=缺 PyYAML 显式 SKIP（迭代8-R4c 起不再走 77：缺 yaml 走子集解析器）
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
RC_SKIP = 77


def _norm(x):
    if isinstance(x, dict):
        return {k: _norm(v) for k, v in x.items()}
    if isinstance(x, list):
        return [_norm(v) for v in x]
    if isinstance(x, (datetime.date, datetime.datetime)):
        return x.isoformat()
    return x


def _pid(p):
    return p.get("id") if isinstance(p, dict) else None


class YamlSubsetError(ValueError):
    """stdlib 子集解析器遇到不支持的结构（fail-closed，绝不静默返回空）。"""


_YQ_ESC = {"\\": "\\", '"': '"', "'": "'", "/": "/", "n": "\n", "t": "\t", "r": "\r",
           "0": "\0", "a": "\x07", "b": "\b", "e": "\x1b", "f": "\x0c", "v": "\x0b", " ": " "}


def _next_content(lines, i):
    while i < len(lines):
        s = lines[i].strip()
        if s and not s.startswith("#"):
            return i
        i += 1
    return i


def _plain_scalar(raw):
    s = raw
    for k, ch in enumerate(s):
        if ch == "#" and (k == 0 or s[k - 1] in " \t"):
            s = s[:k]
            break
    s = s.strip()
    if s in ("true", "True", "TRUE"):
        return True
    if s in ("false", "False", "FALSE"):
        return False
    if s in ("null", "Null", "NULL", "~"):
        return None
    if re.fullmatch(r"[-+]?\d+", s):
        return int(s)
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", s):
        return datetime.date.fromisoformat(s)
    return s


def _read_quoted(q, rest, lines, idx):
    """读单/双引号标量（可跨行：双引号 `\\` 续行；未闭合自动折下一行）。返回 (值, 最后行号)。"""
    out = []
    s = rest
    while True:
        k = 0
        if q == '"':
            while k < len(s):
                c = s[k]
                if c == '"':
                    return "".join(out), idx
                if c == "\\":
                    n = s[k + 1] if k + 1 < len(s) else ""
                    if n == "":
                        idx += 1
                        if idx >= len(lines):
                            raise YamlSubsetError("双引号续行到文件末尾")
                        s = lines[idx].lstrip()
                        k = 0
                        continue
                    if n in _YQ_ESC:
                        out.append(_YQ_ESC[n])
                        k += 2
                        continue
                    if n in ("x", "u", "U"):
                        w = {"x": 2, "u": 4, "U": 8}[n]
                        out.append(chr(int(s[k + 2:k + 2 + w], 16)))
                        k += 2 + w
                        continue
                    raise YamlSubsetError(f"不支持的转义: \\{n}")
                out.append(c)
                k += 1
        else:
            while k < len(s):
                c = s[k]
                if c == "'":
                    if k + 1 < len(s) and s[k + 1] == "'":
                        out.append("'")
                        k += 2
                        continue
                    return "".join(out), idx
                out.append(c)
                k += 1
        # 行尾未闭合 → 按 YAML 折叠规则续行：紧接下一行折成 1 个空格；中间夹 m 个空行折成 m 个换行
        breaks = 0
        while True:
            idx += 1
            if idx >= len(lines):
                raise YamlSubsetError("引号未闭合")
            nxt = lines[idx].strip()
            if nxt == "":
                breaks += 1
                continue
            break
        out.append("\n" * breaks if breaks else " ")
        s = nxt


def _read_scalar(rest, lines, idx):
    s = rest.lstrip()
    if s.startswith('"'):
        return _read_quoted('"', s[1:], lines, idx)
    if s.startswith("'"):
        return _read_quoted("'", s[1:], lines, idx)
    return _plain_scalar(s), idx


def _split_kv(s):
    m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*:(.*)$", s)
    if not m:
        raise YamlSubsetError(f"不是 key: value 行: {s[:40]!r}")
    return m.group(1), m.group(2).strip()


def _parse_map(lines, i, indent, first=None):
    out = {}
    pending = first
    while True:
        if pending is None:
            i = _next_content(lines, i)
            if i >= len(lines):
                break
            line = lines[i]
            if len(line) - len(line.lstrip(" ")) != indent:
                break
            st = line.strip()
            if st == "-" or st.startswith("- "):
                break
            pending = st
        key, rest = _split_kv(pending)
        pending = None
        if rest == "" or rest.startswith("#"):
            j = _next_content(lines, i + 1)
            if j < len(lines):
                lj = lines[j]
                ij = len(lj) - len(lj.lstrip(" "))
                sj = lj.strip()
                if (sj == "-" or sj.startswith("- ")) and ij >= indent:
                    i, v = _parse_seq(lines, j, ij)
                    out[key] = v
                    continue
                if ij > indent:
                    i, v = _parse_block(lines, j, ij)
                    out[key] = v
                    continue
            out[key] = None
            i += 1
            continue
        val, last = _read_scalar(rest, lines, i)
        out[key] = val
        i = last + 1
    return i, out


def _parse_seq(lines, i, indent):
    out = []
    while True:
        i = _next_content(lines, i)
        if i >= len(lines):
            break
        line = lines[i]
        ind = len(line) - len(line.lstrip(" "))
        if ind != indent:
            break
        st = line.strip()
        if not (st == "-" or st.startswith("- ")):
            break
        rest = st[1:].strip()
        if rest == "":
            j = _next_content(lines, i + 1)
            if j < len(lines) and len(lines[j]) - len(lines[j].lstrip(" ")) > indent:
                i, v = _parse_block(lines, j, indent + 1)
                out.append(v)
                continue
            out.append(None)
            i += 1
            continue
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*\s*:", rest):
            i, v = _parse_map(lines, i, indent + 2, first=rest)
            out.append(v)
            continue
        v, last = _read_scalar(rest, lines, i)
        out.append(v)
        i = last + 1
    return i, out


def _parse_block(lines, i, indent):
    i = _next_content(lines, i)
    if i >= len(lines):
        return i, None
    line = lines[i]
    ind = len(line) - len(line.lstrip(" "))
    if ind < indent:
        return i, None
    st = line.strip()
    if st == "-" or st.startswith("- "):
        return _parse_seq(lines, i, ind)
    return _parse_map(lines, i, ind)


def parse_yaml_subset(text):
    """stdlib 最小 YAML 子集解析器（只为本仓 patterns.yaml 结构服务，fail-closed）。

    支持：块映射 `key: value`、块序列（含与 key 同 indent 的 `-` 项）、序列项内嵌映射、
    双引号（`\\` 行尾续行 + YAML 转义 `\\n \\" \\\\ \\ ` 等）、单引号（`''` 转义）、
    行内 `#` 注释、整行注释、plain 标量（bool / int / ISO date / 字符串）。
    不支持：锚点/别名、flow 集合作值、块标量 `|`/`>`、多文档、制表符缩进 → 抛 YamlSubsetError。
    以 `{`/`[` 开头的文本按 JSON 解（JSON 是 YAML 1.2 子集；selftest 夹具以 JSON 写回）。
    """
    if text.lstrip()[:1] in ("{", "["):
        return json.loads(text)
    lines = text.splitlines()
    i, v = _parse_block(lines, 0, 0)
    j = _next_content(lines, i)
    if j < len(lines):
        raise YamlSubsetError(f"解析提前结束，第 {j + 1} 行未消费: {lines[j][:60]!r}")
    return v


def _dump_yaml_subset(obj) -> str:
    """selftest 夹具写回：JSON 文本即合法 YAML（1.2 子集），两套解析器都能读。"""
    def _conv(x):
        if isinstance(x, dict):
            return {k: _conv(v) for k, v in x.items()}
        if isinstance(x, list):
            return [_conv(v) for v in x]
        if isinstance(x, (datetime.date, datetime.datetime)):
            return x.isoformat()
        return x

    return json.dumps(_conv(obj), ensure_ascii=False, indent=1) + "\n"


def compare_struct(yaml_obj, json_obj) -> list[str]:
    """返回差异列表（空 = 语义一致）。

    迭代7-Q：**按序列严格比较**（旧实现按 id 建 dict：重复 id 后项覆盖前项、条目顺序调换
    都看不见 ⇒ 假绿）。判据：顶层键全等；patterns 是列表且条数相等；各自无重复 id
    （缺 id 也按 None 参与，重复同样报）；逐下标 id 一致 + 每项全部字段语义相等；
    多出/少掉的条目逐条列下标与 id。

    迭代8-P：**空集合必红**（旧实现两边都缺 `patterns` 或都是空列表时 yp==jp==[]
    ⇒ 空==空 假绿）。判据：顶层须是映射、两边都须有 `patterns` 键、且两边条数都 >0；
    缺字段/空列表/空文件（None）逐条列出差异，rc=1。
    """
    y, j = _norm(yaml_obj), _norm(json_obj)
    diffs: list[str] = []
    if not isinstance(y, dict):
        diffs.append(f"yaml 顶层不是映射: {type(y).__name__}")
    if not isinstance(j, dict):
        diffs.append(f"json 顶层不是映射: {type(j).__name__}")
    yd = y if isinstance(y, dict) else {}
    jd = j if isinstance(j, dict) else {}
    for key in sorted(set(yd) | set(jd)):
        if key == "patterns":
            continue
        if yd.get(key) != jd.get(key):
            diffs.append(f"顶层键 {key}: yaml={yd.get(key)!r} json={jd.get(key)!r}")
    if "patterns" not in yd:
        diffs.append("yaml 缺 patterns 字段")
    if "patterns" not in jd:
        diffs.append("json 缺 patterns 字段")
    yp, jp = yd.get("patterns"), jd.get("patterns")
    if not isinstance(yp, list) or not isinstance(jp, list):
        diffs.append(f"patterns 不是列表: yaml={type(yp).__name__} json={type(jp).__name__}")
        return diffs
    if not yp or not jp:
        diffs.append(f"patterns 集合为空（空==空 不算一致）: yaml={len(yp)} json={len(jp)}")
    if len(yp) != len(jp):
        diffs.append(f"规则条数不同: yaml={len(yp)} json={len(jp)}")
    for side, lst in (("yaml", yp), ("json", jp)):
        seen: dict = {}
        for idx, p in enumerate(lst):
            pid = _pid(p)
            if pid in seen:
                diffs.append(f"{side} 重复 id {pid!r}（下标 {seen[pid]} 与 {idx}）")
            else:
                seen[pid] = idx
    for idx in range(min(len(yp), len(jp))):
        a, b = yp[idx], jp[idx]
        aid, bid = _pid(a), _pid(b)
        if aid != bid:
            diffs.append(f"顺序/条目不同 下标 {idx}: yaml_id={aid!r} json_id={bid!r}")
            continue
        if a != b:
            if isinstance(a, dict) and isinstance(b, dict):
                fields = sorted(set(a) | set(b))
                bad = [f for f in fields if a.get(f) != b.get(f)]
                diffs.append(f"规则 {aid} 下标 {idx} 字段不同: {', '.join(bad)}")
            else:
                diffs.append(f"规则 {aid} 下标 {idx} 类型/内容不同: yaml={a!r} json={b!r}")
    for idx in range(min(len(yp), len(jp)), len(yp)):
        diffs.append(f"yaml 多出条目 下标 {idx}: id={_pid(yp[idx])!r}")
    for idx in range(min(len(yp), len(jp)), len(jp)):
        diffs.append(f"json 多出条目 下标 {idx}: id={_pid(jp[idx])!r}")
    return diffs


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--yaml", default=DEFAULT_YAML)
    ap.add_argument("--json", default=DEFAULT_JSON)
    ap.add_argument("--no-selftest", action="store_true")
    args = ap.parse_args(argv)

    # 迭代8-R4c：缺 PyYAML 不再 SKIP（GitHub runner 没有 PyYAML → 原 rc=77 让 meta_r3 红，profile front-door CI 红）——
    # 回落到 stdlib 子集解析器（parse_yaml_subset）；有 PyYAML 时仍优先 PyYAML，并交叉验证两者等价。
    try:
        import yaml as _yaml_mod
    except Exception:  # noqa: BLE001  # reason: 可选依赖缺失 → 走 stdlib 子集解析器（不再 SKIP/不静默跳过）
        _yaml_mod = None

    def _load_yaml_text(text: str):
        if _yaml_mod is not None:
            return _yaml_mod.safe_load(text)
        return parse_yaml_subset(text)

    def load_pair(yp: str, jp: str):
        with open(yp, encoding="utf-8") as fh:
            y = _load_yaml_text(fh.read())
        with open(jp, encoding="utf-8") as fh:
            j = json.load(fh)
        return y, j

    if _yaml_mod is not None:
        with open(args.yaml, encoding="utf-8") as fh:
            _txt = fh.read()
        if _norm(parse_yaml_subset(_txt)) != _norm(_yaml_mod.safe_load(_txt)):
            print("FAIL patterns-mirror stdlib 子集解析器与 PyYAML 结果不等价（两套读法分歧）")
            return 1

    y, j = load_pair(args.yaml, args.json)
    diffs = compare_struct(y, j)
    if diffs:
        print(f"FAIL patterns-mirror 漂移 {len(diffs)} 处：")
        for d in diffs:
            print("  - " + d)
        return 1
    print(f"OK patterns-mirror 语义一致：yaml==json（规则 {len(j.get('patterns', []))} 条）")

    if args.no_selftest:
        return 0

    # 变异夹具：改 json 任一键值 ⇒ 必须红；还原 ⇒ 必须绿
    tmpd = tempfile.mkdtemp(prefix="patterns-mirror-selftest-")
    try:
        mut_json = os.path.join(tmpd, "patterns.json")
        with open(mut_json, "w", encoding="utf-8") as fh:
            json.dump(j, fh, ensure_ascii=False, indent=1)
        y0, j0 = load_pair(args.yaml, mut_json)
        if compare_struct(y0, j0):
            print("FAIL patterns-mirror selftest 基线副本不一致（未变异就红）")
            return 1
        mut = copy.deepcopy(j0)
        first = mut["patterns"][0]
        first["block"] = not bool(first.get("block"))
        with open(mut_json, "w", encoding="utf-8") as fh:
            json.dump(mut, fh, ensure_ascii=False, indent=1)
        y1, j1 = load_pair(args.yaml, mut_json)
        red = compare_struct(y1, j1)
        if not red:
            print("FAIL patterns-mirror selftest 变异（改 block 键值）后没有变红——检查形同虚设")
            return 1
        # 迭代7-Q 夹具：重复 id / 条目顺序调换 / 34 vs 33 都必须红
        def _write_and_compare(obj):
            with open(mut_json, "w", encoding="utf-8") as fh:
                json.dump(obj, fh, ensure_ascii=False, indent=1)
            ya, jb = load_pair(args.yaml, mut_json)
            return compare_struct(ya, jb)

        dupl = copy.deepcopy(j0)
        dupl["patterns"].append(copy.deepcopy(dupl["patterns"][0]))
        red_dup = _write_and_compare(dupl)
        if not red_dup or not any("重复 id" in d or "规则条数不同" in d for d in red_dup):
            print("FAIL patterns-mirror selftest 重复 id 后没有变红")
            return 1
        swapped = copy.deepcopy(j0)
        swapped["patterns"][0], swapped["patterns"][1] = swapped["patterns"][1], swapped["patterns"][0]
        red_swap = _write_and_compare(swapped)
        if not red_swap:
            print("FAIL patterns-mirror selftest 顺序调换后没有变红")
            return 1
        extra = copy.deepcopy(j0)
        extra["patterns"].append(copy.deepcopy(extra["patterns"][0]))
        extra["patterns"][-1]["id"] = "EXTRA-999"
        red_cnt = _write_and_compare(extra)
        if not red_cnt or not any("规则条数不同" in d or "json 多出条目" in d for d in red_cnt):
            print("FAIL patterns-mirror selftest 条数不一致（%d vs %d）没有变红"
                  % (len(j0.get("patterns", [])), len(extra["patterns"])))
            return 1
        with open(mut_json, "w", encoding="utf-8") as fh:
            json.dump(j0, fh, ensure_ascii=False, indent=1)
        y2, j2 = load_pair(args.yaml, mut_json)
        if compare_struct(y2, j2):
            print("FAIL patterns-mirror selftest 还原后仍红")
            return 1
        # 迭代8-P 夹具：空集合/缺字段必须红（旧实现 空==空 假绿）；正常基线必须绿
        empty_y = os.path.join(tmpd, "fy.yaml")
        empty_j = os.path.join(tmpd, "fj.json")
        one = copy.deepcopy(j0)
        one["patterns"] = one["patterns"][:1]
        zero = copy.deepcopy(j0)
        zero["patterns"] = []

        def _rc_for(yw, jw):
            with open(empty_y, "w", encoding="utf-8") as fh:
                if yw is None:
                    fh.write("")
                else:
                    fh.write(_dump_yaml_subset(yw))
            with open(empty_j, "w", encoding="utf-8") as fh:
                json.dump(jw, fh, ensure_ascii=False, indent=1)
            return main(["--yaml", empty_y, "--json", empty_j, "--no-selftest"])

        p_cases = [
            ("空 yaml 文件 + 空 json 对象", None, {}),
            ("两边空 patterns 列表", zero, zero),
            ("yaml 空列表 / json 单条", zero, one),
            ("yaml 单条 / json 空列表", one, zero),
            ("两边缺 patterns 字段", {"version": 1}, {"version": 1}),
        ]
        for label, yw, jw in p_cases:
            rc = _rc_for(yw, jw)
            if rc == 0:
                print(f"FAIL patterns-mirror selftest 空集合夹具未变红（假绿）：{label}")
                return 1
        if _rc_for(y0, j0) != 0:
            print("FAIL patterns-mirror selftest 正常基线（有效 patterns）未返 0")
            return 1
        # 迭代8-R4c：no-PyYAML 子进程夹具 —— PYTHONPATH 注入「import 就抛 ImportError」的 fake yaml，
        # 子进程跑本脚本：一致→rc0（33 条全解析）；空集合/重复id/顺序/条数/空 yaml→rc1。
        fake_dir = os.path.join(tmpd, "fake_no_yaml")
        os.makedirs(fake_dir)
        with open(os.path.join(fake_dir, "yaml.py"), "w", encoding="utf-8") as fh:
            fh.write('raise ImportError("fake: no PyYAML in this env")\n')
        noenv = dict(os.environ)
        noenv["PYTHONPATH"] = fake_dir + os.pathsep + noenv.get("PYTHONPATH", "")
        sub_y = os.path.join(tmpd, "sub_y.yaml")
        sub_j = os.path.join(tmpd, "sub_j.json")

        def _sub(yw, jw):
            with open(sub_y, "w", encoding="utf-8") as fh:
                fh.write(_dump_yaml_subset(yw) if yw is not None else "")
            with open(sub_j, "w", encoding="utf-8") as fh:
                json.dump(jw, fh, ensure_ascii=False)
            r = subprocess.run([sys.executable, os.path.abspath(__file__),
                                "--yaml", sub_y, "--json", sub_j, "--no-selftest"],
                               capture_output=True, text=True, env=noenv, timeout=120)
            return r.returncode

        if _sub(y0, j0) != 0:
            print("FAIL patterns-mirror selftest no-PyYAML 基线未返 0（子集解析器或退化）")
            return 1
        dup2 = copy.deepcopy(j0)
        dup2["patterns"][1] = copy.deepcopy(dup2["patterns"][0])
        swap2 = copy.deepcopy(j0)
        swap2["patterns"][0], swap2["patterns"][1] = swap2["patterns"][1], swap2["patterns"][0]
        drop2 = copy.deepcopy(j0)
        drop2["patterns"] = drop2["patterns"][:-1]
        noy_cases = [("no-PyYAML 空集合", zero, zero), ("no-PyYAML 重复id", y0, dup2),
                     ("no-PyYAML 顺序调换", y0, swap2), ("no-PyYAML 少一条", y0, drop2),
                     ("no-PyYAML 空 yaml", None, zero)]
        for label, yw, jw in noy_cases:
            if _sub(yw, jw) != 1:
                print(f"FAIL patterns-mirror selftest no-PyYAML 变异未红：{label}")
                return 1
        print("OK patterns-mirror selftest no-PyYAML：子集解析器 33 条一致→rc0；空集合/重复id/顺序/条数→rc1")
        print(f"OK patterns-mirror selftest 变异→红（{red[0]}），重复id/顺序/条数→红，"
              f"空集合/单边空/缺字段→红，还原→绿（基线 {len(j0.get('patterns', []))} 条）")
    finally:
        shutil.rmtree(tmpd, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
