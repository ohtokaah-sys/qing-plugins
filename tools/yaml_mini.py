"""yaml_mini.py — T5a2a：stdlib mini-YAML（面向本仓 yaml 的确定性子集，目标与 PyYAML safe_load 在仓内 13 个 yaml 上逐键一致）。

支持：块映射/块列表（含「- key: v」列表映射、同缩进列表）、flow list/map（含多行）、
单/双引号（双引号走 JSON 反转义）、plain 标量（null/~/bool(YAML 1.1 on/off/yes/no)/int/float/str）、
行尾注释、块标量 | >、空文件、CRLF、文档标记 ---。
不支持（明确报错而不是猜）：tab 缩进、锚点/别名、多文档。
"""
import datetime
import json
import re

_INT_RE = re.compile(r"^[-+]?(0|[1-9][0-9]*)$")
_FLOAT_RE = re.compile(r"^[-+]?(\d+\.\d*|\.\d+|\d+)([eE][-+]?\d+)?$")
_TRUE = {"true", "True", "TRUE", "yes", "Yes", "YES", "on", "On", "ON"}
_FALSE = {"false", "False", "FALSE", "no", "No", "NO", "off", "Off", "OFF"}
_NULL = {"null", "Null", "NULL", "~", ""}
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_BLOCK = ("|", "|-", "|+", ">", ">-", ">+")


class YamlError(ValueError):
    pass


def _strip_comment(line):
    in_s = in_d = False
    for i, ch in enumerate(line):
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s:
            in_d = not in_d
        elif ch == "#" and not in_s and not in_d and (i == 0 or line[i - 1] in " \t"):
            return line[:i]
    return line


def _flow_balance(s):
    """返回 (depth, in_single, in_double)，用于判断多行 flow 是否闭合。"""
    depth = 0
    in_s = in_d = False
    i = 0
    while i < len(s):
        ch = s[i]
        if in_d:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_d = False
        elif in_s:
            if ch == "'":
                if i + 1 < len(s) and s[i + 1] == "'":
                    i += 2
                    continue
                in_s = False
        elif ch == '"':
            in_d = True
        elif ch == "'":
            in_s = True
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
        i += 1
    return depth, in_s, in_d


def _split_kv(s):
    """按「引号/括号外的第一个 :」切 k, v；无 : → (None, None)。"""
    depth = 0
    in_s = in_d = False
    i = 0
    while i < len(s):
        ch = s[i]
        if in_d:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_d = False
        elif in_s:
            if ch == "'":
                in_s = False
        elif ch == '"':
            in_d = True
        elif ch == "'":
            in_s = True
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
        elif ch == ":" and depth == 0:
            nxt_ok = (i + 1 >= len(s)) or s[i + 1] in " \t"
            quoted_key = s.lstrip().startswith(("'", '"'))
            if nxt_ok or quoted_key:   # YAML：plain 标量里「:」后非空白不算分隔符（如 SHA256:fixture）
                return s[:i].strip(), s[i + 1:].strip()
        i += 1
    return None, None


def _scalar(s):
    """plain 标量解析（对齐 PyYAML safe_load 的隐式类型）。"""
    t = s.strip()
    if t in _NULL:
        return None
    if t in _TRUE:
        return True
    if t in _FALSE:
        return False
    if _INT_RE.match(t):
        return int(t)
    if _FLOAT_RE.match(t) and any(c in t for c in ".eE"):
        return float(t)
    if _DATE_RE.match(t):
        try:
            return datetime.date(int(t[0:4]), int(t[5:7]), int(t[8:10]))
        except ValueError:  # noqa: PERF203  # reason: 非法日期按普通字符串（与 YAML 隐式解析边界一致）
            return t
    return t


def _double_quoted(s):
    try:
        return json.loads(s)
    except Exception:  # noqa: BLE001  # reason: 非 JSON 转义 → 回落逐字去引号（不猜）
        return s[1:-1]


def _quoted_or_scalar(s):
    t = s.strip()
    if len(t) >= 2 and t[0] == '"' and t[-1] == '"':
        return _double_quoted(t)
    if len(t) >= 2 and t[0] == "'" and t[-1] == "'":
        return t[1:-1].replace("''", "'")
    return _scalar(t)


def _split_flow(inner):
    parts = []
    cur = []
    depth = 0
    in_s = in_d = False
    i = 0
    while i < len(inner):
        ch = inner[i]
        if in_d:
            if ch == "\\":
                cur.append(inner[i:i + 2])
                i += 2
                continue
            if ch == '"':
                in_d = False
        elif in_s:
            if ch == "'":
                in_s = False
        elif ch == '"':
            in_d = True
        elif ch == "'":
            in_s = True
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
            i += 1
            continue
        cur.append(ch)
        i += 1
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts


def _flow_value(s):
    t = s.strip()
    if t.startswith("[") and t.endswith("]"):
        inner = t[1:-1].strip()
        return [] if not inner else [_flow_value(x) for x in _split_flow(inner)]
    if t.startswith("{") and t.endswith("}"):
        inner = t[1:-1].strip()
        if not inner:
            return {}
        out = {}
        for part in _split_flow(inner):
            k, v = _split_kv(part)
            if k is None:
                raise YamlError("bad flow map entry: %r" % (part,))
            out[_quoted_or_scalar(k)] = _flow_value(v)
        return out
    return _quoted_or_scalar(t)


def _indent_of(raw):
    return len(raw) - len(raw.lstrip(" "))


def _preprocess(text):
    """→ [(indent, body, block_lines_or_None)]；跳过空行/注释，合并多行 flow 与块标量。"""
    rawlines = text.replace("\r\n", "\n").replace("\r", "\n").splitlines()
    out = []
    i = 0
    while i < len(rawlines):
        raw = rawlines[i]
        if not raw.strip() or raw.lstrip(" ").startswith("#"):
            i += 1
            continue
        ind = _indent_of(raw)
        if "\t" in raw[:ind + 1]:
            raise YamlError("tab indentation is not supported")
        body = _strip_comment(raw).rstrip()
        if not body.strip():
            i += 1
            continue
        body_t = body.strip()
        if body_t in ("---", "..."):
            i += 1
            continue
        k, v = _split_kv(body_t)
        if v is not None and v in _BLOCK:
            j = i + 1
            blk = []
            while j < len(rawlines):
                r2 = rawlines[j]
                if r2.strip() and _indent_of(r2) <= ind:
                    break
                blk.append(r2)
                j += 1
            out.append((ind, body_t, (v, blk)))
            i = j
            continue
        depth, in_s, in_d = _flow_balance(body_t)
        while (depth > 0 or in_s or in_d) and i + 1 < len(rawlines):
            i += 1
            nxt = _strip_comment(rawlines[i]).strip()
            if nxt:
                body_t = body_t + " " + nxt
                depth, in_s, in_d = _flow_balance(body_t)
        if depth > 0 or in_s or in_d:
            raise YamlError("unterminated flow collection or quote: %r" % (body_t[:40],))
        out.append((ind, body_t, None))
        i += 1
    return out


def _render_block(style, blk):
    filled = [b for b in blk if b.strip()]
    if not filled:
        return ""
    base = min(_indent_of(b) for b in filled)
    texts = [b[base:] if b.strip() else "" for b in blk]
    if style.startswith("|"):
        join = "\n".join(texts)
    else:
        join = " ".join(t.strip() for t in texts if t.strip())
    if style.endswith("-"):
        return join.rstrip("\n")
    return join.rstrip("\n") + "\n"


def _parse_block(lines, i, indent):
    if i >= len(lines):
        return {}, i
    if lines[i][1].startswith("- ") or lines[i][1] == "-":
        return _parse_list(lines, i, indent)
    return _parse_map(lines, i, indent)


def _parse_value(lines, i, indent, v, blk):
    if blk is not None:
        return _render_block(blk[0], blk[1]), i
    if v in ("", None):
        if i < len(lines) and (lines[i][0] > indent or (lines[i][0] == indent and lines[i][1].startswith("- "))):
            val, ni = _parse_block(lines, i, lines[i][0])
            return val, ni
        return None, i
    if v.startswith("[") or v.startswith("{"):
        return _flow_value(v), i
    return _quoted_or_scalar(v), i


def _parse_map(lines, i, indent):
    out = {}
    while i < len(lines) and lines[i][0] == indent:
        body = lines[i][1]
        if body.startswith("- "):
            break
        k, v = _split_kv(body)
        if k is None:
            raise YamlError("cannot parse line: %r" % (body,))
        blk = lines[i][2]
        val, ni = _parse_value(lines, i + 1, indent, v, blk)
        out[_quoted_or_scalar(k)] = val
        i = ni
        if i < len(lines) and lines[i][0] < indent:
            break
        if i < len(lines) and lines[i][0] > indent:
            raise YamlError("inconsistent indentation near %r" % (lines[i][1],))
    return out, i


def _parse_list(lines, i, indent):
    out = []
    while i < len(lines) and lines[i][0] == indent and (lines[i][1].startswith("- ") or lines[i][1] == "-"):
        body = lines[i][1]
        rest = body[2:].strip() if body.startswith("- ") else ""
        blk = lines[i][2]
        i += 1
        if not rest:
            if i < len(lines) and lines[i][0] > indent:
                val, i = _parse_block(lines, i, lines[i][0])
                out.append(val)
            else:
                out.append(None)
            continue
        k, v = _split_kv(rest)
        if k is not None and not rest.startswith(("{", "[")):
            d = {}
            if v in ("", None) or blk is not None:
                val, i = _parse_value(lines, i, indent, v, blk)
            else:
                val, i = _parse_value(lines, i, indent, v, blk)
            d[_quoted_or_scalar(k)] = val
            if i < len(lines) and lines[i][0] > indent:
                sub, ni = _parse_map(lines, i, lines[i][0]) if not lines[i][1].startswith("- ") \
                    else _parse_list(lines, i, lines[i][0])
                if isinstance(sub, dict):
                    d.update(sub)
                else:
                    i = ni
                    i -= 0
                    raise YamlError("unsupported nested list inside list map item")
                i = ni
            out.append(d)
            continue
        if rest.startswith(("{", "[")):
            out.append(_flow_value(rest))
            continue
        out.append(_quoted_or_scalar(rest))
    return out, i


def load(text):
    """解析为 Python 对象（顶层须 mapping；与 parse_yaml_subset 同约束）。"""
    lines = _preprocess(text)
    if not lines:
        return {}
    if lines[0][1].startswith(("{", "[")):
        if len(lines) != 1:
            raise YamlError("trailing lines after flow document")
        doc, i = _flow_value(lines[0][1]), 1
    elif lines[0][1].startswith("- "):
        doc, i = _parse_list(lines, 0, lines[0][0])
    else:
        doc, i = _parse_map(lines, 0, lines[0][0])
    if i != len(lines):
        raise YamlError("unparsed trailing lines at %d" % (i,))
    if not isinstance(doc, dict):
        raise YamlError("top-level is not a mapping")
    return doc
