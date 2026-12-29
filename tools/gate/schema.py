"""schema.py — 标准库 JSON-Schema 子集校验器（零三方依赖）。

支持的子集（够 policy-1.0.json 用，刻意不实现 jsonschema 包）：
  $ref (#/$defs/...), type (str | list), const, enum, pattern, minLength,
  minimum, maximum, required, properties, additionalProperties (false | schema),
  items, minItems
任何未支持的关键字会被忽略并记录在返回的 warnings 里（不静默改变语义：
调用方 selftest 断言真实 schema 中不出现未支持关键字）。
"""
import re

SUPPORTED = {
    "$schema", "$id", "title", "$defs", "$ref", "type", "const", "enum",
    "pattern", "minLength", "minimum", "maximum", "required", "properties",
    "additionalProperties", "items", "minItems", "description",
}


def _type_ok(value, t):
    checks = {
        "object": lambda v: isinstance(v, dict),
        "array": lambda v: isinstance(v, list),
        "string": lambda v: isinstance(v, str),
        "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
        "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
        "boolean": lambda v: isinstance(v, bool),
        "null": lambda v: v is None,
    }
    if t not in checks:
        raise ValueError("unknown schema type: %r" % (t,))
    return checks[t](value)


def _resolve(ref, root):
    if not ref.startswith("#/"):
        raise ValueError("unsupported $ref (only local #/...): %r" % (ref,))
    cur = root
    for part in ref[2:].split("/"):
        if part not in cur:
            raise ValueError("unresolvable $ref: %r" % (ref,))
        cur = cur[part]
    return cur


def _warn_unknown_keywords(schema, path, warnings):
    for k in schema:
        if k not in SUPPORTED and k not in ("$defs",):
            warnings.append("%s: unsupported schema keyword %r ignored" % (path, k))


def _precheck(schema, node, path, errs):
    """const/enum/type 三关；返回 True 表示已失败、调用方应提前 return。"""
    if "const" in schema and node != schema["const"]:
        errs.append("%s: must equal %r, got %r" % (path, schema["const"], node))
        return True
    if "enum" in schema and node not in schema["enum"]:
        errs.append("%s: %r not in enum %r" % (path, node, schema["enum"]))
        return True
    if "type" in schema:
        types = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(_type_ok(node, t) for t in types):
            errs.append("%s: expected type %r, got %s" % (path, schema["type"], type(node).__name__))
            return True
    return False


def _check_str(schema, node, path, errs):
    if "minLength" in schema and len(node) < schema["minLength"]:
        errs.append("%s: shorter than minLength %d" % (path, schema["minLength"]))
    if "pattern" in schema and not re.search(schema["pattern"], node):
        errs.append("%s: %r does not match pattern %s" % (path, node, schema["pattern"]))


def _check_num(schema, node, path, errs):
    if "minimum" in schema and node < schema["minimum"]:
        errs.append("%s: %r < minimum %r" % (path, node, schema["minimum"]))
    if "maximum" in schema and node > schema["maximum"]:
        errs.append("%s: %r > maximum %r" % (path, node, schema["maximum"]))


def _walk_obj(schema, node, root, path, errs, warnings):
    props = schema.get("properties", {})
    for req in schema.get("required", []):
        if req not in node:
            errs.append("%s: missing required key %r" % (path, req))
    for key, val in node.items():
        if key in props:
            _walk(props[key], val, root, "%s.%s" % (path, key), errs, warnings)
            continue
        addl = schema.get("additionalProperties", True)
        if addl is False:
            errs.append("%s: unknown key %r (additionalProperties=false)" % (path, key))
        elif isinstance(addl, dict):
            _walk(addl, val, root, "%s.%s" % (path, key), errs, warnings)


def _walk_arr(schema, node, root, path, errs, warnings):
    if "minItems" in schema and len(node) < schema["minItems"]:
        errs.append("%s: fewer than minItems %d" % (path, schema["minItems"]))
    if "items" in schema:
        for i, item in enumerate(node):
            _walk(schema["items"], item, root, "%s[%d]" % (path, i), errs, warnings)


def _walk(schema, node, root, path, errs, warnings):
    if not isinstance(schema, dict):
        return
    _warn_unknown_keywords(schema, path, warnings)
    if "$ref" in schema:
        _walk(_resolve(schema["$ref"], root), node, root, path, errs, warnings)
        return
    if _precheck(schema, node, path, errs):
        return
    if isinstance(node, str):
        _check_str(schema, node, path, errs)
    elif isinstance(node, (int, float)) and not isinstance(node, bool):
        _check_num(schema, node, path, errs)
    if isinstance(node, dict):
        _walk_obj(schema, node, root, path, errs, warnings)
    elif isinstance(node, list):
        _walk_arr(schema, node, root, path, errs, warnings)


def validate(schema, instance):
    """返回 (errors, warnings)。errors 非空即不合法。"""
    errs = []
    warnings = []
    _walk(schema, instance, schema, "$", errs, warnings)
    return errs, warnings
