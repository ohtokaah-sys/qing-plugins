"""policy.py — 唯一 policy 加载器（shadow 期；标准库 only）。

- 读 gate-policy.json → 走 schema/policy-1.0.json 严格校验（additionalProperties=false）
- 校验失败 rc=2（UNVERIFIED）；文件/系统/schema 损坏 rc=3（ERROR）
- 所有消费者不得自行 open policy 文件（由后续 schema_single 检查强制）
"""
import hashlib
import json
import os

from . import schema as schema_mod
from .verdict import UNVERIFIED, ERROR

HERE = os.path.dirname(os.path.abspath(__file__))
SCHEMA_PATH = os.path.join(HERE, "schema", "policy-1.0.json")
SUPPORTED_VERSION = 1  # T4c3 AUD-09：policy loader 校验支持版本（未知版本 rc=2）


class PolicyError(Exception):
    def __init__(self, errors, rc=2):
        super().__init__("; ".join(errors[:5]))
        self.errors = list(errors)
        self.rc = rc


class Policy(object):
    __slots__ = ("raw", "path", "policy_digest", "schema_digest", "schema_version")

    def __init__(self, raw, path, policy_digest, schema_digest, schema_version):
        self.raw = raw
        self.path = path
        self.policy_digest = policy_digest
        self.schema_digest = schema_digest
        self.schema_version = schema_version

    def get(self, *keys, default=None):
        cur = self.raw
        for k in keys:
            if not isinstance(cur, dict) or k not in cur:
                return default
            cur = cur[k]
        return cur


def load_schema(path=None):
    p = path or SCHEMA_PATH
    with open(p, "rb") as f:
        raw = f.read()
    obj = json.loads(raw.decode("utf-8"))
    return obj, hashlib.sha256(raw).hexdigest()


def validate_obj(obj, schema=None):
    sch = schema if schema is not None else load_schema()[0]
    errs, warnings = schema_mod.validate(sch, obj)
    return errs, warnings


def _env_override_path(path):
    """B10：GATE_POLICY_OVERRIDE（--profile 物化合并 policy）只对当前仓库根的默认 policy 生效。"""
    ovp = (os.environ.get("GATE_POLICY_OVERRIDE") or "").strip()
    if not ovp or not os.path.isfile(ovp):
        return path
    if os.path.basename(str(path)) not in ("gate-policy.json", "release-gate.policy.yaml"):
        return path
    if os.path.abspath(os.path.dirname(os.path.abspath(str(path)))) != os.path.abspath(os.getcwd()):
        return path
    # 与默认 policy 同一文件时不要接管（否则相对/同路径会丢 overlay；B10 shadow regress）
    if os.path.abspath(ovp) == os.path.abspath(str(path)):
        return path
    return ovp


def _read_policy_obj(path):
    """读 policy 文件原文并解析成 dict（JSON 或 YAML）。"""
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except OSError as e:
        raise PolicyError(["$: cannot read policy file: %s" % (e,)])
    try:
        _text = raw.decode("utf-8")
        if str(path).endswith((".yaml", ".yml")):
            from tools import yaml_mini
            obj = yaml_mini.load(_text)
        else:
            obj = json.loads(_text)
    except Exception as e:  # reason: 防御性捕获（读/解析/子进程/外部调用失败转 error/UNVERIFIED，不崩）
        raise PolicyError(["$: policy is not valid JSON/YAML: %s" % (e,)])
    return raw, obj


def load_file(path):
    """成功返 Policy；失败抛 PolicyError（rc=2 校验失败 / rc=3 读取或 schema 损坏）。"""
    path = _env_override_path(path)
    raw, obj = _read_policy_obj(path)
    # T6b2a：profile overlay（identity/scope）覆盖合并（旧自包含 policy 无 overlay 时行为不变）
    _ov_raw = None
    try:
        from . import profile as profile_mod
        _ov_raw, _ov_err = profile_mod.load_overlay_bytes(os.path.dirname(os.path.abspath(path)), policy_obj=obj)
        if _ov_err:
            raise PolicyError(["$profile: " + _ov_err], rc=2)
        if _ov_raw is not None:
            try:
                obj = profile_mod.merge_policy(obj, profile_mod.parse_overlay_bytes(_ov_raw))
            except profile_mod.ProfileError as e:
                raise PolicyError(["$profile: " + e.reason], rc=2)
    except ImportError:
        pass
    try:
        schema, schema_digest = load_schema()
    except Exception as e:  # reason: 防御性捕获（读/解析/子进程/外部调用失败转 error/UNVERIFIED，不崩）
        raise PolicyError(["$schema: schema unavailable: %s" % (e,)], rc=3)
    errs, _warnings = schema_mod.validate(schema, obj)
    if errs:
        raise PolicyError(errs, rc=2)
    policy_obj = obj if isinstance(obj, dict) else {}
    if policy_obj.get("schema") != "policy-1.0":
        raise PolicyError(["$.schema: expected policy-1.0, got %r" % (policy_obj.get("schema"),)], rc=2)
    ver = policy_obj.get("version")
    if ver != SUPPORTED_VERSION:
        raise PolicyError(["$.version: unsupported policy version %r (supported %r)" % (ver, SUPPORTED_VERSION)], rc=2)
    # T6b2c2：policy digest 覆盖 policy 文件 + overlay 文件（改 identity/scope 也要变 digest）
    _pd = hashlib.sha256(raw + b"\n" + (_ov_raw or b"")).hexdigest()
    return Policy(obj, os.path.abspath(path), _pd,
                  schema_digest, str(schema.get("$id", "policy")))


def load_status(path):
    """返回 (policy|None, rc, errors)。rc: 0 成功 / 2 校验失败 / 3 系统或 schema 损坏。"""
    try:
        return load_file(path), 0, []
    except PolicyError as e:
        return None, e.rc, e.errors
    except OSError as e:
        return None, 3, ["$: %s" % (e,)]
