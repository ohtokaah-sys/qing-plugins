"""compiled_policy.py — T12-9：单一 policy 编译入口（两格式 → 同一规范化对象）。

输入：
  · `release-gate.policy.yaml`（自包含 YAML/JSON 超集，legacy 源格式）
  · `gate-policy.json` + optional `profile/<name>/policy_overlay.json`（部署 split 格式）
输出：`CompiledPolicy`（Mapping 兼容，可当 dict 读；属性访问顶层键）。

规范化的唯一默认来源在本模块（`DEFAULTS`）；消费者（context/anchor/checks/manifest/
deployment_literals/ci_checks/profile/ci_entry）不再各写一套默认或语义。
未知/缺失必需键不做静默补全（schema 校验在调用方以 `validate()` 判定，避免把坏 policy 洗绿）。
"""
import copy
import json
import os

from tools import yaml_mini

DEFAULTS = {
    "schema": "policy-1.0",
    "version": 1,
    "profile": "",
    "identity": {
        "allowed_email_domains": [],
        "allowed_bot_idents": [],
        "allowed_sha_exceptions": [],
        "allowed_signing_keys": [],
    },
    "scope": {"include": [], "exclude": [], "name_aliases": []},
    "ratchet": {"source": "anchor"},
    "verdicts": {"unverified_exit_code": 2},
    "contract": {"required_ci_jobs": [], "required_make_targets": [], "production_assets": [], "ci_packages": ""},
    "env": {},
    "governance": {},
}

TOP_KEYS = ("schema", "version", "profile", "repo", "anchor", "identity", "scope", "ratchet",
            "verdicts", "env", "governance", "contract")


def _fill_defaults(obj):
    """最小规范化：只补 DEFAULTS 里声明的可选/子键默认（不补 schema 必需缺键）。"""
    out = copy.deepcopy(obj) if isinstance(obj, dict) else {}
    for k in ("schema", "profile"):
        if not out.get(k):
            out[k] = DEFAULTS[k]
    ident = out.get("identity")
    if isinstance(ident, dict):
        for k, v in DEFAULTS["identity"].items():
            ident.setdefault(k, copy.deepcopy(v))
    scope = out.get("scope")
    if not isinstance(scope, dict):
        out["scope"] = copy.deepcopy(DEFAULTS["scope"])
    else:
        for k, v in DEFAULTS["scope"].items():
            scope.setdefault(k, copy.deepcopy(v))
    for sec in ("ratchet", "verdicts"):
        if not isinstance(out.get(sec), dict):
            out[sec] = copy.deepcopy(DEFAULTS[sec])
        else:
            for k, v in DEFAULTS[sec].items():
                out[sec].setdefault(k, copy.deepcopy(v))
    contract = out.get("contract")
    if not isinstance(contract, dict):
        out["contract"] = copy.deepcopy(DEFAULTS["contract"])
    else:
        for k, v in DEFAULTS["contract"].items():
            contract.setdefault(k, copy.deepcopy(v))
    for sec in ("env", "governance"):
        if not isinstance(out.get(sec), dict):
            out[sec] = copy.deepcopy(DEFAULTS[sec])
    return out


class CompiledPolicy:
    """规范化 policy 对象（Mapping + 属性访问）。`validate()` → (errs, warnings)。"""

    def __init__(self, data, source="", fmt="dict"):
        self._d = _fill_defaults(data)
        self.source = source
        self.fmt = fmt

    def to_dict(self):
        return copy.deepcopy(self._d)

    def raw_dict(self):
        return self._d

    def validate(self):
        from . import policy as policy_mod
        return policy_mod.validate_obj(self._d)

    def __getattr__(self, name):
        if name in TOP_KEYS:
            return self._d.get(name)
        raise AttributeError(name)

    def __getitem__(self, k):
        return self._d[k]

    def get(self, k, default=None):
        return self._d.get(k, default)

    def __contains__(self, k):
        return k in self._d

    def keys(self):
        return self._d.keys()

    def items(self):
        return self._d.items()

    def values(self):
        return self._d.values()

    def __iter__(self):
        return iter(self._d)

    def __len__(self):
        return len(self._d)

    def __eq__(self, other):
        if isinstance(other, CompiledPolicy):
            return self._d == other._d
        if isinstance(other, dict):
            return self._d == other
        return NotImplemented

    def __repr__(self):
        return "CompiledPolicy(fmt=%r, source=%r)" % (self.fmt, self.source)


def _overlay_merge(repo_root, profile, obj):
    from . import profile as profile_mod
    raw, _err = profile_mod.load_overlay_bytes(repo_root, profile, obj)
    if raw is None:
        return obj
    return profile_mod.merge_policy(obj, profile_mod.parse_overlay_bytes(raw))


def _load_source_obj(path, repo_root, profile, merge_overlay):
    if str(path).endswith((".yaml", ".yml")):
        fmt = "yaml"
        obj = yaml_mini.load(open(path, encoding="utf-8").read())
    else:
        fmt = "json"
        obj = json.loads(open(path, encoding="utf-8").read())
    if merge_overlay:
        root = repo_root or os.path.dirname(os.path.abspath(str(path)))
        obj = _overlay_merge(root, profile, obj)
    return fmt, obj


def _env_policy_override():
    """B10：`GATE_POLICY_OVERRIDE`（--profile 物化的已合并 policy 文件）统一入口。
    只在“对当前仓库根求 policy”时生效（repo_root == cwd），避免污染 selftest 夹具仓。"""
    p = (os.environ.get("GATE_POLICY_OVERRIDE") or "").strip()
    if not p or not os.path.isfile(p):
        return None
    return p


def _policy_override_applies(source, repo_root):
    """B10：GATE_POLICY_OVERRIDE 只对“当前仓库根 + 默认 policy 文件/None”生效。"""
    ovp = _env_policy_override()
    if not ovp:
        return None
    if os.path.abspath(repo_root or ".") != os.path.abspath(os.getcwd()):
        return None
    _bn = os.path.basename(source) if isinstance(source, str) else "gate-policy.json"
    _default = os.path.abspath(os.path.join(repo_root or ".", _bn if _bn in ("gate-policy.json", "release-gate.policy.yaml") else "gate-policy.json"))
    if os.path.abspath(ovp) == _default:
        return None
    if source is None:
        return ovp
    if isinstance(source, str) and os.path.basename(source) in ("gate-policy.json", "release-gate.policy.yaml"):
        return ovp
    return None


def compile_policy(source=None, *, repo_root=None, profile=None, policy_name="gate-policy.json",
                   merge_overlay=True):
    """唯一编译入口。source: CompiledPolicy | dict | 文件路径 | None（读 repo_root/policy_name）。"""
    if isinstance(source, CompiledPolicy):
        return source
    fmt, src_label = "dict", "<dict>"
    _ovp = _policy_override_applies(source, repo_root)
    if _ovp:
        source, merge_overlay = _ovp, False
    if isinstance(source, dict):
        obj = copy.deepcopy(source)
        if merge_overlay and repo_root and "identity" not in obj:
            obj = _overlay_merge(repo_root, profile, obj)
    else:
        path = source
        if path is None:
            path = os.path.join(repo_root or ".", policy_name)
        if str(path).endswith("gate-policy.json") and not os.path.isfile(path):
            alt = os.path.join(repo_root or os.path.dirname(os.path.abspath(str(path))), "release-gate.policy.yaml")
            if os.path.isfile(alt):
                path = alt
        src_label = str(path)
        fmt, obj = _load_source_obj(path, repo_root, profile, merge_overlay)
    return CompiledPolicy(obj, source=src_label, fmt=fmt)
