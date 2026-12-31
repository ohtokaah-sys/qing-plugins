"""profile.py — T6b2a：profile 数据 overlay 最小加载器（identity/scope）。

语义（单一真源）：
- 本部署专属值放 `profile/<name>/policy_overlay.json`（数据；core 不依赖 profile 代码）；
- `gate-policy.json` 保留 generic 字段；加载时把 overlay 的 `identity`/`scope` 段覆盖合并进 policy 再做 schema 校验；
- 旧自包含 policy（含 identity/scope 且无 overlay 文件，如多数测试夹具）→ 不合并、行为不变（向后兼容）；
- overlay 存在但坏 JSON / 缺 `identity`/`scope` 段 → ProfileError（调用方转 UNVERIFIED rc2，fail-closed）。
"""
import json
import os

SECTIONS = ("identity", "scope")   # T12-6a：profile 名来自 policy.profile
# B10：profile 可覆盖的部署字段段（slug/asset/阈值 等），深合并；缺省不出现=不改
EXTRA_SECTIONS = ("repo", "contract", "verdicts")


class ProfileError(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def overlay_rel(profile):
    return os.path.join("profile", str(profile), "policy_overlay.json")


def overlay_path(repo_root, profile):
    return os.path.join(repo_root, "profile", str(profile), "policy_overlay.json")


def resolve_overlay_file(repo_root, profile=None, policy_obj=None):
    """T12-6a：--profile 可为 DIR（含 policy_overlay.json）或 profile 名；缺省取 policy_obj.profile。无 → 兼容旧提交扫全目录。"""
    if profile:
        if os.path.isdir(profile):
            return os.path.join(profile, "policy_overlay.json")
        cand = os.path.join(repo_root, str(profile))
        if os.path.isdir(cand):
            return os.path.join(cand, "policy_overlay.json")
        return overlay_path(repo_root, profile)
    name = policy_obj.get("profile") if isinstance(policy_obj, dict) else None
    if isinstance(name, str) and name:
        return overlay_path(repo_root, name)
    import glob
    cands = sorted(glob.glob(os.path.join(repo_root, "profile", "*", "policy_overlay.json")))   # 旧提交无 profile 字段
    return cands[0] if len(cands) == 1 else None


def parse_overlay_bytes(raw_bytes):
    """bytes → overlay dict（校验形状）。坏 → ProfileError。"""
    try:
        ov = json.loads(raw_bytes.decode("utf-8"))
    except Exception as e:  # noqa: BLE001  # reason: 坏 JSON → ProfileError（调用方 fail-closed）
        raise ProfileError("profile-bad-json: %r" % (e,))
    if not isinstance(ov, dict):
        raise ProfileError("profile-not-object")
    for sec in SECTIONS:
        if not isinstance(ov.get(sec), dict):
            raise ProfileError("profile-missing-section:%s" % sec)
    for sec in EXTRA_SECTIONS:
        if sec in ov and not isinstance(ov.get(sec), dict):
            raise ProfileError("profile-bad-section:%s" % sec)
    return ov


def _deep_merge(base, over):
    out = dict(base) if isinstance(base, dict) else {}
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def merge_policy(obj, ov):
    """overlay 覆盖同名 section（identity/scope + 可选部署段 repo/contract/verdicts），返回新 dict。"""
    if not isinstance(obj, dict):
        raise ProfileError("policy-not-object")
    out = dict(obj)
    for sec in SECTIONS:
        out[sec] = ov[sec]
    for sec in EXTRA_SECTIONS:
        if isinstance(ov.get(sec), dict):
            out[sec] = _deep_merge(out.get(sec), ov[sec])
    return out


def load_overlay_bytes(repo_root, profile=None, policy_obj=None):
    """返回 (bytes|None, err|None)。无 profile/文件不存在 → (None, None)（兼容旧自包含 policy）。"""
    p = resolve_overlay_file(repo_root, profile, policy_obj)
    if not p or not os.path.isfile(p):
        return None, None
    try:
        raw = open(p, "rb").read()
    except OSError as e:  # noqa: BLE001  # reason: 读不到 profile → 调用方 fail-closed
        return None, "profile-unreadable: %r" % (e,)
    try:
        parse_overlay_bytes(raw)
    except ProfileError as e:
        return None, e.reason
    return raw, None


def _load_policy_obj(repo_root, policy_name):
    pp = os.path.join(repo_root, policy_name)
    if not os.path.isfile(pp) and policy_name == "gate-policy.json":
        alt = os.path.join(repo_root, "release-gate.policy.yaml")   # T12-6a C：stranger 仓只有 release-gate.policy.yaml
        if os.path.isfile(alt):
            from .. import yaml_mini
            try:
                return yaml_mini.load(open(alt, encoding="utf-8").read())
            except Exception as e:  # noqa: BLE001  # reason: 坏 YAML → ProfileError fail-closed
                raise ProfileError("policy-bad-json: %r" % (e,))
    try:
        return json.loads(open(pp, "rb").read().decode("utf-8"))
    except OSError as e:  # noqa: BLE001  # reason: policy 不可读 → ProfileError
        raise ProfileError("policy-unreadable: %r" % (e,))
    except ValueError as e:  # noqa: BLE001  # reason: policy 坏 JSON → ProfileError
        raise ProfileError("policy-bad-json: %r" % (e,))
    if not isinstance(merged.get("identity"), dict):
        raise ProfileError("overlay-missing: policy 缺 identity 且无 overlay 可合并（fail-closed）")
    return merged


def load_merged_policy(repo_root, policy_name="gate-policy.json", profile=None):
    """读 policy + overlay → CompiledPolicy 规范化 dict（T12-9：经唯一编译入口 compiled_policy）。"""
    from . import compiled_policy as cp
    try:
        merged = cp.compile_policy(os.path.join(repo_root, policy_name), repo_root=repo_root, profile=profile).to_dict()
    except OSError as e:  # noqa: BLE001  # reason: policy 不可读 → ProfileError
        raise ProfileError("policy-unreadable: %r" % (e,))
    except ValueError as e:  # noqa: BLE001  # reason: policy 坏 JSON → ProfileError
        raise ProfileError("policy-bad-json: %r" % (e,))
    if not isinstance(merged.get("identity"), dict):
        raise ProfileError("overlay-missing: policy 缺 identity 且无 overlay 可合并（fail-closed）")
    return merged