"""profile.py — T6b2a：profile/qing 数据 overlay 最小加载器（identity/scope）。

语义（单一真源）：
- 本部署专属值放 `profile/qing/policy_overlay.json`（数据；core 不依赖 profile 代码）；
- `gate-policy.json` 保留 generic 字段；加载时把 overlay 的 `identity`/`scope` 段覆盖合并进 policy 再做 schema 校验；
- 旧自包含 policy（含 identity/scope 且无 overlay 文件，如多数测试夹具）→ 不合并、行为不变（向后兼容）；
- overlay 存在但坏 JSON / 缺 `identity`/`scope` 段 → ProfileError（调用方转 UNVERIFIED rc2，fail-closed）。
"""
import json
import os

PROFILE_NAME = "qing"
OVERLAY_REL = ("profile", PROFILE_NAME, "policy_overlay.json")
SECTIONS = ("identity", "scope")


class ProfileError(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def overlay_path(repo_root, profile=PROFILE_NAME):
    return os.path.join(repo_root, "profile", profile, "policy_overlay.json")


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
    return ov


def merge_policy(obj, ov):
    """overlay 覆盖同名 section（identity/scope），返回新 dict。"""
    if not isinstance(obj, dict):
        raise ProfileError("policy-not-object")
    out = dict(obj)
    for sec in SECTIONS:
        out[sec] = ov[sec]
    return out


def load_overlay_bytes(repo_root, profile=PROFILE_NAME):
    """返回 (bytes|None, err|None)。文件不存在 → (None, None)（兼容旧自包含 policy）。"""
    p = overlay_path(repo_root, profile)
    if not os.path.isfile(p):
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


def load_merged_policy(repo_root, policy_name="gate-policy.json", profile=PROFILE_NAME):
    """读 gate-policy.json + overlay 合并 → dict。失败抛 ProfileError(原因码)。"""
    pp = os.path.join(repo_root, policy_name)
    try:
        obj = json.loads(open(pp, "rb").read().decode("utf-8"))
    except OSError as e:  # noqa: BLE001  # reason: policy 不可读 → ProfileError
        raise ProfileError("policy-unreadable: %r" % (e,))
    except ValueError as e:  # noqa: BLE001  # reason: policy 坏 JSON → ProfileError
        raise ProfileError("policy-bad-json: %r" % (e,))
    raw, err = load_overlay_bytes(repo_root, profile)
    if err:
        raise ProfileError(err)
    if raw is None:
        if all(isinstance(obj.get(sec), dict) for sec in SECTIONS):
            return obj
        raise ProfileError("profile-missing")
    return merge_policy(obj, parse_overlay_bytes(raw))
