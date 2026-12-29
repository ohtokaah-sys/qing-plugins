"""policy_store.py — T6b2c1 夹具辅助：gate-policy.json + profile/<name>/policy_overlay.json 双文件布局读写。

语义（overlay-aware，T6b2c2 迁移后无需再改夹具）：
- `load_merged(root)`：读 <root>/gate-policy.json 并与 overlay 合并（profile.load_merged_policy；自包含无 overlay 亦可）。
- `write_policy(path, pol)`：若 pol 同时含 identity/scope → 拆分落盘（gate-policy.json 去两段 + 同根 profile/<name>/policy_overlay.json）；否则原样写。
- `copy_policy(src_root, dst_root)`：从 src_root 读 merged policy，写 split 到 dst_root（含 overlay）；overlay 文件存在与否都适用。
- `write_merged_copy` 同 copy 可带 mutate(pol)。
生产代码不 import 本模块（仅 selftest 用）；无 overlay 的真仓行为 no-op。
"""
import json
import os

SECTIONS = ("identity", "scope")


def load_merged(root, name="gate-policy.json"):
    from . import profile as profile_mod
    return profile_mod.load_merged_policy(root, name)


def _write_json(path, obj):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=1, sort_keys=True)


def write_policy(path, pol, overlay_name="policy_overlay.json", profile=None):
    """overlay-aware 写：含 identity+scope → 拆两文件；profile 名来自参数或 policy.profile。"""
    if isinstance(pol, dict) and all(sec in pol for sec in SECTIONS):
        nm = profile or pol.get("profile") or "default"
        rest = {k: v for k, v in pol.items() if k not in SECTIONS}
        ov = {"profile": nm, **{sec: pol[sec] for sec in SECTIONS}}
        rest["profile"] = nm
        _write_json(path, rest)
        od = os.path.join(os.path.dirname(os.path.abspath(path)), "profile", nm)
        os.makedirs(od, exist_ok=True)
        _write_json(os.path.join(od, overlay_name), ov)
    else:
        _write_json(path, pol)
    return path


def copy_policy(src_root, dst_root, name="gate-policy.json"):
    """把 src_root 的 merged policy 以 split 布局写到 dst_root（迁移后仍适用）。"""
    pol = load_merged(src_root, name)
    return write_policy(os.path.join(dst_root, name), pol)


def copy_merged_mutate(src_root, dst_root, mutate=None, name="gate-policy.json"):
    pol = load_merged(src_root, name)
    if mutate:
        mutate(pol)
    return write_policy(os.path.join(dst_root, name), pol)


def overlay_path(root, profile=None):
    if not profile:
        try:
            profile = json.load(open(os.path.join(root, "gate-policy.json"), encoding="utf-8")).get("profile")
        except Exception:  # noqa: BLE001  # reason: 无/坏 policy → 兼容旧目录扫描
            profile = None
    if not profile:
        import glob
        cands = sorted(glob.glob(os.path.join(root, "profile", "*", "policy_overlay.json")))
        return cands[0] if len(cands) == 1 else os.path.join(root, "profile", "policy_overlay.json")
    return os.path.join(root, "profile", profile, "policy_overlay.json")
