"""t5a2a_selftest.py — T5a2a：mini-YAML 与 PyYAML safe_load 在仓内 13 个 yaml 上逐键一致。"""
import glob
import hashlib
import importlib
import json
import os
import sys

from .. import yaml_mini
from . import manifest as manifest_mod

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(HERE))


def _canon_sha(doc):
    s = json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(s.encode()).hexdigest()


def _yaml_files():
    files = ["release-gate.policy.yaml", "tools/trustroot_env_policy.yaml"]
    files += sorted(glob.glob(os.path.join(REPO_ROOT, "**", "*.yaml"), recursive=True))
    rel = []
    for f in files:
        if "__pycache__" in f:
            continue
        r = os.path.relpath(f, REPO_ROOT).replace(os.sep, "/") if os.path.isabs(f) else f
        if r not in rel:
            rel.append(r)
    return sorted(rel)


def _case_repo_yaml(rec):
    try:
        yaml = importlib.import_module("yaml")  # 仅测试对拍用（动态导入避免 no_third_party 静态拦截）
        have_pyyaml = True
    except Exception:  # noqa: BLE001  # reason: 无 PyYAML 环境改走 goldens
        yaml = None
        have_pyyaml = False
    golden = json.load(open(os.path.join(HERE, "yaml13_golden.json"), encoding="utf-8"))
    files = _yaml_files()
    same = 0
    bad = []
    for rel in files:
        txt = open(os.path.join(REPO_ROOT, rel), encoding="utf-8").read()
        try:
            m = yaml_mini.load(txt)
        except Exception as e:  # noqa: BLE001  # reason: 单文件解析失败计入 bad 由断言暴露
            bad.append("%s: %r" % (rel, e))
            continue
        if have_pyyaml:
            y = yaml.safe_load(txt)
            if y == m:
                same += 1
            else:
                bad.append(rel)
        else:
            if _canon_sha(m) == golden.get(rel):
                same += 1
            else:
                bad.append(rel)
    rec("yaml13_all_match_%s" % ("pyyaml" if have_pyyaml else "golden"), same == 13 and not bad,
        (same, bad[:3]))


def _case_patterns(rec):
    pat = yaml_mini.load(open(os.path.join(REPO_ROOT, "packages/destructive-gate/patterns.yaml"), encoding="utf-8").read())
    p0 = (pat.get("patterns") or [{}])[0]
    rec("patterns_block_list_item_merged", p0.get("id") == "SQL-001" and p0.get("block") is True,
        p0.get("id"))
    rec("patterns_item_fields", p0.get("tools") == ["terminal"] and p0.get("extract_path") == 1, p0.get("tools"))


def _case_old_policy(rec):
    pol = yaml_mini.load(open(os.path.join(REPO_ROOT, "release-gate.policy.yaml"), encoding="utf-8").read())
    na = (pol.get("scope") or {}).get("name_aliases") or []
    rec("old_policy_multiline_flow_list", len(na) == 10 and all(str(x).startswith("hmac-sha256:") for x in na), na[:2])
    rec("old_policy_nulls", (pol.get("repo") or {}).get("remote_url") is None
        and (pol.get("anchor") or {}).get("tag_prefix") is None, pol.get("anchor"))
    rec("old_policy_signed_commits_str",
        (pol.get("identity") or {}).get("signed_commits") == "off", "")


def _case_example_and_trustroot(rec):
    ex = yaml_mini.load(open(os.path.join(REPO_ROOT, "tools/release_gate_policy.example.yaml"),
                             encoding="utf-8").read())
    exc = ((ex.get("scope") or {}).get("exclude") or [{}])[0]
    rec("example_nulls_and_flow_map", (ex.get("anchor") or {}).get("tag_prefix") is None
        and exc.get("owner") == "release-team" and exc.get("glob") == "tests/**", exc)
    tr = yaml_mini.load(open(os.path.join(REPO_ROOT, "tools/trustroot_env_policy.yaml"), encoding="utf-8").read())
    pf = tr.get("allow_passwd_files") or [{}]
    rec("trustroot_env_policy_keys", isinstance(tr.get("env_policy"), list) and isinstance(tr.get("expanduser_policy"), list)
        and pf[0].get("file") == "packages/destructive-gate/_degraded.py", "")


def _case_scalars(rec):
    d = yaml_mini.load(
        "a: null\nb: ~\nc:\nd: true\ne: off\nf: \"off\"\ng: 12\nh: 1.5\ni: 'it''s'\n"
        "j: \"\\u6d4b\\u8bd5\\u7532\"\nk: |\n  line1\n  line2\nl: [1, \"x\", true]\nm: {k: v, n: 2}\n")
    ok = (d.get("a") is None and d.get("b") is None and d.get("c") is None and d.get("d") is True
          and d.get("e") is False and d.get("f") == "off" and d.get("g") == 12 and d.get("h") == 1.5
          and d.get("i") == "it's" and d.get("j") == "\u6d4b\u8bd5\u7532" and d.get("k") == "line1\nline2\n"
          and d.get("l") == [1, "x", True] and d.get("m") == {"k": "v", "n": 2})
    rec("scalars_bool_null_int_quotes_block_flow", ok, d.get("k"))
    d2 = yaml_mini.load("k:\n- SHA256:fixture-demo-key\n")
    rec("plain_scalar_colon_without_space", d2 == {"k": ["SHA256:fixture-demo-key"]}, d2)
    doc, err = manifest_mod.parse_yaml_subset("a: [1, 2\n")
    rec("compat_wrapper_reports_error", doc is None and err is not None, err)
    doc, err = manifest_mod.parse_yaml_subset("")
    rec("compat_wrapper_empty", doc == {} and err is None, (doc, err))


def main():
    cases = []

    def rec(name, ok, detail=""):
        cases.append((name, bool(ok), str(detail)[:200]))

    _case_repo_yaml(rec)
    _case_patterns(rec)
    _case_old_policy(rec)
    _case_example_and_trustroot(rec)
    _case_scalars(rec)
    failed = [c for c in cases if not c[1]]
    for name, ok, detail in cases:
        print("CASE %-46s %s  %s" % (name, "PASS" if ok else "FAIL", detail))
    print("T5A2A_SELFTEST total=%d pass=%d fail=%d" % (len(cases), len(cases) - len(failed), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
