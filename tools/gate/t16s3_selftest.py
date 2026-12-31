"""t16s3_selftest — R16-s3: blackbox name 三态（无 key/错 key → unverified rc=2，有 key 正常）+
CONTROL_EXTRA 中英控制面对称（KNOWN_LIMITS.en.md）。"""
import hashlib
import hmac
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
if REPO not in sys.path:
    sys.path.append(REPO)

from tools.gate import blackbox as BB  # noqa: E402
from tools.gate import context as CT  # noqa: E402
from tools.gate import reconcile as RC  # noqa: E402
from tools.gate import approval as AP  # noqa: E402
from tools.check_name_hygiene import CANARY_PLAIN, _norm  # noqa: E402

_FG = None
try:
    from tools.gate import _fixture_guard as _FG  # noqa: E402
    _FG.require(["tests/generalization/gen_blackbox_repos.py"],
                "T16S3 需要 tests/generalization/gen_blackbox_repos.py 夹具")
except ImportError:
    pass

_spec = importlib.util.spec_from_file_location(
    "gen_blackbox_repos",
    os.path.join(REPO, "tests", "generalization", "gen_blackbox_repos.py"))
GEN = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(GEN)


def _h(key, text):
    return hmac.new(key.encode("utf-8"), text.encode("utf-8"), hashlib.sha256).hexdigest()


def _with_key(key, plain):
    nn = _norm(plain)
    return "hmac-sha256:%d:%s" % (len(nn), _h(key, nn))


def _name_check(o):
    for c in o.get("checks") or []:
        if c.get("id") == "name":
            return c
    return {}


def main():
    ok = True

    def chk(label, cond, extra=""):
        nonlocal ok
        print(("PASS " if cond else "FAIL ") + label + ((" :: %s" % (extra,)) if extra else ""))
        if not cond:
            ok = False

    tmp = tempfile.mkdtemp(prefix="t16s3-")
    old_env = os.environ.pop("GATE_NAME_ALIAS_KEY", None)
    try:
        repos = GEN.generate(os.path.join(tmp, "clean"), seed=13)
        r0 = repos[0]
        ovp = os.path.join(r0, "profile", "qing", "policy_overlay.json")
        ov = json.load(open(ovp, encoding="utf-8"))
        KEY = "synth-key-16s3"
        ov["scope"]["name_aliases"] = [
            _with_key(KEY, CANARY_PLAIN),
            _with_key(KEY, "NEVER_" + "PRESENT_" + "ALIAS_16S3"),
        ]
        json.dump(ov, open(ovp, "w", encoding="utf-8"), ensure_ascii=False, indent=1)

        # 有 key + 正确 → name pass，整体 rc=0
        os.environ["GATE_NAME_ALIAS_KEY"] = KEY
        o_key = BB.run(r0)
        nc = _name_check(o_key)
        chk("有 key 且匹配 → name=pass, rc=0",
            nc.get("status") == "pass" and o_key["rc"] == 0, (nc, o_key["rc"]))
        rc_key = RC.run(r0)
        chk("reconcile 有 key → rc=0", rc_key.get("rc") == 0, rc_key.get("rc"))

        # 无 key → unverified（rc=2），不是 fail
        os.environ.pop("GATE_NAME_ALIAS_KEY", None)
        o_nokey = BB.run(r0)
        nc = _name_check(o_nokey)
        chk("无 key → name=unverified, rc=2（非 fail）",
            nc.get("status") == "unverified" and o_nokey["rc"] == 2
            and "missing" in str(nc.get("detail")), (nc, o_nokey.get("rc"), o_nokey.get("status")))
        rc_nokey = RC.run(r0)
        chk("reconcile 无 key → rc=2", rc_nokey.get("rc") == 2, rc_nokey.get("rc"))

        # 错 key → 仍 fail-closed：unverified rc=2，绝不放行
        os.environ["GATE_NAME_ALIAS_KEY"] = "wrong-key-16s3"
        o_bad = BB.run(r0)
        nc = _name_check(o_bad)
        chk("错 key → 仍 fail-closed（unverified rc=2, 不放行）",
            nc.get("status") == "unverified" and o_bad["rc"] == 2
            and "mismatch" in str(nc.get("detail")), (nc, o_bad.get("rc")))

        # CONTROL_EXTRA 中英对称
        chk("KNOWN_LIMITS.en.md ∈ CONTROL_EXTRA",
            "KNOWN_LIMITS.en.md" in CT.CONTROL_EXTRA, list(CT.CONTROL_EXTRA))
        chk("KNOWN_LIMITS.en.md ∈ approval.CONTROL_EXACT",
            "KNOWN_LIMITS.en.md" in AP.CONTROL_EXACT, AP.CONTROL_EXACT)
        chk("KNOWN_LIMITS.md 仍在 CONTROL_EXTRA", "KNOWN_LIMITS.md" in CT.CONTROL_EXTRA)
    finally:
        os.environ.pop("GATE_NAME_ALIAS_KEY", None)
        if old_env is not None:
            os.environ["GATE_NAME_ALIAS_KEY"] = old_env
        shutil.rmtree(tmp, ignore_errors=True)
    print("SUMMARY t16s3 selftest → " + ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
