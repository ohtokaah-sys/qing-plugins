#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""声明核对·名称卫生（迭代10-T5：HEAD 全量 + 全编码 + NFKC/零宽规范化 + policy 别名）。

判据：`git ls-tree -r HEAD` 列出的全部 tracked 文件（**读 HEAD blob，不读工作树**）里，不得出现
内部别名/真实姓名。别名表来自 `<root>/release-gate.policy.yaml` 的 `scope.name_aliases`
（policy 缺失/非法/空表 → UNVERIFIED rc=2，不回退代码常量；policy 文件里别名用 HMAC 条目存（密钥仅在 CI secret/本地 env，不在仓库），
避免扫描器命中自己）。
- 编码：BOM（utf-8/utf-16/utf-32）优先 → utf-8 严格 → NUL 探测 utf-32/utf-16（LE/BE，无 BOM）→ latin-1 兜底。
- 规范化：NFKC + 去零宽（U+200B..U+200F, U+2060, U+FEFF, U+00AD）后再比对，挡全角/零宽混淆。
- 覆盖率：分母 = HEAD tracked 全量（非自选）；空集 → rc=2（不算 1.0）；缺失/读不到 → rc=2。
- 豁免（迭代19-B5 F18-03）：别名定义文件**只按精确仓内相对路径**豁免（根 `release-gate.policy.yaml` /
  `gate-policy.json`；`profile/<name>/policy_overlay.json` / `profile/<name>/deployment_literals.json`），
  不再按 basename——任意目录下的同名文件照常扫描。豁免文件也只剔除 plain 别名本身，剩余内容照常扫。
输出：`HIT <file>:<line>`；`OK name-hygiene tracked_total=N scanned=N missing=0 aliases=M hits=0`。
rc: 0=零命中且全覆盖；1=有命中；2=UNVERIFIED（git 不可用 / 空集 / 缺失 / 覆盖率不足 / 无 policy）。
跑法：python3 tools/check_name_hygiene.py [--selftest]
"""
import hashlib
import json
import os
import re
import subprocess
import sys
import unicodedata
import hmac

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_TOOLS_DIR = os.path.join(ROOT, "tools")
if _TOOLS_DIR not in sys.path:
    sys.path.append(_TOOLS_DIR)
from gate.step_result import emit_step_from_rc  # noqa: E402  # reason: 迭代19-R19-B3 plain 机读结果契约
MIN_COVERAGE = 0.95

# 迭代19-B5 F18-03：policy/profile 别名定义文件的精确仓内路径（按路径豁免，不按 basename）。
EXEMPT_POLICY_ROOT_FILES = ("release-gate.policy.yaml", "gate-policy.json")
EXEMPT_POLICY_PROFILE_FILES = ("policy_overlay.json", "deployment_literals.json")


def is_exempt_policy_file(rel):
    """仅当 rel 是精确的 policy/profile 定义文件路径时才豁免（check_name_hygiene 与 reconcile 同口径）。"""
    if not isinstance(rel, str):
        return False
    rel = rel.replace("\\", "/")
    while rel.startswith("./"):
        rel = rel[2:]
    rel = rel.lstrip("/")
    if rel in EXEMPT_POLICY_ROOT_FILES:
        return True
    parts = rel.split("/")
    return (len(parts) == 3 and parts[0] == "profile"
            and parts[1] not in ("", ".", "..")
            and parts[2] in EXEMPT_POLICY_PROFILE_FILES)

# 迭代17-B6：consumer 自声明——经 load_merged_policy 读 GATE_POLICY_OVERRIDE（ci_entry 的 PROFILE_AWARE 由此派生）
GATE_PROFILE_CONSUMER = "load_merged_policy"
_ZW = "\u200b\u200c\u200d\u200e\u200f\u2060\ufeff\u00ad"
_HASH_RE = re.compile(r"^(hmac-sha256|sha256):(\d+):([0-9a-f]{64})$")


def _alias_key():
    return os.environ.get("GATE_NAME_ALIAS_KEY", "")


def _hash_hex(text, alg="hmac-sha256"):
    """规范化文本的密钥哈希：hmac-sha256 需要 GATE_NAME_ALIAS_KEY（无密钥 fail-closed）。"""
    if alg == "hmac-sha256":
        key = _alias_key()
        if not key:
            raise RuntimeError("missing GATE_NAME_ALIAS_KEY")
        return hmac.new(key.encode("utf-8"), text.encode("utf-8"), hashlib.sha256).hexdigest()
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


CANARY_PLAIN = "gate-" + "alias-" + "canary-v1"


def _canary_ok(hashes):
    """HMAC 别名必须包含用当前 key 计算的 canary；错误/轮换 key → False（fail-closed）。"""
    if not any(alg == "hmac-sha256" for _k, _hx, alg in hashes):
        return True
    key = _alias_key()
    if not key:
        return False
    try:
        nn = _norm(CANARY_PLAIN)
        hx = _hash_hex(nn, "hmac-sha256")
    except RuntimeError:
        return False
    return any(alg == "hmac-sha256" and k == len(nn) and h == hx for k, h, alg in hashes)


def _split_aliases(aliases):
    """别名条目分两类：plain（旧逻辑子串）与 `hmac-sha256|sha256:<len>:<hex>`（规范化后滑动窗口哈希）。"""
    plain, hashes = [], []
    for a in aliases:
        m = _HASH_RE.match(str(a).strip())
        if m:
            hashes.append((int(m.group(2)), m.group(3), m.group(1)))
        else:
            plain.append(_norm(str(a)))
    return plain, hashes


def _line_hit(norm_line, plain, hashes, cache):
    """规范化后的一行是否命中任一 plain/哈希别名。cache=窗口串→哈希 hex 复用字典。"""
    if any(p and p in norm_line for p in plain):
        return True
    n = len(norm_line)
    for k, hx, alg in hashes:
        if k <= 0 or k > n:
            continue
        for i in range(n - k + 1):
            w = norm_line[i:i + k]
            ck = (alg, w)
            v = cache.get(ck)
            if v is None:
                v = _hash_hex(w, alg)
                cache[ck] = v
            if v == hx:
                return True
    return False


def _rgp_mod():
    import importlib.util as _iu
    n = "_nh_rgp"
    mod = sys.modules.get(n)
    if mod is None:
        sp = _iu.spec_from_file_location(n, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                        "release_gate_policy.py"))
        if sp is None or sp.loader is None:
            return None
        mod = _iu.module_from_spec(sp)
        sys.modules[n] = mod
        sp.loader.exec_module(mod)
    return mod


def _aliases_from_policy(root):
    """→ (aliases|None, err)。读 release-gate.policy.yaml scope.name_aliases（严格 schema）。"""
    p = os.path.join(root, "release-gate.policy.yaml")
    if not os.path.isfile(p) and os.path.isfile(os.path.join(root, "gate-policy.json")):
        # R13-b3/6-D2：split policy（gate-policy.json + overlay）→ 统一编译后按 release-gate schema 校验
        try:
            from tools.gate import profile as _pm
            mod = _rgp_mod()
            if mod is None:
                return None, "policy-loader-missing"
            _m = _pm.load_merged_policy(root)
            _view = {k: _m.get(k) for k in ("version", "repo", "anchor", "identity", "scope", "ratchet", "verdicts")
                     if _m.get(k) is not None}
            errs = mod.validate(_view, repo_root=root)
            if errs:
                return None, "policy-invalid:%s" % "; ".join(errs)[:150]
            aliases = ((_view.get("scope") or {}).get("name_aliases"))
            if not isinstance(aliases, list) or not aliases:
                return None, "empty-name_aliases"
            out = [str(a) for a in aliases if str(a).strip()]
            if not out:
                return None, "empty-name_aliases"
            return out, ""
        except Exception as exc:  # noqa: BLE001 - 加载失败 → UNVERIFIED
            return None, "policy-error:%r" % (exc,)
    if not os.path.isfile(p):
        return None, "no-policy"
    try:
        mod = _rgp_mod()
        if mod is None:
            return None, "policy-loader-missing"
        chk = mod.check_file(p, repo_root=root)
        if chk.get("rc") != 0:
            return None, "policy-invalid:%s" % "; ".join(chk.get("errors") or [])[:150]
        data, _c, _m = mod._load_yaml(p)
        aliases = ((data or {}).get("scope") or {}).get("name_aliases")
        if not isinstance(aliases, list) or not aliases:
            return None, "empty-name_aliases"
        out = [str(a) for a in aliases if str(a).strip()]
        if not out:
            return None, "empty-name_aliases"
        return out, ""
    except Exception as exc:  # noqa: BLE001 - 加载失败 → UNVERIFIED
        return None, "policy-error:%r" % (exc,)


def _norm(s):
    s = unicodedata.normalize("NFKC", s)
    return "".join(ch for ch in s if ch not in _ZW)


def _decode(raw: bytes):
    """永远返回 str（不静默 skip）。BOM → utf-8 → NUL 探测 utf-32/utf-16 → latin-1 兜底。"""
    if raw.startswith(b"\xff\xfe\x00\x00"):
        return raw.decode("utf-32-le", errors="replace")
    if raw.startswith(b"\x00\x00\xfe\xff"):
        return raw.decode("utf-32-be", errors="replace")
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        return raw.decode("utf-16", errors="replace")
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig", errors="replace")
    head = raw[:512]
    if b"\x00" in head:                      # 先判 UTF-16/32（utf-8 严格会成功但带 NUL → 会漏）
        n4 = [0.0, 0.0, 0.0, 0.0]
        cnt = [0, 0, 0, 0]
        for i, b in enumerate(head):
            cnt[i % 4] += 1
            if b == 0:
                n4[i % 4] += 1
        p = [n4[k] / max(cnt[k], 1) for k in range(4)]
        if p[1] > 0.4 and p[3] > 0.4:
            order = ["utf-32-le", "utf-16-le"]
        elif p[1] > 0.4:                       # utf-32-be（p1 也高）或 utf-16-be
            order = ["utf-32-be", "utf-16-be"] if p[2] > 0.4 else ["utf-16-be"]
        elif p[0] > 0.4 and p[2] > 0.4:
            order = ["utf-16-be", "utf-32-be"]
        elif p[3] > 0.4:
            order = ["utf-16-le"]
        else:
            order = ["utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"]
        cands = []
        for enc in order:
            try:
                cands.append(raw.decode(enc))
            except (UnicodeDecodeError, ValueError):
                continue
        if cands:
            return "\n".join(cands)   # 宁多不漏：BE/LE 启发式不确定时两种解码都扫
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        # 混合编码/二进制：latin-1 与 utf-8(ignore) 两份都扫（宁多不漏）
        parts = [raw.decode("latin-1", errors="replace"), raw.decode("utf-8", errors="ignore")]
        # 无 BOM 且无 NUL 的 UTF-16/32（纯 CJK 字符不产生 NUL 字节）：各种严格解码都并入扫描
        for enc in ("utf-16-be", "utf-16-le", "utf-32-be", "utf-32-le"):
            try:
                parts.append(raw.decode(enc))
            except (UnicodeDecodeError, ValueError):
                continue
        return "\n".join(parts)


def _head_files(root):
    """→ (files|None, err)：HEAD 全量 tracked 列表（不是工作树 ls-files）。"""
    r = subprocess.run(["git", "-C", root, "ls-tree", "-r", "-z", "--name-only", "HEAD"],
                       capture_output=True)
    if r.returncode != 0:
        return None, (r.stderr or b"").decode("utf-8", "replace")[:160]
    files = [x.decode("utf-8", "replace") for x in r.stdout.split(b"\x00") if x]
    return files, ""


def _blob(root, rel):
    r = subprocess.run(["git", "-C", root, "cat-file", "-p", "HEAD:" + rel], capture_output=True)
    if r.returncode != 0:
        return None
    return r.stdout


def _scan(root: str):
    """返回 (rc, lines_to_print)。"""
    aliases, aerr = _aliases_from_policy(root)
    if aliases is None:
        return 2, ["UNVERIFIED(name-policy)：%s（别名表必须来自 release-gate.policy.yaml 的 scope.name_aliases）" % aerr]
    plain, hashes = _split_aliases(aliases)
    if any(alg == "hmac-sha256" for _k, _hx, alg in hashes) and not _alias_key():
        return 2, ["UNVERIFIED(name-key)：hmac-sha256 别名需要 GATE_NAME_ALIAS_KEY"]
    if not _canary_ok(hashes):
        return 2, ["UNVERIFIED(name-key-mismatch)：GATE_NAME_ALIAS_KEY 与 policy canary 不匹配"]
    files, ferr = _head_files(root)
    if files is None:
        return 2, ["UNVERIFIED(git-unavailable)：git ls-tree HEAD 失败，无法判定 HEAD 树（%s）" % ferr]
    total = len(files)
    if total == 0:
        return 2, ["UNVERIFIED(empty-head)：HEAD tracked 文件为空（空集不算覆盖率 1.0）"]
    hits, missing, scanned = [], [], 0
    cache = {}
    for f in files:
        raw = _blob(root, f)
        if raw is None:
            missing.append(f)
            continue
        scanned += 1
        text = _decode(raw)
        if is_exempt_policy_file(f):   # T12-6a→迭代19-B5 F18-03：按精确路径豁免（不再按 basename）
            for a in plain:
                text = text.replace(a, "")
        for i, line in enumerate(text.splitlines(), 1):
            if _line_hit(_norm(line), plain, hashes, cache):
                hits.append((f, i))
    lines = ["HIT %s:%d" % (f, i) for f, i in hits]
    for f in missing:
        lines.append("MISSING %s" % f)
    cov = scanned / total
    if hits:
        lines.append("FAIL name-hygiene hits=%d tracked_total=%d scanned=%d missing=%d aliases=%d source=HEAD"
                     % (len(hits), total, scanned, len(missing), len(aliases)))
        return 1, lines
    if missing or cov < MIN_COVERAGE:
        lines.append("UNVERIFIED(covered=%.0f%% < %.0f%% or missing=%d)：tracked_total=%d scanned=%d aliases=%d"
                     % (cov * 100, MIN_COVERAGE * 100, len(missing), total, scanned, len(aliases)))
        return 2, lines
    lines.append("OK name-hygiene tracked_total=%d scanned=%d missing=0 aliases=%d hits=0 source=HEAD"
                 % (total, scanned, len(aliases)))
    return 0, lines


def main(root: str = None) -> int:
    if isinstance(root, (list, tuple)):
        root = root[0] if root else None
    rc, lines = _scan(root or ROOT)
    for ln in lines:
        print(ln)
    return emit_step_from_rc("name_hygiene", rc, total=max(1, len(lines)))


def selftest() -> int:
    """T5/T8b-fix3 夹具：编码/规范化/HEAD 全量/空集/plain 别名/密钥哈希别名(hmac-sha256:<len>:<hex>)。"""
    os.environ.setdefault("GATE_NAME_ALIAS_KEY", "selftest-key")
    import shutil
    import tempfile
    FAKE = ["zzq", "zzw", "zze", "zzr", "zzt", "zzy", "zzu", "zzi", "zzo"]
    AL = FAKE[0]
    PLAIN_CJK = "测试丙"

    def _h(n):
        nn = _norm(n)
        return "hmac-sha256:%d:%s" % (len(nn), _hash_hex(nn, "hmac-sha256"))

    HASHED = [_h(x) for x in FAKE] + [_h(CANARY_PLAIN)]
    H_CJK = _h(PLAIN_CJK)
    ok = True
    tmp = tempfile.mkdtemp(prefix="nh-selftest-")

    def _pol(aliases):
        return {
            "version": 1,
            "repo": {"provider": "local-git", "slug": "acme-a/widget",
                     "protected_refs": ["refs/heads/main"], "remote_url": None},
            "anchor": {"provider": "event", "ref": "refs/heads/main", "tag_prefix": None,
                       "ledger_path": None, "bootstrap_tag": "v0"},
            "identity": {"default": "deny", "allowed_emails": ["ci-bot@acme.example"],
                         "allowed_email_domains": [], "allowed_bot_idents": [],
                         "allowed_sha_exceptions": [], "signed_commits": "off", "allowed_signing_keys": []},
            "scope": {"auto_discover": True, "include": ["**/*.py"], "exclude": [], "name_aliases": aliases},
            "ratchet": {"source": "anchor"},
            "verdicts": {"unverified_exit_code": 2},
        }

    def _mk(name, files, pol=True, aliases=None):
        d = os.path.join(tmp, name)
        os.makedirs(d)
        subprocess.run(["git", "init", "-q", "-b", "main", d], check=True)
        if pol:
            with open(os.path.join(d, "release-gate.policy.yaml"), "wb") as fh:
                fh.write(json.dumps(_pol(HASHED if aliases is None else aliases), ensure_ascii=True).encode("utf-8"))
        for rel, data in files.items():
            p = os.path.join(d, rel)
            os.makedirs(os.path.dirname(p) or d, exist_ok=True)
            with open(p, "wb") as fh:
                fh.write(data)
        subprocess.run(["git", "-C", d, "add", "-A"], check=True)
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com",
                        "-C", d, "commit", "-q", "-m", "seed"], check=True)
        return d

    def _chk(name, cond, detail=None):
        nonlocal ok
        print(("PASS " if cond else "FAIL ") + name + ("" if detail is None else " " + str(detail)))
        ok = ok and cond

    try:
        d1 = _mk("clean", {"a.txt": b"hello\n"})
        rc1, _ = _scan(d1)
        _chk("selftest clean + hashed policy → rc=0", rc1 == 0, rc1)
        d2 = _mk("hit", {"b.txt": (AL + "\n").encode("utf-8")})
        rc2, l2 = _scan(d2)
        _chk("selftest 哈希别名 utf8 命中 → rc=1", rc2 == 1 and any(x.startswith("HIT b.txt") for x in l2), rc2)
        d3 = _mk("u16bom", {"c.txt": ("x " + PLAIN_CJK + "\n").encode("utf-16")}, aliases=HASHED + [H_CJK])
        rc3, l3 = _scan(d3)
        _chk("selftest utf-16(BOM) 哈希别名命中 → rc=1", rc3 == 1 and any("c.txt" in x for x in l3), rc3)
        d4 = _mk("latin1", {"d.txt": b"caf\xe9 " + (PLAIN_CJK + "\n").encode("utf-8")}, aliases=HASHED + [H_CJK])
        rc4, l4 = _scan(d4)
        _chk("selftest 非UTF-8(混latin-1) 哈希别名命中 → rc=1", rc4 == 1 and any("d.txt" in x for x in l4), rc4)
        d5 = _mk("u16be", {"e.txt": ("z " + PLAIN_CJK + "\n").encode("utf-16-be")}, aliases=HASHED + [H_CJK])
        rc5, l5 = _scan(d5)
        _chk("selftest UTF-16BE 无 BOM 哈希别名命中 → rc=1", rc5 == 1 and any("e.txt" in x for x in l5), rc5)
        d5b = _mk("u16be_pure", {"l.txt": PLAIN_CJK.encode("utf-16-be")}, aliases=HASHED + [H_CJK])
        rc5b, l5b = _scan(d5b)
        _chk("selftest 纯中文 UTF-16BE 无 BOM/NUL 哈希别名命中 → rc=1", rc5b == 1 and any("l.txt" in x for x in l5b), rc5b)
        rc5c, _ = _scan(_mk("utf8_clean2", {"m.txt": b"normal ascii text\n"}))
        _chk("selftest 正常 UTF-8 不误报 → rc=0", rc5c == 0, rc5c)
        rc6, l6 = _scan(_mk("u32", {"f.txt": ("z " + AL + "\n").encode("utf-32-le")}))
        _chk("selftest UTF-32LE 无 BOM 哈希别名命中 → rc=1", rc6 == 1 and any("f.txt" in x for x in l6), rc6)
        rc7, l7 = _scan(_mk("zw", {"g.txt": ("测\u200b试丙\n").encode("utf-8")}, aliases=HASHED + [H_CJK]))
        _chk("selftest 零宽混淆 哈希别名命中 → rc=1", rc7 == 1 and any("g.txt" in x for x in l7), rc7)
        fw = chr(0xFF5A) + chr(0xFF5A) + chr(0xFF51)     # 全角 zzq（NFKC → zzq）
        rc8, l8 = _scan(_mk("nfkc", {"h.txt": (fw + "\n").encode("utf-8")}))
        _chk("selftest 全角 NFKC 混淆 哈希别名命中 → rc=1", rc8 == 1 and any("h.txt" in x for x in l8), rc8)
        d9 = _mk("headonly", {"i.txt": (AL + "\n").encode("utf-8")})
        with open(os.path.join(d9, "i.txt"), "wb") as fh:
            fh.write(b"clean now\n")
        rc9, l9 = _scan(d9)
        _chk("selftest 工作树改干净仍扫 HEAD → rc=1", rc9 == 1 and any(x.startswith("HIT i.txt") for x in l9), rc9)
        d10 = _mk("deleted", {"j.txt": (AL + "\n").encode("utf-8")})
        os.remove(os.path.join(d10, "j.txt"))
        rc10, l10 = _scan(d10)
        _chk("selftest 工作树删除仍扫 HEAD → rc=1", rc10 == 1 and any(x.startswith("HIT j.txt") for x in l10), rc10)
        d11 = os.path.join(tmp, "empty")
        os.makedirs(d11)
        subprocess.run(["git", "init", "-q", "-b", "main", d11], check=True)
        rc11, _ = _scan(d11)
        _chk("selftest 空集（无 commit）→ rc=2", rc11 == 2, rc11)
        rc12, _ = _scan(_mk("nopolicy", {"k.txt": b"hello\n"}, pol=False))
        _chk("selftest 无 policy → rc=2", rc12 == 2, rc12)
        rc13, _ = _scan(_mk("emptyaliases", {"l.txt": b"hello\n"}, aliases=[]))
        _chk("selftest 空 name_aliases policy → rc=2", rc13 == 2, rc13)
        rc14, l14 = _scan(_mk("plain_alias", {"n.txt": (AL + "\n").encode("utf-8")}, aliases=FAKE))
        _chk("selftest plain 明文别名仍命中 → rc=1", rc14 == 1 and any(x.startswith("HIT n.txt") for x in l14), rc14)
        # 迭代19-B5 F18-03：按 basename 豁免 → 任意目录同名文件可藏别名；改为精确路径后负例必须命中。
        d15 = _mk("decoy_basename", {
            "docs/release-gate.policy.yaml": (AL + "\n").encode("utf-8"),
            "deep/policy_overlay.json": (AL + "\n").encode("utf-8"),
            "deep/deployment_literals.json": (AL + "\n").encode("utf-8"),
            "policy_overlay.json": (AL + "\n").encode("utf-8"),
        }, aliases=FAKE)
        rc15, l15 = _scan(d15)
        _chk("selftest F18-03 同名非策略文件不再豁免（负例命中）→ rc=1",
             rc15 == 1 and any(x.startswith("HIT docs/release-gate.policy.yaml") for x in l15)
             and any(x.startswith("HIT deep/policy_overlay.json") for x in l15)
             and any(x.startswith("HIT deep/deployment_literals.json") for x in l15)
             and any(x.startswith("HIT policy_overlay.json") for x in l15), (rc15, l15))
        d16 = _mk("legit_exempt", {
            "profile/example/policy_overlay.json": json.dumps({"name_aliases": FAKE}).encode("utf-8"),
            "profile/example/deployment_literals.json": (AL + "\n").encode("utf-8"),
            "gate-policy.json": json.dumps({"version": 1, "scope": {"name_aliases": FAKE}}).encode("utf-8"),
        }, aliases=FAKE)
        rc16, l16 = _scan(d16)
        _chk("selftest F18-03 根 policy 与 profile/<name>/ 定义文件仍豁免 → rc=0", rc16 == 0, (rc16, l16))
        got, _e = _aliases_from_policy(d1)
        _chk("selftest policy 别名 10 项全为 hmac-sha256:<len>:<hex> 且含 canary",
             bool(got) and len(got) == 10 and all(_HASH_RE.match(x) for x in got)
             and all(x not in " ".join(got) for x in FAKE), got[:1])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("SELFTEST name-hygiene " + ("ALL PASS" if ok else "FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    if "--selftest" in sys.argv[1:]:
        sys.exit(selftest())
    sys.exit(main())
