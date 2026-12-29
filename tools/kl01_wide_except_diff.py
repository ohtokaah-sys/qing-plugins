#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""KL-01 可执行反证：「不采纳外部更严 wide_except=0 口径」是可复核的取舍，不是一句话。

背景（KNOWN_LIMITS.md KL-01）：外部口径要求 `packages/` 下宽 `except` 数为 **0**；本仓权威口径是
「宽 `except` 必须带 `# reason:`」且存量已清零。两者只差一条：外部口径会把**协议明文要求的
fail-closed 兜底**判红，而删掉这些兜底直接违反 docs/ARCH-guard-protocol.md §4.5（任何包抛异常 ⇒
block，rule_id=ADAPTER-ERROR）。

本脚本机械给出两套口径的计数与差异来源（不是文字论证）：
  - 权威口径：未注明 reason 的宽 except 数 —— 必须 0；
  - 外部口径：全部宽 except 数 —— 必然 > 0，> 0 即外部口径下判红；
  - X 类：reason 里写明是「协议要求的 fail-closed 兜底」的站点，逐条给 `文件:行` + 原文；
  - 协议锚点：spec 里必须仍有 §4.5 的 fail-closed 明文，且两个适配器文件都真的返回 ADAPTER-ERROR。

退出码：0 = 反证成立且可复核；2 = 反证失效/口径被改动（此时 KL-01 必须重新评估，不许沿用旧结论）。
退化输入（任一都必须非 0，见 --selftest）：
  ① 扫不到任何 .py（空集合）② 一条宽 except 都没有（外部口径无差异可证）
  ③ 只有注明了 reason 的普通兜底、没有 X 类（反证消失）④ 只出现一个适配器（只跑一半）
  ⑤ 权威口径出现未注明 reason 的宽 except（本仓自己先红了）

用法：
  python3 tools/kl01_wide_except_diff.py            # 扫本仓
  python3 tools/kl01_wide_except_diff.py --root DIR # 扫别处（DIR/packages 存在）
  python3 tools/kl01_wide_except_diff.py --selftest # 跑 6 类退化/变异夹具并断言退出码
"""
import argparse
import os
import re
import sys
import tempfile

# 与 tools/check_except_reason.py 完全相同的宽 except 定义（口径同源，不另立一套）
WIDE = re.compile(r"^\s*except(\s+Exception|\s+BaseException|\s*)\s*(as\s+\w+)?\s*:")
X_MARKERS = ("fail-closed", "fail closed")
ADAPTER_MARKERS = ("适配器", "ADAPTER-ERROR")
ADAPTERS = (
    "packages/destructive-gate/guard_protocol.py",
    "packages/l0-safety-guard/guard_protocol.py",
)
SPEC = "docs/ARCH-guard-protocol.md"


def scan(root):
    pkgs = os.path.join(root, "packages")
    files, sites = 0, []
    for dirpath, dirnames, filenames in os.walk(pkgs):
        dirnames[:] = [d for d in dirnames if d != "__pycache__"]
        for fn in sorted(filenames):
            if not fn.endswith(".py"):
                continue
            files += 1
            p = os.path.join(dirpath, fn)
            rel = os.path.relpath(p, root)
            try:
                lines = open(p, encoding="utf-8", errors="replace").read().splitlines()
            except OSError:
                continue
            for i, line in enumerate(lines):
                if not WIDE.match(line):
                    continue
                nxt = lines[i + 1].strip() if i + 1 < len(lines) else ""
                reason = line if "reason:" in line else (nxt if nxt.startswith("# reason:") else "")
                sites.append({"file": rel, "line": i + 1, "code": line.strip(), "reason": reason})
    return files, sites


def _adapter_problem(root):
    """两个适配器文件是否都落了 ADAPTER-ERROR；不全就返回问题句（全 → None）。"""
    adapter_hits = set()
    for rel in ADAPTERS:
        p = os.path.join(root, rel)
        if not os.path.exists(p):
            continue
        body = open(p, encoding="utf-8", errors="replace").read()
        if "ADAPTER-ERROR" in body:
            adapter_hits.add(rel)
    if adapter_hits == set(ADAPTERS):
        return None
    return ("适配器 ADAPTER-ERROR 落地不全：%s（只跑一半不得算绿）"
            % ("、".join(sorted(adapter_hits)) or "一个都没有"))


def _spec_anchor(root):
    """协议里第一条同时含 fail-closed 与 ADAPTER-ERROR 的行号（None=锚点缺失）。"""
    spec_path = os.path.join(root, SPEC)
    if not os.path.exists(spec_path):
        return None
    with open(spec_path, encoding="utf-8", errors="replace") as fh:
        spec_lines = fh.read().splitlines()
    for i, line in enumerate(spec_lines, 1):
        if "fail-closed" in line and "ADAPTER-ERROR" in line:
            return i
    return None


def analyze(root):
    files, sites = scan(root)
    unannotated = [s for s in sites if not s["reason"]]
    x_class = [s for s in sites if s["reason"] and any(m in s["reason"] for m in X_MARKERS)]
    adapter_x = [s for s in x_class if any(m in s["reason"] for m in ADAPTER_MARKERS)]
    problems = []

    if files == 0:
        problems.append("扫不到任何 .py（空集合）")
    if not sites:
        problems.append("一条宽 except 都没有：两套口径无差异可证，KL-01 反证失效")
    if unannotated:
        problems.append("权威口径红：%d 处宽 except 没有 # reason（本仓自己先不合规）" % len(unannotated))
    if not x_class:
        problems.append("X 类为空：找不到「合法 fail-closed 兜底」，KL-01 的反证对象不存在")
    if len(adapter_x) < 2:
        problems.append("协议 §4.5 强制的适配器 fail-closed 兜底 < 2 处（现 %d）：反证链断了"
                        % len(adapter_x))

    adapter_problem = _adapter_problem(root)
    if adapter_problem:
        problems.append(adapter_problem)

    anchor = _spec_anchor(root)
    if anchor is None:
        problems.append("协议锚点缺失：%s 里找不到同时含 fail-closed 与 ADAPTER-ERROR 的约束行"
                        % SPEC)

    return {
        "root": root,
        "files": files,
        "sites": sites,
        "unannotated": unannotated,
        "x_class": x_class,
        "adapter_x": adapter_x,
        "anchor": anchor,
        "problems": problems,
        "rc": 2 if problems else 0,
    }


def report(r, show_all=False):
    print("== KL-01 反证 · wide except 两套口径 ==")
    print("扫描根：%s（%d 个 .py，宽 except %d 处）" % (r["root"], r["files"], len(r["sites"])))
    print("权威口径（本仓 check_except_reason）：未注明 reason = %d 处 → %s"
          % (len(r["unannotated"]), "绿" if not r["unannotated"] else "红"))
    print("外部口径（wide_except 必须为 0）：判红 %d 处 —— 差异来源 = X 类 %d 处"
          % (len(r["sites"]), len(r["x_class"])))
    if r["x_class"]:
        print("-- X 类「已注明 fail-closed 方向、外部口径下必红」的合法兜底 --")
        for s in r["x_class"]:
            tag = "协议§4.5强制" if any(m in s["reason"] for m in ADAPTER_MARKERS) else "闸内兜底"
            print("  [%s] %s:%d  %s" % (tag, s["file"], s["line"], s["code"]))
            print("      %s" % s["reason"][:160])
        print("  其中协议 §4.5 强制（适配器异常 ⇒ block/ADAPTER-ERROR）= %d 处" % len(r["adapter_x"]))
    if r["anchor"]:
        print("协议锚点：%s:%d（抛异常 ⇒ block / ADAPTER-ERROR / fail-closed）" % (SPEC, r["anchor"]))
    x_keys = {(s["file"], s["line"]) for s in r["x_class"]}
    others = [s for s in r["sites"] if (s["file"], s["line"]) not in x_keys]
    if others:
        shown = others if show_all else others[:20]
        print("-- 其余已注明兜底（%d 处，reason 已说明为什么必须宽捕获；--all 看全部）--" % len(others))
        for s in shown:
            print("  %s:%d  %s" % (s["file"], s["line"], s["reason"][:110]))
        if len(shown) < len(others):
            print("  … 另有 %d 处未展开（--all 展开）" % (len(others) - len(shown)))
    print("")
    if r["problems"]:
        print("KL-01 反证失效 rc=2：")
        for p in r["problems"]:
            print("  ✗ " + p)
    else:
        print("结论 rc=0：外部口径要求 0 处宽 except ⇒ 必须删掉协议 §4.5 明文要求的 fail-closed 适配器 "
              "（%d 处 X 类，见上）；故本仓取「带 reason 的宽 except 允许、无 reason 必红」这一折中。"
              "取舍可复核：跑本脚本即可复现两套口径的计数差异与样例文件:行。" % len(r["x_class"]))
    return r["rc"]


FIXTURES = {
    # 名字: (期望 rc, {相对路径: 内容})
    "empty": (2, {}),
    "no-wide": (2, {"packages/x.py": "try:\n    pass\nexcept ValueError:\n    pass\n"}),
    "annotated-only": (2, {"packages/x.py": "try:\n    pass\nexcept Exception:\n    # reason: 旁路降级，仅记录日志\n    pass\n"}),
    "unannotated": (2, {"packages/x.py": "try:\n    pass\nexcept Exception:\n    pass\n"}),
    "one-adapter": (2, {
        "packages/destructive-gate/guard_protocol.py": "X = 'ADAPTER-ERROR'\ntry:\n    pass\nexcept Exception:\n    # reason: 适配器异常 fail-closed，不许静默放行\n    pass\n",
        "docs/ARCH-guard-protocol.md": "任何包抛异常 ⇒ block（fail-closed），rule_id=`ADAPTER-ERROR`\n",
    }),
    "full": (0, {
        "packages/destructive-gate/guard_protocol.py": "X = 'ADAPTER-ERROR'\ntry:\n    pass\nexcept Exception:\n    # reason: 适配器异常 fail-closed，不许静默放行\n    pass\n",
        "packages/l0-safety-guard/guard_protocol.py": "X = 'ADAPTER-ERROR'\ntry:\n    pass\nexcept Exception:\n    # reason: 适配器异常 fail-closed，不许静默放行\n    pass\n",
        "docs/ARCH-guard-protocol.md": "任何包抛异常 ⇒ block（fail-closed），rule_id=`ADAPTER-ERROR`\n",
    }),
}


def selftest():
    ok = True
    base = tempfile.mkdtemp(prefix="kl01-selftest-")
    for name, (want, files) in FIXTURES.items():
        root = os.path.join(base, name)
        os.makedirs(os.path.join(root, "packages"), exist_ok=True)
        for rel, body in files.items():
            p = os.path.join(root, rel)
            parent = os.path.dirname(p)
            if parent:
                os.makedirs(parent, exist_ok=True)
            with open(p, "w", encoding="utf-8") as fh:
                fh.write(body)
        r = analyze(root)
        got = r["rc"]
        good = got == want
        ok = ok and good
        print("[%s] fixture=%-14s want_rc=%d got_rc=%d %s"
              % ("PASS" if good else "FAIL", name, want, got, "；".join(r["problems"])[:90]))
    print("SELFTEST %s" % ("PASS" if ok else "FAIL"))
    return 0 if ok else 2


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--all", action="store_true", help="展开全部已注明兜底站点（默认只列前 20）")
    a = ap.parse_args(argv)
    if a.selftest:
        return selftest()
    return report(analyze(os.path.abspath(a.root)), show_all=a.all)


if __name__ == "__main__":
    sys.exit(main())
