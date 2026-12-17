#!/usr/bin/env python3
"""上游 catalog 条目的 pin 同步器（把 entry 里的 `sha:` 顶到本地仓当前 HEAD）。

为什么需要：上游 PR 把 `sha:` 钉死在 qing-plugins 的某个提交上。本仓每多一个提交，
这条 pin 就过期一次；过期后只能再提一个 bump PR——对上游是纯骚扰。手工改这一行
既容易改错（把 A 仓的 SHA 写进 B 仓的条目），又容易顺手 reformat 整个 YAML。

设计约束（三句话）：
  1) 只改 `sha:` 那一行，其余字节一个不动（按行切、只替换该行的值，不做 YAML 往返序列化）；
  2) 双向身份校验：entry 里写的 `repo:`、命令行 `--repo-url`、本地仓 `origin` 三者归一化后
     必须同一个仓，否则拒绝——防止「A 仓 SHA 写进 B 条」这类静默污染；
  3) 幂等：`sha` 已等于 HEAD 就什么都不做（不写文件、mtime 不变），退出 0。

用法：
    python3 tools/bump_catalog.py --entry <catalog.yaml> [--repo <本地仓>] [--repo-url <url>]
                                 [--validator <上游校验器>] [--json]

退出码：0 = 已同步或本就同步；2 = 前置校验拒绝（未写文件）；3 = 校验器失败（已回滚）。
`--json` 输出：{repo, head, old_sha, new_sha, changed, validator_rc, error}。
"""

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

SHA_HEX = re.compile(r"[0-9a-f]{40}\Z")
# 只认顶格（列 0）的 `sha:`，值不含注释与空白；带引号时保留引号。
SHA_LINE = re.compile(r"^(sha:[ \t]*)(\S+)([ \t]*)(\r?\n)?\Z")
REPO_LINE = re.compile(r"^repo:[ \t]*(\S+)[ \t]*(\r?\n)?\Z")
RC_REFUSED = 2
RC_VALIDATOR = 3


def norm_repo_url(url):
    """把 https / ssh / scp 三种写法归一成 `host/org/repo`，用于同仓判定。

    只做可比性归一（大小写、`.git` 后缀、协议前缀、`git@`、端口），不试图猜重定向。
    """
    u = (url or "").strip().strip("'\"")
    if not u:
        return ""
    u = u[:-4] if u.endswith(".git") else u
    m = re.match(r"^(?:ssh|git|https?|git\+https?|git\+ssh)://([^/]+)/(.+)$", u)
    if m:
        host, path = m.group(1), m.group(2)
        host = host.split("@")[-1].split(":")[0]
    else:
        m = re.match(r"^(?:[^@/]+@)?([^:/]+):(.+)$", u)
        if not m:
            return u.lower().rstrip("/")
        host, path = m.group(1), m.group(2)
    return (host.lower().rstrip("/") + "/" + path.strip("/").lower()).rstrip("/")


def git(repo, *argv):
    """在 repo 里跑一条 git 命令，返回 (rc, stdout.strip(), stderr.strip())。"""
    proc = subprocess.run(
        ["git", "-C", str(repo)] + list(argv),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
    )
    return proc.returncode, proc.stdout.strip(), proc.stderr.strip()


def resolve_repo(given):
    """--repo 缺省 = 当前仓根：先看 cwd 是否在 git 仓里，退一步用脚本所在仓。"""
    if given:
        return Path(given).expanduser().resolve()
    rc, out, _ = git(Path.cwd(), "rev-parse", "--show-toplevel")
    if rc == 0 and out:
        return Path(out)
    return Path(__file__).resolve().parent.parent


def read_head(repo):
    rc, out, err = git(repo, "rev-parse", "HEAD")
    if rc != 0 or not SHA_HEX.match(out):
        raise ValueError("仓库不是 git work tree 或 HEAD 不是 40 位 hex：%s" % (err or out))
    return out


def read_origin(repo):
    rc, out, err = git(repo, "remote", "get-url", "origin")
    if rc != 0 or not out:
        raise ValueError("仓库没有 origin 远端：%s" % (err or out))
    return out


def read_text(path):
    data = path.read_bytes()
    return data.decode("utf-8"), data


def entry_repo(text):
    """取 entry 里顶格的 `repo:` 值（没有则返回 ""）。"""
    for line in text.splitlines():
        m = REPO_LINE.match(line)
        if m:
            return m.group(1).strip().strip("'\"")
    return ""


def split_entry(text):
    """定位 sha 行，返回 (lines, index, 正则命中, 引号, 旧值)。要求恰好一行、值不带注释。"""
    lines = text.splitlines(keepends=True)
    hits = [(i, m) for i, ln in enumerate(lines) for m in [SHA_LINE.match(ln)] if m]
    if not hits:
        raise ValueError("entry 里找不到顶格的 `sha:` 行（或该行带注释/空白，无法安全改写）")
    if len(hits) > 1:
        raise ValueError("entry 里有多行 `sha:`（下标 %s），拒绝猜测改哪一行" % [i for i, _ in hits])
    idx, m = hits[0]
    raw = m.group(2)
    quote = raw[0] if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "\"'" else ""
    return lines, idx, m, quote, (raw[1:-1] if quote else raw)


def rewrite(text, new_sha):
    """只替换 sha 行的值，其余行（含行尾换行风格）原样拼回。"""
    lines, idx, m, quote, _ = split_entry(text)
    lines[idx] = m.group(1) + quote + new_sha + quote + m.group(3) + (m.group(4) or "")
    return "".join(lines)


def run_validator(validator, entry):
    """跑上游校验器；`.py` 一律用当前解释器（不依赖可执行位的 shebang 自举）。"""
    vp = Path(validator).expanduser().resolve()
    if not vp.exists():
        return 127, "validator 不存在：%s" % vp
    cmd = [sys.executable, str(vp), str(entry)] if vp.suffix == ".py" else [str(vp), str(entry)]
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
    return proc.returncode, proc.stdout.strip()


def write_atomic(path, text, original_bytes):
    """先写同目录临时文件再 os.replace，保留原权限位；失败不留半截文件。"""
    tmp = path.with_name(path.name + ".bump-tmp")
    tmp.write_bytes(text.encode("utf-8"))
    try:
        os.chmod(tmp, path.stat().st_mode & 0o7777)
        os.replace(tmp, path)
    except OSError:
        if tmp.exists():
            tmp.unlink()
        path.write_bytes(original_bytes)
        raise


def emit(payload, as_json, human):
    if as_json:
        print(json.dumps(payload, ensure_ascii=False, sort_keys=True))
    else:
        print(human)
    return payload


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="把上游 catalog 条目里的 sha: 顶到本地仓当前 HEAD（只改这一行，其余字节不动）",
        epilog="退出码：0=已同步/本就同步；2=前置校验拒绝；3=校验器失败（已回滚）。",
    )
    ap.add_argument("--repo", help="本地仓路径（缺省=当前仓根）")
    ap.add_argument("--entry", required=True, help="catalog YAML 条目路径（会被就地改写）")
    ap.add_argument("--repo-url", help="上游 catalog 里写的 repo url（缺省取 entry 的 repo: 字段）")
    ap.add_argument("--validator", help="上游校验器路径（缺省不跑）；非 0 则回滚并 RC≠0")
    ap.add_argument("--json", action="store_true", help="stdout 只输出一行 JSON")
    args = ap.parse_args(argv)

    repo = resolve_repo(args.repo)
    entry = Path(args.entry).expanduser().resolve()
    payload = {
        "repo": str(repo),
        "head": None,
        "old_sha": None,
        "new_sha": None,
        "changed": False,
        "validator_rc": None,
        "error": None,
    }

    try:
        if not entry.is_file():
            raise ValueError("entry 不存在：%s" % entry)
        head = read_head(repo)
        payload["head"] = head
        text, original = read_text(entry)
        _, _, _, _, old_sha = split_entry(text)
        payload["old_sha"] = old_sha
        declared = args.repo_url or entry_repo(text)
        if not declared:
            raise ValueError("既没给 --repo-url，entry 里也没有 `repo:` 字段，无法确认写的是哪个仓")
        own = entry_repo(text)
        want, have = norm_repo_url(declared), norm_repo_url(read_origin(repo))
        if own and norm_repo_url(own) != want:
            raise ValueError("--repo-url(%s) 与 entry 的 repo:(%s) 不是同一个仓" % (want, norm_repo_url(own)))
        if want != have:
            raise ValueError("声明仓(%s) 与本地 origin(%s) 不一致，拒绝把别处的 SHA 写进本条目" % (want, have))
        payload["new_sha"] = head
    except ValueError as exc:
        payload["error"] = str(exc)
        print("REFUSED: " + str(exc), file=sys.stderr)
        emit(payload, args.json, "refused: " + str(exc))
        return RC_REFUSED

    if old_sha == head:
        emit(payload, args.json, "unchanged: sha=%s 已是 HEAD，未写文件" % head)
        return 0

    write_atomic(entry, rewrite(text, head), original)
    payload["changed"] = True
    if args.validator:
        rc, output = run_validator(args.validator, entry)
        payload["validator_rc"] = rc
        if rc != 0:
            entry.write_bytes(original)
            payload["changed"] = False
            payload["new_sha"] = old_sha
            payload["error"] = "validator rc=%d, rolled back" % rc
            print("ROLLBACK: 校验器 RC=%d，已回滚 entry 到原字节：%s" % (rc, output[:500]), file=sys.stderr)
            emit(payload, args.json, "rollback: validator rc=%d" % rc)
            return RC_VALIDATOR
        if not args.json:
            print("validator ok(rc=0): " + ((output.splitlines() or [""])[-1]))

    emit(payload, args.json, "bumped: %s -> %s (%s)" % (old_sha, head, entry))
    return 0


if __name__ == "__main__":
    sys.exit(main())
