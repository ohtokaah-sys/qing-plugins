"""approval.py — A11 控制面变更审批判定（P1；stdlib urllib；注入式 HTTP；fail-closed）。

放行规则（control_diff=true 的 PR；否则整体 UNVERIFIED(control-change-unapproved)）：
  1) 控制面 PR 不得夹带产品代码：diff(base...head) 任一路径不在 CONTROL 范围 → control-plane-mixed-change。
  2) author-is-owner：仅记录（source=author-is-owner / not_independent=true / approved=false，
     state=NEEDS_APPROVAL），永不放行（T4d-fix2 P1-5 主控裁决）。
  三态（T4d-fix4b P1-5）：APPROVED_CONTROL_CHANGE（state 字段）/ NEEDS_APPROVAL / UNVERIFIED。
     approved 在 shadow 期整体 rc 仍为 2（不改判词口径）；required 语义 T8 再定。
  3) platform-review：GET /repos/{owner}/{repo}/pulls/{n}/reviews（分页，只读 token）里存在
     state==APPROVED 且 user.login ∈ owners 且 commit_id == head_sha 的 review（新推后旧 review 失效）；
     403/429/超时/非 JSON/分页异常 → fail-closed UNVERIFIED。
  self-asserted（事件里自称 approved/waiver）永不作为放行依据。
P2 signed-ledger / 签名链未实现（不宣称已有）。
"""
import json
import subprocess
import urllib.request

API_BASE = "https://api.github.com"
PAGE_SIZE = 100
# T4d-fix4b P1-5：控制面清单单一来源 = context（CONTROL_EXTRA + CONTROL_DIRS + 根目录 *.py）
from . import context as context_mod  # noqa: E402  # reason: 与 context 共享控制面清单

CONTROL_EXACT = tuple(sorted(set(context_mod.CONTROL_EXTRA) | {"gate-policy.json"}))
CONTROL_PREFIXES = tuple(d.rstrip("/") + "/" for d in context_mod.CONTROL_DIRS)
STATE_APPROVED = "APPROVED_CONTROL_CHANGE"
STATE_NEEDS = "NEEDS_APPROVAL"
STATE_UNVERIFIED = "UNVERIFIED"


class ApprovalUnavailable(Exception):
    """审批 API 不可用/异常（调用方必须 UNVERIFIED，不得放行）。"""


def is_control_path(path):
    return context_mod.is_control_path(path)


def changed_files(repo, base, head):
    """git diff --name-only --no-renames -z <merge-base>...<head> → list；失败 → None（fail-closed）。
    T4d P1-5/MU-16：--no-renames 防「rename 把产品代码挪进控制路径」；-z 防引号/换行路径解析歧义。"""
    mb = subprocess.run(["git", "-C", repo, "merge-base", base, head], capture_output=True, text=True, timeout=60)
    if mb.returncode != 0 or not mb.stdout.strip():
        return None
    r = subprocess.run(["git", "-C", repo, "diff", "--name-only", "--no-renames", "-z",
                        "%s...%s" % (mb.stdout.strip(), head)], capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        return None
    return [x.strip() for x in r.stdout.split("\0") if x.strip()]


def owners_from_policy(raw):
    g = (raw or {}).get("governance") or {}
    o = g.get("owners")
    if not isinstance(o, list):
        return []
    return [x.strip() for x in o if isinstance(x, str) and x.strip()]


def _default_transport(url, hdr, timeout):
    req = urllib.request.Request(url, headers=hdr, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310  # reason: 仅 https api.github.com（API_BASE 固定）
            return resp.status, resp.read()
    except Exception as e:  # noqa: BLE001  # reason: 任何网络/HTTP 异常统一转 ApprovalUnavailable（fail-closed）
        raise ApprovalUnavailable("http-error: %r (code=%r)" % (e, getattr(e, "code", None)))


def _request_headers(token):
    h = {"Accept": "application/vnd.github+json"}
    if token:
        h["Authorization"] = "Bearer " + token
    return h


def _fetch_page(transport, url, hdr, timeout):
    """单页 HTTP 取数 + 校验（任何异常 → ApprovalUnavailable）。"""
    try:
        status, body = transport(url, hdr, timeout)
    except ApprovalUnavailable:
        raise
    except Exception as e:  # noqa: BLE001  # reason: transport 异常（超时/连接）→ fail-closed
        raise ApprovalUnavailable("transport-error: %r" % (e,))
    if status in (403, 429) or status < 200 or status >= 300:
        raise ApprovalUnavailable("http-status %r" % (status,))
    try:
        data = json.loads(body.decode("utf-8") if isinstance(body, (bytes, bytearray)) else body)
    except Exception as e:  # noqa: BLE001  # reason: 响应非 JSON → fail-closed
        raise ApprovalUnavailable("bad-json: %r" % (e,))
    if not isinstance(data, list):
        raise ApprovalUnavailable("unexpected-response-shape: %s" % type(data).__name__)
    return data


def fetch_reviews(repo_slug, number, token, *, transport=None, api_base=API_BASE, timeout=15, max_pages=8):
    """分页读 PR reviews；任何异常 → ApprovalUnavailable。"""
    transport = transport or _default_transport
    if not isinstance(repo_slug, str) or "/" not in repo_slug:
        raise ApprovalUnavailable("bad repo slug: %r" % (repo_slug,))
    if not isinstance(number, int) or number <= 0:
        raise ApprovalUnavailable("bad pr number: %r" % (number,))
    hdr = _request_headers(token)
    out = []
    for page in range(1, max_pages + 1):
        url = "%s/repos/%s/pulls/%d/reviews?per_page=%d&page=%d" % (api_base, repo_slug, number, PAGE_SIZE, page)
        data = _fetch_page(transport, url, hdr, timeout)
        out.extend(data)
        if len(data) < PAGE_SIZE:
            return out
    raise ApprovalUnavailable("pagination-truncated: >%d pages" % (max_pages,))


def _review_sort_key(r):
    sub = r.get("submitted_at") if isinstance(r, dict) else None
    rid = r.get("id") if isinstance(r, dict) else None
    return (str(sub or ""), int(rid) if isinstance(rid, int) else -1)


def _latest_reviews(reviews):
    """T4d-fix4b P2-3：按 (submitted_at, id) 显式排序，不依赖 API 返回顺序。"""
    latest = {}
    ordered = sorted((r for r in (reviews or []) if isinstance(r, dict)), key=_review_sort_key)
    for r in ordered:
        if not isinstance(r, dict):
            continue
        login = (r.get("user") or {}).get("login")
        if not isinstance(login, str) or not login:
            continue
        latest[login] = {"state": r.get("state"), "commit_id": r.get("commit_id")}
    return latest


def _owner_approval_at_head(reviews, owners, head_sha, author=None):
    """任一 owner 的最新状态必须为 APPROVED 且 commit_id==head；任何 owner 最新 CHANGES_REQUESTED → 不批准。
    T4d-fix5 P2-4：PR 作者自己的 review 不计（author==reviewer 永不放行）。"""
    latest = _latest_reviews(reviews)
    if author:
        latest = {k: v for k, v in latest.items() if k != author}
    for login, st in latest.items():
        if login in owners and st.get("state") == "CHANGES_REQUESTED":
            return None
    for login, st in latest.items():
        if login in owners and st.get("state") == "APPROVED" and st.get("commit_id") == head_sha:
            return login
    return None


def _pr_field(event, key):
    return ((event or {}).get("pull_request") or {}).get(key)


def _owner_login(event):
    return (_pr_field(event, "user") or {}).get("login")


def _unapproved(res, reason):
    res["reasons"].append(reason)
    res["state"] = STATE_UNVERIFIED
    return res


def _approve(res, source, not_independent, reason):
    res.update({"status": "approved", "source": source, "not_independent": not_independent,
                "reasons": [reason], "state": STATE_APPROVED})
    return res


def _decide_reviews(res, policy_raw, event, head_sha, tok, transport, api_base, timeout, max_pages):
    number = _pr_field(event, "number")
    if not (isinstance(number, int) and number > 0):
        return _unapproved(res, "no-pr-number")
    if not tok:
        return _unapproved(res, "no-api-token (fail-closed)")
    slug = ((policy_raw or {}).get("repo") or {}).get("slug")
    try:
        reviews = fetch_reviews(slug, number, tok, transport=transport, api_base=api_base,
                                timeout=timeout, max_pages=max_pages)
    except ApprovalUnavailable as e:  # noqa: BLE001  # reason: API 不可用/异常必须 fail-closed（不放行）
        return _unapproved(res, "approval-api-unavailable: %s" % (str(e)[:120],))
    who = _owner_approval_at_head(reviews, owners_from_policy(policy_raw), head_sha, author=_owner_login(event))
    if who:
        return _approve(res, "platform-review", False, "approved by owner %s at head %s" % (who, head_sha[:12]))
    return _unapproved(res, "no-owner-approval-at-head")


NEUTRAL_ROOT_DOCS = ("README.md", "README.en.md", "CHANGELOG.md", "KNOWN_LIMITS.md",
                     "KNOWN_LIMITS.en.md", "ADOPTION_GUIDE.md", "LICENSE")


def is_neutral_doc(path):
    """T12-3 C：文档为 neutral（docs/*.md、根目录公开文档白名单），不得把 control-plane 变更判成 mixed。

    白名单只放文档（不放 tools/tests/policy/配置）；根目录未知 .md 仍按 non-neutral 判 mixed（显式枚举）。
    """
    return ((path.startswith("docs/") and path.endswith(".md"))
            or path in NEUTRAL_ROOT_DOCS)


def decide_control_change(repo, base_sha, head_sha, event, policy_raw, token=None, *, transport=None,
                          api_base=API_BASE, timeout=15, max_pages=8):
    """→ {"status": "approved"|"unverified", "source": str|None, "not_independent": bool,
          "mixed_change": bool, "reasons": [...], "changed_files": int}"""
    res = {"status": "unverified", "source": None, "not_independent": False, "mixed_change": False,
           "reasons": [], "changed_files": 0}
    files = changed_files(repo, base_sha, head_sha)
    if files is None:
        return _unapproved(res, "changed-files-unavailable")
    res["changed_files"] = len(files)
    mixed = [f for f in files if not is_control_path(f) and not is_neutral_doc(f)]
    if mixed:
        res["mixed_change"] = True
        return _unapproved(res, "control-plane-mixed-change: %s" % ",".join(mixed[:5]))
    owners = owners_from_policy(policy_raw)
    if not owners:
        return _unapproved(res, "no-governance-owners")
    rv = _decide_reviews(res, policy_raw, event, head_sha, token, transport, api_base, timeout, max_pages)
    if rv.get("status") == "approved":
        return rv
    login = _owner_login(event)
    if isinstance(login, str) and login in owners:
        # T4d P1-5（主控裁决）：author-is-owner 不再作为可放行 approval —— 只记录来源，不放行
        rv.update({"status": "unverified", "source": "author-is-owner", "not_independent": True,
                   "state": STATE_NEEDS,
                   "reasons": ["author-is-owner is NOT an independent approval (recorded only; need owner review)"]})
        return rv
    return rv
