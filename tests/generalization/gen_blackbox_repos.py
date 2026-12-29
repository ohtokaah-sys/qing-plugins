"""gen_blackbox_repos.py — T7c2：生成 6 个新格式合成仓（gate-policy.json + profile/qing/policy_overlay.json + git 历史）。

用法：python3 -B tests/generalization/gen_blackbox_repos.py --out DIR [--seed N]
每仓：provider ∈ {github, local}；scope include **/*.py + **/*.sh；exclude tests/**（reason/owner/expiry）；
identity 允许域 <name>.example；作者 dev@<name>.example；clean（无违规）→ blackbox rc0。
"""
import argparse
import json
import os
import random
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))


def _template_policy():
    return json.load(open(os.path.join(REPO, "gate-policy.json"), encoding="utf-8"))


def _git(root, *args):
    return subprocess.run(["git", "-C", root] + list(args), capture_output=True, text=True, check=True)


def make_repo(out_dir, name, seed, provider="github", env_read=None):
    root = os.path.join(out_dir, name)
    if os.path.isdir(root):
        shutil.rmtree(root)
    os.makedirs(os.path.join(root, "profile", "qing"))
    os.makedirs(os.path.join(root, "src"))
    pol = _template_policy()
    pol["repo"] = {"provider": provider, "slug": "synth/%s" % name, "protected_refs": ["refs/heads/main"],
                   "remote_url": None}
    env = {"env_policy": [], "allow_dynamic": {"reason": "synthetic fixture: no dynamic sources", "validation": "fixture only", "files": []},
           "allow_passwd_files": [], "expanduser_policy": []}
    if env_read:
        env["env_policy"] = [{"name": env_read, "reason": "synthetic declared env read", "validation": "read-only string, compared only"}]
    else:
        env["allow_no_env_reads"] = {"reason": "synthetic clean repo has no env reads", "owner": "tester", "expiry": "2027-06-30"}
    pol["env"] = env
    json.dump(pol, open(os.path.join(root, "gate-policy.json"), "w"), ensure_ascii=False, indent=1)
    ov = {"profile": "qing",
          "identity": {"allowed_emails": [], "allowed_email_domains": ["%s.example" % name],
                       "allowed_bot_idents": [], "allowed_sha_exceptions": []},
          "scope": {"include": ["**/*.py", "**/*.sh"],
                    "exclude": [{"glob": "tests/**", "reason": "synthetic: tests excluded from scope",
                                 "owner": "tester", "expiry": "2027-06-30"}],
                    "name_aliases": ["ZZ_ALIAS"]}}
    json.dump(ov, open(os.path.join(root, "profile", "qing", "policy_overlay.json"), "w"), ensure_ascii=False, indent=1)
    body = 'import os\n\n\ndef run():\n    v = os.environ.get("%s", "")\n    return v\n' % env_read if env_read else "def run():\n    return 1\n"
    open(os.path.join(root, "src", "app.py"), "w").write(body)
    open(os.path.join(root, "src", "util.sh"), "w").write('#!/bin/sh\nset -eu\necho "ok"\n')
    _git(root, "init", "-q", "-b", "main")
    _git(root, "add", "-A", "-f", ".")
    _git(root, "-c", "user.name=dev", "-c", "user.email=dev@%s.example" % name, "commit", "-qm", "clean init")
    return root


def generate(out, seed=1):
    rnd = random.Random(seed)
    os.makedirs(out, exist_ok=True)
    names = ["alpha-%d" % rnd.randint(1000, 9999) for _ in range(6)]
    repos = []
    for i, nm in enumerate(names):
        prov = "github" if i % 2 == 0 else "local"
        env_read = ("SYNTH_DECLARED_%d" % i) if i in (1, 4) else None
        repos.append(make_repo(out, nm, seed, prov, env_read))
    return repos


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--seed", type=int, default=1)
    a = ap.parse_args(argv)
    repos = generate(a.out, a.seed)
    print("SUMMARY blackbox-repos count=%d out=%s -> rc=0" % (len(repos), a.out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
