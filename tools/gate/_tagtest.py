#!/usr/bin/env python3
"""_tagtest.py — T12-4b 夹具辅助：临时 GPG key + 签名 tag（未签名 tag 现按 T12-4 一律拒）。"""
import os
import shutil
import subprocess
import tempfile


class TestSigner:
    def __init__(self, uid="T12 Test <t12@example.invalid>"):
        self.uid = uid
        self.home = tempfile.mkdtemp(prefix="t12-4b-gpg-")
        self.env = dict(os.environ, GNUPGHOME=self.home)
        subprocess.run(["gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", "",
                        "--quick-generate-key", uid, "ed25519", "sign", "0"],
                       env=self.env, capture_output=True, text=True, check=True, timeout=60)
        out = subprocess.run(["gpg", "--list-keys", "--with-colons"], env=self.env,
                             capture_output=True, text=True, check=True, timeout=30).stdout
        fps = [ln.split(":")[9] for ln in out.splitlines() if ln.startswith("fpr:")]
        self.fingerprint = fps[0]
        self.env.update({"GIT_COMMITTER_NAME": "T12 Test", "GIT_COMMITTER_EMAIL": "t12@example.invalid"})

    def sign_tag(self, repo, tag, rev, msg=None):
        subprocess.run(["git", "-C", repo, "-c", "user.name=T12 Test", "-c", "user.email=t12@example.invalid",
                        "-c", "user.signingkey=" + self.fingerprint, "-c", "gpg.program=gpg",
                        "tag", "-s", "-f", tag, rev, "-m", msg or tag],
                       env=self.env, capture_output=True, text=True, check=True, timeout=60)

    def close(self):
        shutil.rmtree(self.home, ignore_errors=True)
