> Translation of the first screen only. Chinese source: `README.md` (authoritative).

> **Public edition notice** — This is a desensitized public edition. Some capabilities and results cannot be reproduced or verified here; desensitization may cause information loss. Endpoints, keys and model identifiers are placeholders.

# qing-plugins — gateway-layer mechanical gate plugins (desensitized public edition)

A set of **gateway-layer (hook layer) mechanical gate plugins**: the rules are not in the prompt, they are in the hook — the model cannot read them and cannot change them. Each plugin corresponds to one rule that has already caused an incident, and enforces it with code rather than with reminders.

## Run it in 5 minutes

```bash
git clone https://github.com/ohtokaah-sys/qing-plugins && cd qing-plugins
bash quickstart/check.sh
# expected final line: 结论：PASS … (six minimal cases each print expected vs. real result; exit 0 only if all of them agree)
python3 tools/ci_entry.py        # authoritative gate (no make needed); final line SUMMARY pass=… skip=… of N checks (N as printed by the command)
```

Three artifacts, one clone:

- `quickstart/`: the minimal case set; `bash quickstart/check.sh` runs it in one command, and going green requires three independent results to agree (see "Quick start").
- `python3 tools/ci_entry.py --json`: machine-readable output of the whole check chain; the count and `rc` are as printed by the command. Machines without make take this path (`docs/PORTABILITY.md` §7).
- `examples/governed-agent-30min/run.sh`: a slice demo, unpack and run, needs only the Python 3.10+ standard library (see the next paragraph).

Both failure paths exit non-zero and name the failing item: a red `quickstart/check.sh` means the gate itself is not working per its enforcement rules; if `ci_entry.py` is red, read the `== [i/n] 步名 ==` sections it prints — the real output of the failing step is right below.
