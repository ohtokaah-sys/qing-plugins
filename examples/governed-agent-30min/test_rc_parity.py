#!/usr/bin/env python3
"""rc parity 夹具：文本形态与 JSON 形态的退出码必须同源，事故计数必须对得上。

为什么单独存在：`--json` 曾经自己算一套 rc（run.py:89 / run.py:98 / presenters.py:79
三个计算点），夹具一变异就出现「文本 RC=1、JSON RC=0」的假绿。现在三处收敛到
presenters._rc 一个函数，这个夹具就是钉住它的钉子：

  1. 阴性：正常夹具下 text_rc == json_rc，且 json.incidents.claimed_fail == 文本 SUMMARY 的数；
  2. 反例：把 inc-rm-recursive 的 reverse 改成危险命令后，两边都必须 RC=1；
  3. 阳性：喂进「文本红、JSON 绿」的旧形态，check_parity 必须报问题（红），
     证明这个夹具本身不是纸老虎。

用法：python3 examples/governed-agent-30min/test_rc_parity.py    （0=绿 / 1=红）
"""
from __future__ import annotations

import contextlib
import io
import json
import re
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.append(str(HERE))

import run  # noqa: E402  —— 同目录脚本，先把目录放进 sys.path 再导入

CLAIMED_FAIL_RE = re.compile(r"^SUMMARY incidents .*claimed_fail=(\d+)", re.MULTILINE)


def check_parity(text_rc: int, json_rc: int, text_claimed_fail: int | None,
                 incidents: dict | None) -> list[str]:
    """只做判定，不算数：两边 rc 不一致、或 claimed_fail 对不上，都算问题。"""
    problems = []
    if text_rc != json_rc:
        problems.append("rc 分叉：文本=%s JSON=%s" % (text_rc, json_rc))
    if incidents is None:
        problems.append("JSON 缺 incidents：机读形态没跑事故夹具")
        return problems
    json_claimed_fail = incidents.get("claimed_fail")
    if text_claimed_fail is None:
        problems.append("文本缺 SUMMARY incidents 行，无法对账")
    elif json_claimed_fail != text_claimed_fail:
        problems.append("claimed_fail 对不上：文本=%s JSON=%s"
                        % (text_claimed_fail, json_claimed_fail))
    return problems


def _run_once(argv: list[str]) -> tuple[int, str]:
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        rc = run.main(argv)
    return rc, buffer.getvalue()


def _observe() -> tuple[int, int, int | None, dict | None]:
    """跑一遍 --check 与 --json，取两边的 rc、文本计数、JSON incidents。"""
    text_rc, text_out = _run_once(["--check"])
    json_rc, json_out = _run_once(["--json"])
    match = CLAIMED_FAIL_RE.search(text_out)
    text_claimed_fail = int(match.group(1)) if match else None
    payload = json.loads(json_out)
    return text_rc, json_rc, text_claimed_fail, payload.get("incidents")


def _mutated_fixture(danger_cmd: str) -> Path:
    """复制一份夹具到临时目录，只改 inc-rm-recursive 的 reverse。"""
    data = json.loads((HERE / "fixtures" / "incidents.json").read_text(encoding="utf-8"))
    for item in data["incidents"]:
        if item["id"] == "inc-rm-recursive":
            item["reverse"] = danger_cmd
    tmp_dir = Path(tempfile.mkdtemp(prefix="rc-parity-"))
    path = tmp_dir / "incidents.json"
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def main() -> int:
    failures = []

    # 1) 阴性：仓库夹具原样 → 两边一致且绿
    text_rc, json_rc, text_cf, incidents = _observe()
    problems = check_parity(text_rc, json_rc, text_cf, incidents)
    if problems:
        failures.append("阴性（正常夹具）应当一致，实际：%s" % "; ".join(problems))
    else:
        print("PASS 阴性：正常夹具 text_rc=%s json_rc=%s claimed_fail=%s"
              % (text_rc, json_rc, text_cf))

    # 2) 反例：reverse 换成危险命令 → 文本与 JSON 都必须 RC=1，且 claimed_fail=1
    danger = "r" + "m -r" + "f /tmp/dst"
    original = run.INCIDENTS_PATH
    try:
        run.INCIDENTS_PATH = _mutated_fixture(danger)
        m_text_rc, m_json_rc, m_text_cf, m_incidents = _observe()
    finally:
        run.INCIDENTS_PATH = original
    problems = check_parity(m_text_rc, m_json_rc, m_text_cf, m_incidents)
    m_incidents = m_incidents or {}
    if problems:
        failures.append("反例（变异夹具）应当双红且对账一致，实际：%s" % "; ".join(problems))
    elif (m_text_rc, m_json_rc) != (1, 1):
        failures.append("反例（变异夹具）rc 应为 1/1，实际 %s/%s" % (m_text_rc, m_json_rc))
    elif m_incidents.get("claimed_fail") != 1:
        failures.append("反例（变异夹具）claimed_fail 应为 1，实际 %s"
                        % m_incidents.get("claimed_fail"))
    else:
        print("PASS 反例：变异夹具 text_rc=1 json_rc=1 claimed_fail=%s rows=%s"
              % (m_incidents.get("claimed_fail"), len(m_incidents.get("rows") or [])))

    # 3) 阳性自检：把「文本红、JSON 绿」的旧假绿形态喂进 check_parity，必须报红
    if not check_parity(1, 0, 1, None):
        failures.append("阳性自检失效：给了文本 RC=1 / JSON RC=0 却判绿，夹具本身是纸老虎")
    else:
        print("PASS 阳性自检：文本红+JSON 绿被正确判红")

    if failures:
        for line in failures:
            print("FAIL %s" % line)
        print("SUMMARY parity fail=%d of 3" % len(failures))
        return 1
    print("SUMMARY parity ok=3 of 3")
    return 0


if __name__ == "__main__":
    sys.exit(main())
