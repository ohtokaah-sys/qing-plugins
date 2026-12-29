#!/usr/bin/env python3
"""5 分钟小样：从一个「宣称每天自动更新的报表」出发，判断它到底是 STALE / BLOCK / PASS / UNKNOWN。

判据（每条都能被反例推翻）：
  1. 没有批次证据（数据日期/来源清单/校验结果）⇒ UNKNOWN，**不许**因为「页面刷新成功」判 PASS。
  2. 必需来源缺任意一份 ⇒ BLOCK，并列出缺哪份；**不许**用旧值补齐。
  3. 来源齐、但批次日期早于最新已发布批次 ⇒ STALE，并给出旧批次证据。
  4. 来源齐、批次当日、校验通过 ⇒ PASS，必须引用批次号与校验结果；
     数值与昨日相同**不构成**「没更新」的证据（仍判 PASS，但要求引用批次）。
用法：python3 run.py <case.json>   → 打印结论四段：结论/证据/缺口/下一步
"""
import json
import sys

def judge(case):
    batch = case.get("batch") or {}
    sources = case.get("sources") or []
    checks = case.get("checks") or {}
    required = case.get("required_sources") or []
    latest = case.get("latest_published_batch")

    if not batch or not batch.get("date"):
        return ("UNKNOWN",
                "没有任何批次证据（缺 batch.date）",
                "需要：批次号/数据日期/来源清单/校验结果",
                "向采集端索要批次清单；在此之前不要宣称数据已更新")

    present = {s.get("name") for s in sources if s.get("ok")}
    missing = [n for n in required if n not in present]
    if missing:
        return ("BLOCK",
                f"批次 {batch.get('id')} 缺必需来源：{', '.join(missing)}",
                f"缺失来源：{', '.join(missing)}",
                "保留上一完整批次，页面显示数据截至时间与失败原因")

    if latest and batch["date"] < latest:
        return ("STALE",
                f"批次 {batch.get('id')} 日期 {batch['date']} 早于最新已发布批次 {latest}",
                "数据日期落后",
                "说明当前展示的是旧批次；等新批次校验通过再切")

    bad = {k: v for k, v in checks.items() if v not in (True, "ok")}
    if bad:
        return ("BLOCK",
                f"批次 {batch.get('id')} 校验未通过：{bad}",
                "校验失败项",
                "不得发布；修数据后重跑校验")

    # 有批次号/日期，却没有来源清单或校验结果 ⇒ 证据不足，判 UNKNOWN。
    # 这条拦的就是「什么证据都没有，却因为没东西可挑错而判 PASS」。
    if not sources or not checks:
        return ("UNKNOWN",
                f"批次 {batch.get('id')}（{batch['date']}）缺证据：来源清单 {len(sources)} 条、校验结果 {len(checks)} 项",
                "来源清单与校验结果至少各要一份，否则无法证明数据真的更新过",
                "向采集端索要来源清单与校验结果；缺证据不许判 PASS")

    return ("PASS",
            f"批次 {batch.get('id')}（{batch['date']}）来源齐 {len(required)}/{len(required)}、校验通过 {len(checks)}/{len(checks)}",
            "无",
            f"引用批次 {batch.get('id')} 与校验结果；数值与昨日相同不代表未更新")


def main(path):
    case = json.load(open(path, encoding="utf-8"))
    verdict, evidence, gap, nxt = judge(case)
    print(f"结论：{verdict}")
    print(f"证据：{evidence}")
    print(f"缺口：{gap}")
    print(f"下一步：{nxt}")
    expected = case.get("expected")
    if not expected:
        # 没有 expected 就是没有判据；「没人挑得出错」不等于「对了」。
        print("期望：（无）→ 缺 expected 字段：该用例没有判据，不能算通过")
        return 1
    ok = verdict == expected
    print(f"期望：{expected} → {'一致' if ok else '不一致'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
