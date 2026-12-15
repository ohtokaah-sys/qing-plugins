# 30 分钟迁移指南（就改 3 处）

这份骨架只做一件事：让你的 agent 有一份**能机械校验**的约定，而不是聊天记录里的口头规矩。
抄法：把整个 `starter-kit/` 拷进你的仓，改下面 3 处，收工。

## 改第 1 处：`constraints.txt`（10 分钟）

把里面的 4 条换成你自己「绝不能丢」的规则键。要求：
- 一行一条，写成**目标文档里会逐字出现的短语**（guard.py 是子串匹配）
- 只写真正不能丢的（≤10 条）。写多了没人看，写虚了 grep 不到

## 改第 2 处：`guard.py` 的 `MIN_KEYS`（2 分钟）

改成你 `constraints.txt` 的条数。它是下限：以后有人删掉一条约束（= 少要求一条 = 放宽门禁），
守卫必须红，而不是默默变松。

## 改第 3 处：`AGENTS.template.md` → 你仓里的约定文档（12 分钟）

1. 复制成你仓里的约定文件：常见名字是 `AGENTS.md`（名字随你，guard.py 收路径参数）
2. 把「硬约束」段落换成你的 `constraints.txt` 同一份内容
3. 把两个验证命令换成你实际会敲的（改名了就换路径，例如 `python3 guard.py AGENTS.md`）

## 验证（6 分钟，跑过才算迁移完）

以下命令在 `starter-kit/` 目录里原样可跑（未改名的模板状态下，实测过）：

```bash
python3 guard.py AGENTS.template.md      # 期望 OK 命中全部 4 条，RC=0
bash selftest.sh                         # 期望 SUMMARY selftest pass=4 fail=0，RC=0
T="$(mktemp -d)"
grep -v "只收紧不放宽" constraints.txt > "$T/min.txt" \
  && python3 guard.py AGENTS.template.md "$T/min.txt"; rc=$?
rm -rf "$T"; echo "RC=$rc"
```
第三条期望 **RC≠0**（清单少一条必须红）；它和 `selftest.sh` 的第 4 步同一条道理。

## 常见坑

- 规则键写成抽象名词（「质量」「安全」）→ grep 永远命中，等于没校验
- `MIN_KEYS` 忘了改 → 一删约束就红，你会误以为是 bug
- 文档改了措辞没同步 `constraints.txt` → 守卫红得对：改文档，不要改判据
