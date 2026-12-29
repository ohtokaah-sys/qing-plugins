# 重构准入与切片（P1）

> **脱敏公开版**：本仓文档为脱敏公开版，示例中的包名、路径与数字属公开子集或占位；脱敏处理可能造成信息损失，以实际交付为准。
>
> **Public edition notice** — Desensitized public edition. Examples may contain placeholders; desensitization may cause information loss.

## 用法（`--root` 必须传**仓库根**）

```bash
python3 tools/refactor_admission.py --root . --blueprint docs/refactor/<pkg>/BLUEPRINT.md
```

- `--root` 传包目录会报 `A2 源文件不存在`：闸按「仓根 + 蓝图里的相对源文件」解析，必须给仓根。
- 蓝图区间写**纯数字**（`101-201`），不要写 `L101-L201`；职责表首列不能是 `#` 序号列（解析器按首列跳表头）。
- 改完蓝图用工具自带 `sha_of` 重盖 `- 蓝图sha256:`，手算差一个换行就拒。

## 每片验收

```bash
python3 tools/verify_slice.py <pkg>          # 编译 + golden diff=0 + 行数/函数长/模块数
python3 tools/verify_slice.py <pkg> --strict # 最后一片：旧账必须清零
```

质量闸与 `tools/quality_baseline.json` 比**新增**违规；账本只降不升，切片收口时同步下调。
