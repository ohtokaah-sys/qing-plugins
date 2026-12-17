# bump_catalog.py

用途：上游 plugin catalog 把 `sha:` 钉死在本仓某个提交上，本仓每次有新提交这条 pin 就过期，只能再提一个 bump PR。本工具把 entry 里的 `sha:` 就地顶到本地仓当前 HEAD，只改那一行，其余字节不动。

怎么跑：`python3 tools/bump_catalog.py --entry <catalog条目.yaml> [--repo <本地仓>] [--repo-url <条目里写的repo url>] [--validator <上游校验器>] [--json]`；`sha` 已等于 HEAD 时打印 `unchanged` 退出 0，前置校验不过退出 2（不写文件），校验器不过退出 3（回滚原字节）。

为什么不自动提 PR：提 PR 会以本仓名义对上游仓库说「请改这条」，属于对外动作，需要人先看 diff 并确认；工具只负责把候选 pin 改成正确的 SHA 并在本机跑上游校验器，剩下 fork/分支/PR 描述由人拍板。
