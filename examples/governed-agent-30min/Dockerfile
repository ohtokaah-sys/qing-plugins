FROM python:3.12-slim

# 为什么只 COPY 这几处：示例运行时只读仓库内文件（patterns.json + _gate_loader + 自己的夹具），
# 镜像里没有宿主目录、没有 /etc 判据表、也没有用户状态目录。
# _gate_loader.py 是示例与 demo 共用的唯一共用件，住在仓根；漏带它 run.py 会在 import 期就
# ModuleNotFoundError（宿主能过是因为 run.py 把 REPO_ROOT append 进了 sys.path）。
WORKDIR /repo
COPY packages/destructive-gate/patterns.json /repo/packages/destructive-gate/patterns.json
COPY _gate_loader.py /repo/_gate_loader.py
COPY examples/governed-agent-30min /repo/examples/governed-agent-30min

# 构建期先跑一遍 --check：少带文件、夹具坏了、判据表读不到，都要在 build 阶段红，
# 而不是等到容器起来才 ModuleNotFoundError。
RUN python3 examples/governed-agent-30min/run.py --check

CMD ["python3", "examples/governed-agent-30min/run.py", "--check"]
