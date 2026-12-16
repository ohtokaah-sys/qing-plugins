FROM python:3.12-slim

# 为什么只 COPY 这几处：示例运行时只读仓库内文件（patterns.json + _gate_loader + 自己的夹具），
# 镜像里没有宿主目录、没有 /etc 判据表、也没有用户状态目录。
WORKDIR /repo
COPY packages/destructive-gate/patterns.json /repo/packages/destructive-gate/patterns.json
COPY _gate_loader.py /repo/_gate_loader.py
COPY examples/governed-agent-30min /repo/examples/governed-agent-30min

CMD ["python3", "examples/governed-agent-30min/run.py", "--check"]
