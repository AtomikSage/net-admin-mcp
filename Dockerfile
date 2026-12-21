FROM python:3.12-slim

LABEL io.modelcontextprotocol.server.name="io.github.atomiksage/net-admin-mcp"

WORKDIR /app

COPY net_admin_mcp.py .

ENTRYPOINT ["python", "-X", "utf8", "net_admin_mcp.py"]
