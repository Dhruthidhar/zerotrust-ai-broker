# ZeroTrust broker container (judging contract: docs/broker-contract.md section 8).
#
#   docker build -t zerotrust-broker .
#   docker run --rm -p 8200:8200 \
#     -e SENTINEL_BROKER_TOKEN=<broker token> \
#     -e SENTINEL_UPSTREAM_URL=http://<tool server>:8100/mcp \
#     -e SENTINEL_APPROVER_URL=http://<tool server>:8102/approve \
#     -e SENTINEL_CATALOG_DIR=/catalog -v <catalog dir>:/catalog:ro \
#     -v <audit dir>:/audit \
#     zerotrust-broker
#
# Serves MCP on 0.0.0.0:8200/mcp. Needs no internet at run time: no models or downloads.
# Audit log: /audit/audit.jsonl, with sidecars audit.jsonl.pub (public key) and audit.jsonl.head (signed head).
# The signing key lives in /keys, outside the audit volume, so whoever holds the log cannot re-sign it.
FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim

WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy
COPY pyproject.toml uv.lock README.md ./
COPY src ./src
RUN uv sync --frozen --no-dev
COPY zerotrust_broker ./zerotrust_broker
RUN mkdir -p /audit /keys && chmod 700 /keys
ENV BROKER_MODULE=zerotrust_broker.broker \
    SENTINEL_BROKER_HOST=0.0.0.0 \
    SENTINEL_BROKER_PORT=8200 \
    SENTINEL_UPSTREAM_URL=http://host.docker.internal:8100/mcp \
    SENTINEL_APPROVER_URL=http://host.docker.internal:8102/approve \
    ZT_AUDIT_LOG=/audit/audit.jsonl \
    ZT_AUDIT_KEY=/keys/audit_ed25519.pem
VOLUME ["/audit"]
EXPOSE 8200
CMD ["sh", "-c", "exec uv run --no-sync sentinel broker --module \"$BROKER_MODULE\""]
