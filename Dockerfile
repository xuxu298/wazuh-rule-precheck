# ATK Rule Pre-check for Wazuh: MCP server (stdio). No dependencies, no network, no credentials.
FROM node:20-alpine
WORKDIR /app
COPY precheck-core.js cli.js mcp-server.js ./
COPY data ./data
USER node
ENTRYPOINT ["node", "/app/mcp-server.js"]
