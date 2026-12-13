# Reference MCP "filesystem" server (stdio) bridged to Streamable HTTP by supergateway.
ARG NODE_IMAGE=public.ecr.aws/docker/library/node:22-alpine
FROM ${NODE_IMAGE}
COPY certs/ /tmp/extra-certs/
RUN set -e; if ls /tmp/extra-certs/*.crt >/dev/null 2>&1; then \
      cat /tmp/extra-certs/*.crt > /usr/local/share/extra-ca.pem; \
    else : > /usr/local/share/extra-ca.pem; fi; rm -rf /tmp/extra-certs
ENV NODE_EXTRA_CA_CERTS=/usr/local/share/extra-ca.pem
ARG FS_VERSION=2.4.3
ARG SG_VERSION=4.4.0
RUN npm install -g --omit=dev @modelcontextprotocol/server-filesystem@${FS_VERSION} supergateway@${SG_VERSION} \
 && npm cache clean --force \
 && mkdir -p /data && chown node:node /data
COPY --chown=node:node filesystem/sample.txt /data/sample.txt
EXPOSE 8000
USER node
CMD ["supergateway", "--stdio", "mcp-server-filesystem /data", "--outputTransport", "streamableHttp", "--port", "8000", "--host", "0.0.0.0", "--streamableHttpPath", "/mcp"]
