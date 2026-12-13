# Reference MCP "everything" server, Streamable HTTP mode.
ARG NODE_IMAGE=public.ecr.aws/docker/library/node:22-alpine
FROM ${NODE_IMAGE}
COPY certs/ /tmp/extra-certs/
RUN set -e; if ls /tmp/extra-certs/*.crt >/dev/null 2>&1; then \
      cat /tmp/extra-certs/*.crt > /usr/local/share/extra-ca.pem; \
    else : > /usr/local/share/extra-ca.pem; fi; rm -rf /tmp/extra-certs
ENV NODE_EXTRA_CA_CERTS=/usr/local/share/extra-ca.pem
ARG PKG_VERSION=2.4.1
RUN npm install -g --omit=dev @modelcontextprotocol/server-everything@${PKG_VERSION} \
 && npm cache clean --force
ENV HOST=0.0.0.0 PORT=3001
EXPOSE 3001
USER node
CMD ["mcp-server-everything", "streamableHttp"]
