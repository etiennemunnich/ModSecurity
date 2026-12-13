# Upstash Context7 MCP server, HTTP transport. Requires CONTEXT7_API_KEY at runtime.
ARG NODE_IMAGE=public.ecr.aws/docker/library/node:22-alpine
FROM ${NODE_IMAGE}
COPY certs/ /tmp/extra-certs/
RUN set -e; if ls /tmp/extra-certs/*.crt >/dev/null 2>&1; then \
      cat /tmp/extra-certs/*.crt > /usr/local/share/extra-ca.pem; \
    else : > /usr/local/share/extra-ca.pem; fi; rm -rf /tmp/extra-certs
ENV NODE_EXTRA_CA_CERTS=/usr/local/share/extra-ca.pem
ARG PKG_VERSION=4.9.9
RUN npm install -g --omit=dev @upstash/context7-mcp@${PKG_VERSION} \
 && npm cache clean --force
EXPOSE 3000
USER node
CMD ["context7-mcp", "--transport", "http", "--port", "3000"]
