# The unified web app (Red / Blue / GRC / Admin), built once and served as static files.
# Build from the repository root (the tests read contract fixtures in shared/ and Blue's
# MITRE KB, exactly as in the repo):  docker build -f frontend/Dockerfile -t secplat-frontend .
FROM node:22.22-alpine@sha256:e58326d0d441090181ac150dc2078d3e2cf6a0d42e809aebba3ef5880935ffdd AS build

# Dev-machine-only trust anchor (see blue/Dockerfile): Avast Web Shield re-signs HTTPS, so
# npm would otherwise fail to verify the registry. Added next to Node's own CAs, never
# replacing them, and never strict-ssl=false.
COPY frontend/avast-root.pem /usr/local/share/avast-root.pem
ENV NODE_EXTRA_CA_CERTS=/usr/local/share/avast-root.pem

WORKDIR /app/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY shared/fixtures /app/shared/fixtures
COPY blue/src/blue_team/triage/mitre_kb.json /app/blue/src/blue_team/triage/mitre_kb.json
COPY frontend/ ./
# Typecheck, unit tests, then the production bundle: a broken app never becomes an image.
RUN npm run typecheck && npm test && npm run build

# Unprivileged nginx (uid 101, listens on 8080): no root at runtime.
FROM nginxinc/nginx-unprivileged:1.27.3-alpine@sha256:9e7238f579a54582263a960d1b0094b4a3ecce641342eda3f8e2ff82b1703d2b
COPY frontend/docker/nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/frontend/dist /usr/share/nginx/html
# The compose stack's service URLs (STD s.8 host ports), read at start-up by the app.
COPY frontend/docker/config.json /usr/share/nginx/html/config.json
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=3s --retries=5 \
  CMD wget -q -O /dev/null http://127.0.0.1:8080/ || exit 1
