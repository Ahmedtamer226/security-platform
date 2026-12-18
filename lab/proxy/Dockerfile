# Lab proxy (Blue). Build from the repository root:
#   docker build -f lab/proxy/Dockerfile -t secplat-lab-proxy .
# Image tag pinned at Gate 0 (STD s.12).
FROM nginx:1.27.3-alpine

RUN apk add --no-cache python3 \
 && mkdir -p /etc/nginx/blue /var/log/lab /var/lib/blue /opt/blue \
 && chown -R nginx:nginx /etc/nginx/blue /var/log/lab /var/cache/nginx /opt/blue

COPY lab/proxy/nginx.conf /etc/nginx/nginx.conf
COPY lab/proxy/containment_sync.py /opt/blue/containment_sync.py
# Single source of truth for rule matching, shared with Blue's PoC retest.
COPY blue/src/blue_team/soar/vpatch.py /opt/blue/vpatch.py
COPY lab/proxy/entrypoint.sh /opt/blue/entrypoint.sh

USER nginx
EXPOSE 3000 5000
ENTRYPOINT ["/bin/sh", "/opt/blue/entrypoint.sh"]
