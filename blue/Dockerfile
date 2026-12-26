# Blue Team service. Build from the repository root:
#   docker build -f blue/Dockerfile -t secplat-blue .
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 TZ=UTC
RUN useradd --create-home --uid 10011 blue \
 && mkdir -p /var/lib/llm-usage /var/lib/blue && chown blue:blue /var/lib/llm-usage /var/lib/blue
WORKDIR /app

# Dev-machine-only trust anchor: the host's TLS-scanning antivirus (Avast Web Shield)
# re-signs HTTPS traffic with its own root, which no base image trusts, so pip inside
# the build would otherwise fail to verify PyPI. Append it to the system bundle (not a
# replacement, and not --trusted-host / disabled verification: every real CA this file
# already trusted still verifies) and point pip at that bundle.
COPY blue/avast-root.pem /usr/local/share/avast-root.pem
RUN cat /usr/local/share/avast-root.pem >> /etc/ssl/certs/ca-certificates.crt
ENV PIP_CERT=/etc/ssl/certs/ca-certificates.crt

COPY blue/requirements.txt /app/blue/requirements.txt
RUN pip install --no-cache-dir -r /app/blue/requirements.txt

COPY blue/pyproject.toml blue/README.md /app/blue/
COPY blue/src /app/blue/src
COPY blue/config /app/blue/config
COPY blue/fixtures /app/blue/fixtures
COPY blue/contracts /app/blue/contracts
COPY shared /app/shared

# M07-04 live replay (off by default; BLUE_LIVE_REPLAY opts in): the core red_team
# package, no Playwright/Chromium (that is M04-02's browser verifier, unused here),
# plus the scope allowlist it loads from. Same two local packages Red's own image
# installs, minus red/lab and the browser extra.
COPY shared/contracts/models/pyproject.toml /app/shared/contracts/models/pyproject.toml
COPY shared/contracts/models/platform_contracts /app/shared/contracts/models/platform_contracts
COPY red/pyproject.toml red/README.md /app/red/
COPY red/src /app/red/src
COPY red/config /app/red/config
RUN pip install --no-cache-dir --no-deps --no-build-isolation \
        -e /app/shared/contracts/models -e /app/red -e /app/blue \
 && mkdir -p /app/blue/state /app/blue/models /app/blue/reports \
 && python -m blue_team generate-samples \
 && python -m blue_team train \
 && python -m blue_team evaluate \
 && chown -R blue:blue /app/blue

USER blue
WORKDIR /app/blue
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=3s --retries=5 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2).status == 200 else 1)"
CMD ["python", "-m", "blue_team", "serve", "--port", "8000"]
