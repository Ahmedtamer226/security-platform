# Red Team service (CNC 418): the run API on :8000, the recon / attack engines and the
# M04-02 headless-browser verifier (Playwright + Chromium). Build from the repository root:
#   docker build -f red/Dockerfile -t secplat-red .
# Python 3.12 because requirements.lock was compiled with 3.12.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 TZ=UTC \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright

# Dev-machine-only trust anchor (same reason as blue/Dockerfile): the host's TLS-scanning
# antivirus (Avast Web Shield) re-signs HTTPS with its own root. It is added to the system
# store, next to every CA already trusted (never --trusted-host, never verification off).
# update-ca-certificates keeps it in the bundle when apt later reinstalls ca-certificates.
COPY red/avast-root.pem /usr/local/share/ca-certificates/avast-root.crt
RUN update-ca-certificates
ENV PIP_CERT=/etc/ssl/certs/ca-certificates.crt \
    NODE_EXTRA_CA_CERTS=/usr/local/share/ca-certificates/avast-root.crt

RUN useradd --create-home --uid 10012 red
WORKDIR /app

# Every third-party package from the hash-pinned lock (runtime, the browser extra, the dev
# extra and the build backend), so the image installs exactly what the tests ran against.
COPY red/requirements.lock /app/red/requirements.lock
RUN pip install --no-cache-dir --require-hashes -r /app/red/requirements.lock

# Chromium for the DOM-execution verifier, plus the system libraries it needs. libatomic1 first:
# Playwright's bundled Node driver links against it, and the slim base does not ship it.
RUN apt-get update \
 && apt-get install -y --no-install-recommends libatomic1 \
 && python -m playwright install --with-deps chromium \
 && chmod -R a+rX /ms-playwright \
 && rm -rf /var/lib/apt/lists/*

# The two local packages, editable, so red_team finds red/config and red/lab next to its source.
COPY shared /app/shared
COPY red/pyproject.toml red/README.md /app/red/
COPY red/src /app/red/src
COPY red/config /app/red/config
COPY red/lab/fixtures /app/red/lab/fixtures
COPY red/lab/fixtures-docker /app/red/lab/fixtures-docker
RUN pip install --no-cache-dir --no-deps --no-build-isolation \
        -e /app/shared/contracts/models -e /app/red \
 && mkdir -p /app/red/runs \
 && chown -R red:red /app/red/runs

USER red
WORKDIR /app/red
# Inside the container only; compose publishes it on 127.0.0.1:8002 (STD s.8).
ENV RED_API_HOST=0.0.0.0 RED_API_PORT=8000 \
    RED_FIXTURES_DIR=/app/red/lab/fixtures-docker
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=3s --retries=5 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2).status == 200 else 1)"
CMD ["python", "-m", "red_team.service"]
