# GRC service. Python 3.11, non-root, dependencies only from the committed lock file.
FROM python:3.11-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN groupadd --system --gid 10001 grc \
 && useradd --system --uid 10001 --gid grc --home-dir /app --shell /usr/sbin/nologin grc

WORKDIR /app
# Dev-machine trust anchor so pip can fetch through an intercepting local TLS proxy (Avast);
# a harmless extra root on machines without it, and build-time only (GRC makes no outbound
# TLS at runtime). Mirrors red/blue/frontend.
COPY avast-root.pem /usr/local/share/ca-certificates/avast-root.crt
ENV PIP_CERT=/usr/local/share/ca-certificates/avast-root.crt
COPY requirements.lock ./
RUN pip install --require-hashes -r requirements.lock

COPY --chown=grc:grc alembic.ini ./
COPY --chown=grc:grc alembic ./alembic
COPY --chown=grc:grc app ./app

RUN mkdir -p /data /app/uploads && chown -R grc:grc /data /app/uploads
USER grc

EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=3s --start-period=20s --retries=5 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2).status == 200 else 1)"

# Apply migrations, then serve. GRC_AUTO_CREATE_SCHEMA=false in compose so Alembic owns the schema.
CMD ["sh", "-c", "alembic upgrade head && exec uvicorn app.main:create_app --factory --host 0.0.0.0 --port 8000 --no-server-header"]
