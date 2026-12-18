# Blue Team service. Build from the repository root:
#   docker build -f blue/Dockerfile -t secplat-blue .
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 TZ=UTC
RUN useradd --create-home --uid 10011 blue \
 && mkdir -p /var/lib/llm-usage /var/lib/blue && chown blue:blue /var/lib/llm-usage /var/lib/blue
WORKDIR /app

COPY blue/requirements.txt /app/blue/requirements.txt
RUN pip install --no-cache-dir -r /app/blue/requirements.txt

COPY blue/pyproject.toml blue/README.md /app/blue/
COPY blue/src /app/blue/src
COPY blue/config /app/blue/config
COPY blue/fixtures /app/blue/fixtures
COPY blue/contracts /app/blue/contracts
COPY shared /app/shared
RUN pip install --no-cache-dir --no-deps -e /app/blue \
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
