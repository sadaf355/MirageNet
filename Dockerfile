# Build context: REPO ROOT (.)   Render: dockerfilePath ./Dockerfile, dockerContext .
FROM python:3.11-slim

RUN apt-get update && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 miragenet

WORKDIR /app
COPY backend/requirements.txt /app/backend/requirements.txt
RUN pip install --no-cache-dir -r /app/backend/requirements.txt

COPY backend  /app/backend
COPY data     /app/data
COPY evidence /app/evidence
COPY docker-entrypoint.sh /app/docker-entrypoint.sh
RUN chmod +x /app/docker-entrypoint.sh && mkdir -p /var/data && chown -R miragenet:miragenet /app /var/data

USER miragenet
WORKDIR /app/backend
ENV PYTHONPATH=/app/backend:/app \
    PYTHONUNBUFFERED=1 \
    PORT=8000 \
    UVICORN_WORKERS=1 \
    DATABASE_URL=sqlite:////var/data/miragenet.db

EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=3 \
  CMD curl -fsS http://127.0.0.1:${PORT}/api/ready || exit 1

ENTRYPOINT ["/app/docker-entrypoint.sh"]
