FROM python:3.12-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    ECOTRACE_HOST=0.0.0.0 \
    ECOTRACE_PORT=8000 \
    ECOTRACE_WORKERS=1 \
    ECOTRACE_REQUIRE_DASHBOARD_AUTH=true \
    ECOTRACE_DB_PATH=/data/ecotrace.db

COPY pyproject.toml README.md ./
COPY ecotrace ./ecotrace

RUN addgroup --system adomo && adduser --system --ingroup adomo adomo \
    && pip install --no-cache-dir ".[postgres]" \
    && mkdir -p /data \
    && chown -R adomo:adomo /app /data

USER adomo

VOLUME ["/data"]
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import os, urllib.request; port = os.environ.get('ECOTRACE_PORT', '8000'); urllib.request.urlopen(f'http://127.0.0.1:{port}/api/v1/health', timeout=3)"

CMD ["sh", "-c", "uvicorn ecotrace.dashboard.app:create_asgi_app --factory --host ${ECOTRACE_HOST} --port ${ECOTRACE_PORT} --workers ${ECOTRACE_WORKERS}"]
