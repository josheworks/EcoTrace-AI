FROM python:3.12-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    ECOTRACE_HOST=0.0.0.0 \
    ECOTRACE_PORT=8000 \
    ECOTRACE_WORKERS=1 \
    ECOTRACE_DB_PATH=/data/ecotrace.db

COPY pyproject.toml README.md ./
COPY ecotrace ./ecotrace

RUN pip install --no-cache-dir ".[postgres]" && mkdir -p /data

VOLUME ["/data"]
EXPOSE 8000

CMD ["sh", "-c", "uvicorn ecotrace.dashboard.app:create_asgi_app --factory --host ${ECOTRACE_HOST} --port ${ECOTRACE_PORT} --workers ${ECOTRACE_WORKERS}"]
