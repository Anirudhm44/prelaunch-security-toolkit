FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PRELAUNCH_CATALOG=/app/data/checks.json \
    PRELAUNCH_STATE_DB=/data/state.db \
    PLANTLY_DB_PATH=/data/plantly.db

WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
COPY data ./data
COPY scripts ./scripts
RUN pip install --no-cache-dir --no-deps . && useradd --create-home --uid 10001 appuser && mkdir -p /data && chown appuser:appuser /data

USER appuser
EXPOSE 8765
ENTRYPOINT ["python", "-m", "prelaunch_security"]
CMD ["list"]
