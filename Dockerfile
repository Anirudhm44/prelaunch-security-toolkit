FROM python:3.12-slim

LABEL org.opencontainers.image.title="AI Application Security Assessment Toolkit" \
      org.opencontainers.image.authors="Anirudh M." \
      org.opencontainers.image.source="https://github.com/Anirudhm44/prelaunch-security-toolkit" \
      org.opencontainers.image.licenses="MIT"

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
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8765/api/health', timeout=2)" || exit 1
ENTRYPOINT ["python", "-m", "prelaunch_security"]
CMD ["list"]
