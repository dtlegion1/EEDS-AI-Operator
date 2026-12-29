FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    GATEWAY_CONFIG=/config/config.yaml \
    GATEWAY_AUDIT_PATH=/data/audit.jsonl

WORKDIR /app

RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin gateway \
    && mkdir -p /config /data \
    && chown gateway:gateway /data

COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY config.disabled.yaml /config/config.yaml

RUN pip install --no-cache-dir .

USER gateway
EXPOSE 8710
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8710/health', timeout=3)"

CMD ["python", "-m", "eeds_gateway"]
