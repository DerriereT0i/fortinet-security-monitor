FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SEEN_FILE=/data/seen_cves.json \
    INTERVAL_MINUTES=360

WORKDIR /app
COPY pyproject.toml README.md LICENSE monitor.py ./
RUN pip install --no-cache-dir ".[apprise]" \
    && useradd --create-home --uid 10001 monitor \
    && mkdir /data && chown monitor /data

USER monitor
VOLUME ["/data"]
ENTRYPOINT ["fortinet-monitor"]
