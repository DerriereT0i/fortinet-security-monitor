FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SEEN_FILE=/data/seen_cves.json \
    INTERVAL_MINUTES=360

WORKDIR /app
# Dependencies are pinned by hash (requirements/ci.txt, generated from requirements/ci.in).
COPY requirements/ci.txt ./requirements.txt
RUN pip install --no-cache-dir --require-hashes -r requirements.txt \
    && useradd --create-home --uid 10001 monitor \
    && mkdir /data && chown monitor /data
COPY LICENSE monitor.py ./

USER monitor
VOLUME ["/data"]
ENTRYPOINT ["python", "/app/monitor.py"]
