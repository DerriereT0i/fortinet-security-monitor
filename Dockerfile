FROM python:3.15-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e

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
