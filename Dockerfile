FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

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
