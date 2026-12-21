# Patina web and worker image. One image, two commands (see docker-compose.yml).
FROM python:3.12.16-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PATINA_CONFIG_DIR=/etc/patina \
    PATINA_DB_PATH=/data/patina/patina.db

RUN groupadd --system --gid 10001 patina \
 && useradd --system --uid 10001 --gid patina --home-dir /opt/patina --shell /usr/sbin/nologin patina

WORKDIR /opt/patina

# Fully pinned; --no-deps guarantees nothing unpinned sneaks in.
COPY requirements.txt .
RUN pip install --no-deps -r requirements.txt && pip check

COPY app ./app
COPY worker ./worker
COPY migrations ./migrations

RUN printf '#!/bin/sh\ncd /opt/patina && exec python -m app.cli "$@"\n' > /usr/local/bin/patina \
 && chmod 0755 /usr/local/bin/patina \
 && mkdir -p /data/patina \
 && chown patina:patina /data/patina

USER patina

# Migrate, then serve on 127.0.0.1:8000 (nginx shares this network namespace).
CMD ["sh", "-c", "patina migrate && exec patina serve"]
