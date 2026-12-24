FROM python:3.13-slim

LABEL org.opencontainers.image.title="NZBio" \
      org.opencontainers.image.description="Fast native Usenet (Newznab + NNTP) addon for Stremio v5 & Nuvio" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    MALLOC_ARENA_MAX=2 \
    BIND_HOST=0.0.0.0 \
    BIND_PORT=8390 \
    CACHE_DIR=/data/cache \
    PUBLIC_MODE=1

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY nzbio ./nzbio

RUN pip install --no-cache-dir --no-deps . \
    && useradd --system --uid 1000 --home /data --create-home nzbio \
    && mkdir -p /data/cache \
    && chown -R nzbio:nzbio /data

USER nzbio
EXPOSE 8390

VOLUME ["/data/cache"]

ENTRYPOINT ["nzbio"]
