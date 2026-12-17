FROM python:3.15-slim@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

RUN groupadd --system --gid 10001 honeypot \
    && useradd --system --uid 10001 --gid honeypot --home-dir /app honeypot \
    && mkdir -p /data /state /rendered \
    && chown honeypot:honeypot /data /state /rendered

COPY --chown=honeypot:honeypot requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY --chown=honeypot:honeypot pyproject.toml ./
COPY --chown=honeypot:honeypot README.md LICENSE ./
COPY --chown=honeypot:honeypot src ./src
COPY --chown=honeypot:honeypot alembic.ini ./
COPY --chown=honeypot:honeypot migrations ./migrations

RUN pip install --no-cache-dir --no-deps .

USER honeypot

ENV HP_DATA_DIR=/data

EXPOSE 8000

CMD ["uvicorn", "honeypot.app:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000"]
