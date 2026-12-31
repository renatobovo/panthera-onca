# Panthera onca — Unified Single-Container Production Image (FastAPI + Air-Gapped Frontend)
# Works out-of-the-box on Render, Fly.io, Railway, Google Cloud Run, AWS App Runner & Kubernetes.
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8000 \
    ENVIRONMENT=production \
    DEBUG=False \
    ALLOW_DEMO_MODE=False

RUN groupadd -g 1001 panthera && useradd -u 1001 -g panthera -m -s /bin/bash panthera

WORKDIR /srv/panthera

COPY backend/requirements.txt ./backend/requirements.txt
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r ./backend/requirements.txt \
    && pip install --no-cache-dir "psycopg[binary]>=3.2.0" "redis>=5.0.0"

COPY --chown=panthera:panthera backend/ ./backend/
COPY --chown=panthera:panthera frontend/ ./frontend/
COPY --chown=panthera:panthera infra/ ./infra/
COPY --chown=panthera:panthera docs/ ./docs/
COPY --chown=panthera:panthera scripts/ ./scripts/

RUN mkdir -p /srv/panthera/backend/instance /srv/panthera/backend/data \
    && chown -R panthera:panthera /srv/panthera

USER 1001
WORKDIR /srv/panthera/backend

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import os, urllib.request; p=os.environ.get('PORT','8000'); urllib.request.urlopen(f'http://127.0.0.1:{p}/health', timeout=4)"

CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000} --proxy-headers --forwarded-allow-ips='*'"]
