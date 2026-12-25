FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    VG_HOST=0.0.0.0 \
    VG_PORT=8080

RUN groupadd --system vectragrid && \
    useradd --system --gid vectragrid --create-home --home-dir /home/vectragrid vectragrid

WORKDIR /app

COPY --chown=vectragrid:vectragrid backend ./backend
COPY --chown=vectragrid:vectragrid frontend ./frontend

RUN mkdir -p /app/backend/data && chown -R vectragrid:vectragrid /app/backend/data

USER vectragrid

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/v1/health', timeout=3)" || exit 1

CMD ["python", "-m", "backend.server"]
