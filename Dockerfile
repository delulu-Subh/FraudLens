FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    FRAUDLENS_ENV=production

WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src

RUN pip install --no-cache-dir ".[web]" \
    && groupadd --system fraudlens \
    && useradd --system --gid fraudlens --home-dir /app fraudlens \
    && mkdir -p data/raw data/processed artifacts reports instance \
    && chown -R fraudlens:fraudlens /app

USER fraudlens
EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/health', timeout=3)"

CMD ["gunicorn", "--workers", "2", "--worker-class", "gthread", "--threads", "8", "--timeout", "30", "--bind", "0.0.0.0:5000", "fraudlens.web.wsgi:app"]
