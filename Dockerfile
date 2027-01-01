# Build with the Chainguard development variant; ship only the minimal,
# non-root runtime variant. The two tags track the same Python release stream.
FROM cgr.dev/chainguard/python:latest-dev AS builder

USER root
WORKDIR /app
RUN chown nonroot:nonroot /app
USER nonroot

ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN python -m venv /app/.venv --without-pip

COPY --chown=nonroot:nonroot pyproject.toml README.md ./
COPY --chown=nonroot:nonroot src ./src

RUN pip --python /app/.venv/bin/python install --no-cache-dir ".[web]" \
    && mkdir -p data/raw data/processed artifacts reports instance

FROM cgr.dev/chainguard/python:latest AS runtime

ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    FRAUDLENS_ENV=production

WORKDIR /app

COPY --from=builder --chown=nonroot:nonroot /app/.venv /app/.venv
COPY --from=builder --chown=nonroot:nonroot /app/data /app/data
COPY --from=builder --chown=nonroot:nonroot /app/artifacts /app/artifacts
COPY --from=builder --chown=nonroot:nonroot /app/reports /app/reports
COPY --from=builder --chown=nonroot:nonroot /app/instance /app/instance

USER nonroot
EXPOSE 5000

ENTRYPOINT ["/app/.venv/bin/python"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["/app/.venv/bin/python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/health', timeout=3)"]

CMD ["-m", "gunicorn", "--workers", "2", "--worker-class", "gthread", "--threads", "8", "--timeout", "30", "--bind", "0.0.0.0:5000", "fraudlens.web.wsgi:app"]
