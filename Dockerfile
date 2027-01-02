# Build with the Chainguard development variant; ship only the minimal,
# non-root runtime variant. Both OCI manifest digests were rebuilt and verified in
# successful CI run #978. Refresh them only through a reviewed digest update and CI scan.
FROM cgr.dev/chainguard/python:latest-dev@sha256:ddadf277d6c6b976870f996a390e1fc912e3a7f685d83a75182f42a739027f89 AS builder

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

FROM cgr.dev/chainguard/python:latest@sha256:07df561794ce9b796f55ec89c29de77550fdf758c666790822d8dd7485aa70f3 AS runtime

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
