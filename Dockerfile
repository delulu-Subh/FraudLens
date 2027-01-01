FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir ".[web]"
RUN mkdir -p data/raw data/processed artifacts reports instance
EXPOSE 5000
CMD ["fraudlens", "serve", "--host", "0.0.0.0", "--port", "5000"]
