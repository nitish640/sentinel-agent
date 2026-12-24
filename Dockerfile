FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY sentinel ./sentinel
RUN pip install --no-cache-dir . && useradd -m sentinel && mkdir -p /app/data && chown -R sentinel /app
USER sentinel
ENV SENTINEL_HOST=0.0.0.0 SENTINEL_PORT=8000 SENTINEL_DB_PATH=/app/data/sentinel.db
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8000/health')"
CMD ["sentinel", "serve"]
