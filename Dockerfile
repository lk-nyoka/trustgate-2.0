FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.lock .
RUN pip install --no-cache-dir -r requirements.lock
COPY trustgate ./trustgate
RUN useradd -m app && mkdir -p /data && chown app /data
USER app
ARG GIT_COMMIT=
ENV GIT_COMMIT=${GIT_COMMIT} APP_ENV=production AUDIT_PATH=/data/audit.jsonl PORT=8000
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request,os;urllib.request.urlopen('http://127.0.0.1:'+os.environ.get('PORT','8000')+'/healthz')"
CMD ["sh", "-c", "uvicorn trustgate.demo_app:app --host 0.0.0.0 --port ${PORT} --no-proxy-headers"]
