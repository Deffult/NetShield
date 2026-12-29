# NetShield backend (offline PCAP analysis). NOT BUILT OR RUN during development: the sandbox had no Docker daemon.
FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 NETSHIELD_HOST=0.0.0.0 NETSHIELD_DATA_DIR=/data NETSHIELD_FRONTEND_DIR=/nonexistent
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
RUN groupadd --system --gid 10001 netshield \
 && useradd --system --uid 10001 --gid 10001 --no-create-home netshield \
 && mkdir /data && chown 10001:10001 /data
USER 10001:10001
VOLUME /data
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health', timeout=2).status == 200 else 1)"
CMD ["python", "-m", "app.main"]
