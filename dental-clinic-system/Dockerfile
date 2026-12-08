FROM python:3.12-slim
WORKDIR /app
COPY server.py index.html ./
ENV DATA_DIR=/data TRUST_PROXY=1 PORT=8000
VOLUME /data
CMD ["python", "server.py"]
