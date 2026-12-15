FROM python:3.12-slim
WORKDIR /app
COPY server.py .
RUN mkdir -p /data
ENV DATA_DIR=/data PYTHONUNBUFFERED=1
CMD ["python", "-u", "server.py"]
