FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN useradd -m -u 10001 guard && mkdir -p /data/ot /data/idmz /data/it && chown -R guard /data
USER guard
ENV PYTHONUNBUFFERED=1 GUARD_DATA=/data
