# 线条助手下载镜像 · 轻量文件网关（仅依赖 Python 标准库）
FROM python:3.12-slim

WORKDIR /app
COPY gate.py entrypoint.sh /app/
RUN chmod +x /app/entrypoint.sh \
    && mkdir -p /data/packages /data/manifests /data/tmp

ENV PYTHONUNBUFFERED=1
EXPOSE 8080
CMD ["/app/entrypoint.sh"]
