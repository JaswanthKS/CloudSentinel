FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /opt/cloudsentinel
COPY pyproject.toml README.md ./
COPY cloudsentinel/ cloudsentinel/
RUN python -m pip install --no-cache-dir . && mkdir /reports && chown 10001:10001 /reports
USER 10001:10001
WORKDIR /reports
ENTRYPOINT ["cloudsentinel"]
CMD ["--help"]
