FROM docker:29-cli@sha256:4e60c31615e83523afbb59773b25d055c0da9edcd5f80a4c6a6eebad49de1a25 AS docker_cli
FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64
WORKDIR /app
COPY --from=docker_cli /usr/local/bin/docker /usr/local/bin/docker
COPY --chmod=0444 requirements.txt docker-entrypoint.sh ./
RUN sed -i 's/\r$//' /app/docker-entrypoint.sh \
    && python -m pip install --no-cache-dir -r requirements.txt \
    && groupadd --gid 10001 flame \
    && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /tmp flame \
    && useradd --uid 10002 --gid 10001 --no-create-home --home-dir /tmp flame-worker \
    && chmod 0555 /app/docker-entrypoint.sh
COPY --chmod=0555 flame/ ./flame/
COPY --chmod=0555 static/ ./static/
ENV HOME=/tmp FLAME_HOST=0.0.0.0 FLAME_DATA_DIR=/flame-data PORT=3000 PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10001:10001
HEALTHCHECK --interval=15s --timeout=6s --start-period=20s --retries=3 CMD ["python", "-m", "flame.healthcheck"]
ENTRYPOINT ["/app/docker-entrypoint.sh"]
EXPOSE 3000
CMD ["python", "-m", "flame"]
