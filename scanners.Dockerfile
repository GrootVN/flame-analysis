FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends cppcheck flawfinder shellcheck python3-venv ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --chmod=0555 scanner-support/ /opt/flame/
RUN python3 -m venv /opt/bandit && /opt/bandit/bin/pip install --no-cache-dir -r /opt/flame/requirements.txt
ENV PATH="/opt/bandit/bin:${PATH}"
USER 65534:65534
WORKDIR /src
