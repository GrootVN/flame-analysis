FROM ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f AS gitleaks
FROM aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36 AS trivy
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends cppcheck flawfinder shellcheck python3-venv ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --chmod=0555 scanner-support/ /opt/flame/
COPY --chmod=0444 flame/config_inputs.py /opt/flame/config_inputs.py
RUN python3 -m venv /opt/bandit && /opt/bandit/bin/pip install --no-cache-dir -r /opt/flame/requirements.txt
ENV PATH="/opt/bandit/bin:${PATH}"
COPY --from=gitleaks /usr/bin/gitleaks /usr/local/bin/gitleaks
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
USER 65534:65534
WORKDIR /src
