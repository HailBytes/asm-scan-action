FROM python:3.11-alpine

# The action runs in a Docker container so the runtime is identical
# whether the workflow is on ubuntu-latest, self-hosted, or in a
# container. Alpine keeps the image small (~50MB) and rebuilds fast on
# Marketplace pulls.

LABEL org.opencontainers.image.title="HailBytes ASM Scan"
LABEL org.opencontainers.image.source="https://github.com/hailbytes/asm-scan-action"

RUN pip install --no-cache-dir requests==2.32.3 && \
    addgroup -S action && adduser -S -G action action

COPY --chown=action:action entrypoint.py /entrypoint.py
RUN chmod +x /entrypoint.py

USER action

ENTRYPOINT ["/entrypoint.py"]
