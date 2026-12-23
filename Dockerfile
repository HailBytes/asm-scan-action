FROM python:3.11-alpine

# The action runs in a Docker container so the runtime is identical
# whether the workflow is on ubuntu-latest, self-hosted, or in a
# container. Alpine keeps the image small (~50MB) and rebuilds fast on
# Marketplace pulls.

LABEL org.opencontainers.image.title="HailBytes ASM Scan"
LABEL org.opencontainers.image.source="https://github.com/hailbytes/asm-scan-action"

# Docker actions must run as the default user (root): a USER instruction
# leaves the action unable to write under GITHUB_WORKSPACE.
RUN pip install --no-cache-dir requests==2.32.3

COPY entrypoint.py /entrypoint.py
RUN chmod +x /entrypoint.py

ENTRYPOINT ["/entrypoint.py"]
