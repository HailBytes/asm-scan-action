#!/usr/bin/env bash
# Temporary: start the mock API on the runner and publish a URL containers can reach.
set -euo pipefail
nohup python3 .github/runner-test/mock_api.py > "$RUNNER_TEMP/mock.log" 2>&1 &
ip=$(hostname -I | awk '{print $1}')
for _ in $(seq 1 20); do
  curl -fsS "http://$ip:8765/health" > /dev/null 2>&1 && break
  sleep 0.5
done
curl -fsS "http://$ip:8765/health" > /dev/null
echo "url=http://$ip:8765" >> "$GITHUB_OUTPUT"
