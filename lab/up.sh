#!/usr/bin/env bash
# Start the three target apps. Images are pulled from Docker Hub (or a mirror).
# Only run this in an isolated lab; these apps are deliberately vulnerable.
set -euo pipefail
docker run -d --rm --name vampi -p 5001:5000 erev0s/vampi:latest
curl -s http://127.0.0.1:5001/createdb >/dev/null || true
docker run -d --name juice -p 3000:3000 bkimminich/juice-shop:latest
# crAPI: clone upstream and bring it up with the minimal-resources overlay.
if [ ! -d crAPI ]; then git clone --depth 1 https://github.com/OWASP/crAPI; fi
( cd crAPI/deploy/docker && docker compose -f docker-compose.yml -f docker-compose.minimal.yml up -d )
echo "Targets starting. crAPI takes a few minutes to become healthy."
echo "crAPI API is served on https://127.0.0.1:8443 (self-signed)."
