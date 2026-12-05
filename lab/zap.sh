#!/usr/bin/env bash
# OWASP ZAP automated API scan baseline against each target's OpenAPI spec.
set -euo pipefail
mkdir -p results/raw
run() { # <spec> <target> <out>
  docker run --rm --network host -v "$PWD/results/raw:/zap/wrk:rw" zaproxy/zap-stable \
    zap-api-scan.py -t "/zap/wrk/$1" -f openapi -O "$2" -J "$3" -I || true
}
cp lab/vampi/openapi3.yml results/raw/vampi_spec.yml
cp lab/juiceshop/openapi.yml results/raw/juice_spec.yml
cp lab/crapi/crapi-openapi-spec.json results/raw/crapi_spec.json
run vampi_spec.yml  http://127.0.0.1:5001 vampi_zap.json
run juice_spec.yml  http://127.0.0.1:3000 juiceshop_zap.json
run crapi_spec.json https://127.0.0.1:8443 crapi_zap.json
echo "ZAP reports written to results/raw/*_zap.json"
