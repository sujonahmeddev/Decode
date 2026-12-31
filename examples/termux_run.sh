#!/usr/bin/env bash
# Termux (Android) quick scan: low concurrency, wake lock, plain UI.
# Usage:
#   pkg install -y python git && pip install -e .
#   bash examples/termux_run.sh
set -euo pipefail

URL="${1:?usage: $0 <authorized-target-url>}"
# No default target ships with the tool; pass a page you are authorized to test.

# Keep the CPU awake while the scan runs (Android sleeps aggressively).
if command -v termux-wake-lock >/dev/null 2>&1; then
  termux-wake-lock || true
fi
trap 'command -v termux-wake-unlock >/dev/null 2>&1 && termux-wake-unlock || true' EXIT

brute-scan --discover --url "$URL" --output-dir ./termux-recon || true

brute-scan --url "$URL" \
  --max-tries 5000 \
  --concurrency 4 \
  --delay 0.5 \
  --timeout 20 \
  --backend auto \
  --resume \
  --output-dir ./termux-output

echo "Results in ./termux-output — copy found_credentials.csv off-device with:"
echo "  termux-setup-storage && cp termux-output/found_credentials.csv ~/storage/downloads/"
