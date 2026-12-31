#!/usr/bin/env bash
# VPS long run: the full 1,000,000-attempt session with resume support.
# Run inside tmux or nohup so an SSH disconnect does not stop it:
#   tmux new -s scan && bash examples/vps_run.sh
set -euo pipefail

URL="${1:?usage: $0 <authorized-target-url>}"
# No default target ships with the tool; pass a page you are authorized to test.
OUT="./assessment-$(date +%Y%m%d-%H%M%S)"

echo "Starting long run -> $OUT"
tmux list-sessions >/dev/null 2>&1 || echo "hint: run inside tmux for SSH safety"

brute-scan --url "$URL" \
  --max-tries 1000000 \
  --stop-on-first 0 \
  --concurrency 12 \
  --delay 0.05 \
  --timeout 15 \
  --web --web-port 8765 \
  --resume \
  --output-dir "$OUT" \
  --log-level INFO

echo "Finished. Summary:"
cat "$OUT/summary.json"
