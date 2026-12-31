#!/usr/bin/env bash
# Basic run: dry-run discovery, then a small real run against a target.
# Replace the URL with the authorized target of your assessment.
set -euo pipefail

URL="${1:?usage: $0 <authorized-target-url>}"
# No default target ships with the tool; pass a page you are authorized to test.

echo "== 1. discovery preview (no requests sent) =="
brute-scan --url "$URL" --dry-run

echo
echo "== 2. small real run (200 attempts) =="
brute-scan --url "$URL" \
  --max-tries 200 \
  --concurrency 8 \
  --output-dir ./output-basic

echo
echo "Done. Results in ./output-basic/{found_credentials.csv,needs_review.csv,summary.json}"
