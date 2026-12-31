#!/usr/bin/env bash
# Recon first: discover endpoint + fields on any URL, then run pinned.
set -euo pipefail
URL="${1:?usage: $0 <authorized-target-url>}"
# No default target ships with the tool; pass a page you are authorized to test.

echo "== 1. recon (fetch page + JS bundles, rank login candidates) =="
brute-scan --discover --probe --url "$URL" --output-dir ./recon-out

echo
echo "== 2. inspect ./recon-out/recon.json, then run with discovered values =="
echo "   brute-scan --url $URL --endpoint <url> --mode <mode> \\"
echo "              --user-field <u> --pass-field <p> --max-tries 200 --concurrency 4"
