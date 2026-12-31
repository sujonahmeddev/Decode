#!/usr/bin/env bash
# Proxy run: route all attempts through a local HTTP/SOCKS proxy.
# Start your proxy first (e.g. Tor: torsocks / `tor` SOCKS5 on 9050).
set -euo pipefail

URL="https://target.example/login"

# HTTP proxy example
brute-scan --url "$URL" \
  --proxy http://127.0.0.1:8080 \
  --max-tries 500 \
  --output-dir ./output-http-proxy

# SOCKS5 proxy example (aiohttp supports socks5:// when aiohttp-socks is installed;
# the stdlib backend supports http:// proxies out of the box)
# brute-scan --url "$URL" --proxy socks5://127.0.0.1:9050 --backend stdlib \
#   --max-tries 500 --output-dir ./output-socks-proxy
