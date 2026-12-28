# EdgeGuard x402

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-gewenbo01-debug-edgeguard-x402-a895a703/badge.svg)](https://www.tensorblock.co/mcp/servers/github-gewenbo01-debug-edgeguard-x402-a895a703)

Deterministic sub-5ms **NGINX, Caddyfile, Vercel (`vercel.json`) & Netlify (`netlify.toml` / `_headers`)** reverse-proxy, off-by-slash path traversal, SSRF & CORS/CSP security firewall via **x402 (`$0.002` Base USDC)**, **Streamable HTTP MCP**, and zero-network CLI.

## Links

- **Live:** [edgeguard.psyverse.fun](https://edgeguard.psyverse.fun)
- **MCP Endpoint:** `https://edgeguard.psyverse.fun/mcp`
- **Glama Connector:** [io.github.gewenbo01-debug/edgeguard-x402](https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/edgeguard-x402)
- **GitHub:** [github.com/gewenbo01-debug/edgeguard-x402](https://github.com/gewenbo01-debug/edgeguard-x402)
- **All 89 Kits ($59 Bundle):** [sovereign-ai.psyverse.fun](https://sovereign-ai.psyverse.fun)

## What It Catches (<5ms, Zero LLM Dependencies)

- **EDGE-01**: NGINX off-by-slash `location /static { alias /var/www/static/; }` path traversal
- **EDGE-02**: Dynamic `proxy_pass $http_host` / Caddy `{http.request.uri.query.*}` SSRF
- **EDGE-03**: `Access-Control-Allow-Origin: *` + `Access-Control-Allow-Credentials: true` and unconditional `$http_origin` reflection
- **EDGE-04**: Exposed `/.git`, `/.env`, `stub_status`, or `/metrics`
- **EDGE-05**: Open-redirect `vercel.json` / `netlify.toml` rewrites (`https://$1` / `:splat`) and `$http_host` Host injection
- **EDGE-06 / EDGE-07**: Missing HSTS, `nosniff`, `X-Frame-Options`, and unsafe `unsafe-eval` / `*` CSP
- **EDGE-08 / EDGE-09 / EDGE-10**: `autoindex on`, missing `server_tokens off`, `client_max_body_size 0` DoS, missing `limit_req`, and plaintext `http://` listeners

## CLI & MCP Usage

```bash
npx -y github:gewenbo01-debug/edgeguard-x402 --audit --sample
npx -y github:gewenbo01-debug/edgeguard-x402 --scan-dir .
npx -y github:gewenbo01-debug/edgeguard-x402 --harden nginx.conf
npx -y github:gewenbo01-debug/edgeguard-x402 --stdio
```

## Stack

Zero-dependency Node.js >= 20 (`node:http`, `node:crypto`, `node:dns`, `node:net`). Part of the [Psyverse](https://psyverse.fun) portfolio by [Gewenbo](https://psyverse.fun).
