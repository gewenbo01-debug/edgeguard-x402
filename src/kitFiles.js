import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ENGINE_SRC = fs.readFileSync(path.join(__dirname, "edgeEngine.js"), "utf8");

export function buildSampleKitFiles() {
  return [
    {
      name: "README.txt",
      content: [
        "EdgeGuard x402 Free Sample Kit",
        "Portal: https://edgeguard.psyverse.fun",
        "Full 6-file MIT Edge Hardening Kit ($19 USDC/USDT or PayPal): https://edgeguard.psyverse.fun/#kit",
        "Bundle All 89 Kits ($59): https://sovereign-ai.psyverse.fun",
      ].join("\n"),
    },
    {
      name: "nginx.hardened.conf",
      content: [
        "limit_req_zone $binary_remote_addr zone=api:10m rate=20r/s;",
        "server {",
        "    listen 443 ssl;",
        "    server_name api.example.com;",
        "    server_tokens off;",
        "    autoindex off;",
        "    client_max_body_size 10m;",
        '    add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;',
        '    add_header X-Content-Type-Options "nosniff" always;',
        '    add_header X-Frame-Options "DENY" always;',
        "    add_header Content-Security-Policy \"default-src 'self'; object-src 'none'; frame-ancestors 'none'\" always;",
        "    location ~ /\\.(?!well-known) { deny all; return 404; }",
        "    location /static/ {",
        "        alias /var/www/static/;",
        "    }",
        "    location /api/ {",
        "        limit_req zone=api burst=20 nodelay;",
        "        proxy_pass http://127.0.0.1:8080;",
        "    }",
        "}",
      ].join("\n"),
    },
  ];
}

export function buildEdgeGuardKitFiles() {
  return [
    {
      name: "README.md",
      content: [
        "# EdgeGuard Hardening Kit v1.0 (MIT)",
        "",
        "Zero-dependency deterministic NGINX, Caddy, Vercel & Netlify security firewall + hardened edge templates.",
        "- Live Service: https://edgeguard.psyverse.fun",
        "- All 89 Kits ($59): https://sovereign-ai.psyverse.fun",
        "",
        "## Quickstart",
        "```bash",
        "node -e 'import(\"./edgeEngine.js\").then(m => console.log(m.auditEdgeConfig({ content: require(\"fs\").readFileSync(\"nginx.conf\",\"utf8\"), filename: \"nginx.conf\" })))'",
        "```",
      ].join("\n"),
    },
    {
      name: "edgeEngine.js",
      content: ENGINE_SRC,
    },
    {
      name: "nginx.hardened.conf",
      content: buildSampleKitFiles()[1].content,
    },
    {
      name: "vercel.hardened.json",
      content: JSON.stringify(
        {
          headers: [
            {
              source: "/(.*)",
              headers: [
                { key: "Strict-Transport-Security", value: "max-age=63072000; includeSubDomains; preload" },
                { key: "X-Content-Type-Options", value: "nosniff" },
                { key: "X-Frame-Options", value: "DENY" },
                {
                  key: "Content-Security-Policy",
                  value: "default-src 'self'; object-src 'none'; frame-ancestors 'none'",
                },
              ],
            },
          ],
        },
        null,
        2
      ),
    },
    {
      name: "Caddyfile.hardened",
      content: [
        "app.example.com {",
        "  header {",
        '    Strict-Transport-Security "max-age=63072000; includeSubDomains; preload"',
        '    X-Content-Type-Options "nosniff"',
        '    X-Frame-Options "DENY"',
        "    Content-Security-Policy \"default-src 'self'; object-src 'none'; frame-ancestors 'none'\"",
        "  }",
        "  reverse_proxy 127.0.0.1:8080",
        "}",
      ].join("\n"),
    },
    {
      name: "edgeguard-ci.yml",
      content: [
        "name: EdgeGuard Security Gate",
        "on: [pull_request, push]",
        "jobs:",
        "  edge-audit:",
        "    runs-on: ubuntu-latest",
        "    steps:",
        "      - uses: actions/checkout@v4",
        "      - uses: actions/setup-node@v4",
        "        with: { node-version: 20 }",
        "      - run: npx -y github:gewenbo01-debug/edgeguard-x402 --scan-dir .",
      ].join("\n"),
    },
  ];
}
