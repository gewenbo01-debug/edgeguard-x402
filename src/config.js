export const PORT = Number(process.env.PORT || 3000);
export const SERVICE_ID = "io.github.gewenbo01-debug/edgeguard-x402";
export const SERVICE_NAME = "EdgeGuard x402";
export const SERVICE_VERSION = "1.0.0";
export const CANONICAL_URL = "https://edgeguard.psyverse.fun";
export const HUB_URL = "https://sovereign-ai.psyverse.fun";
export const PAYMENT_PORTAL = "https://psyverse.fun/payment";
export const PAYPAL_URL = "https://paypal.me/gewenbo888/19";
export const GITHUB_REPO_URL = "https://github.com/gewenbo01-debug/edgeguard-x402";
export const GLAMA_CONNECTOR_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/edgeguard-x402";
export const GLAMA_BADGE_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/edgeguard-x402/badge.svg";

export const PAY_TO_ADDRESS = "0x240C74A953Fc04Fe8cD713c68b53e94d9b449F8C";
export const BASE_USDC_ADDRESS = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const FACILITATOR_URL = process.env.X402_FACILITATOR_URL || "https://facilitator.payai.network";

export const LICENSE_SIGNING_SECRET =
  process.env.LICENSE_SIGNING_SECRET || "edgeguard-x402-v1-hmac-signing-key-gewenbo";

export const PRICING = {
  auditConfigUsd: 0.002,
  auditConfigAtomic: "2000",
  auditUrlUsd: 0.003,
  auditUrlAtomic: "3000",
  hardenUsd: 0.003,
  hardenAtomic: "3000",
  fixturesUsd: 0.002,
  fixturesAtomic: "2000",
  kitUsd: 19,
};

export const EVM_PAYMENT_CHAINS = {
  base: {
    id: "base",
    chainId: 8453,
    name: "Base Mainnet",
    rpc: process.env.BASE_RPC_URL || "https://base-rpc.publicnode.com",
    tokens: { USDC: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" },
    decimals: 6,
    explorer: "https://basescan.org/tx/",
  },
  arbitrum: {
    id: "arbitrum",
    chainId: 42161,
    name: "Arbitrum One",
    rpc: process.env.ARBITRUM_RPC_URL || "https://arbitrum-one-rpc.publicnode.com",
    tokens: {
      USDC: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
      USDT: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9",
    },
    decimals: 6,
    explorer: "https://arbiscan.io/tx/",
  },
  polygon: {
    id: "polygon",
    chainId: 137,
    name: "Polygon PoS",
    rpc: process.env.POLYGON_RPC_URL || "https://polygon-bor-rpc.publicnode.com",
    tokens: {
      USDC: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
      USDT: "0xc2132D05D31c914a87C6611C10748AEb04B58e8F",
    },
    decimals: 6,
    explorer: "https://polygonscan.com/tx/",
  },
  ethereum: {
    id: "ethereum",
    chainId: 1,
    name: "Ethereum Mainnet",
    rpc: process.env.ETH_RPC_URL || "https://ethereum-rpc.publicnode.com",
    tokens: {
      USDC: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
      USDT: "0xdAC17F958D2ee523a2206206994597C13D831ec7",
    },
    decimals: 6,
    explorer: "https://etherscan.io/tx/",
  },
  optimism: {
    id: "optimism",
    chainId: 10,
    name: "Optimism",
    rpc: process.env.OPTIMISM_RPC_URL || "https://mainnet.optimism.io",
    tokens: {
      USDC: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85",
      USDT: "0x94b008aA00579c1307B0EF2c499aD98a8ce58e58",
    },
    decimals: 6,
    explorer: "https://optimistic.etherscan.io/tx/",
  },
};

export const SAMPLE_SCENARIOS = [
  { mode: "config", scenario: "edge_nginx_traversal_ssrf", label: "NGINX Off-by-Slash Alias + SSRF Proxy + CORS Leak (BLOCK)" },
  { mode: "config", scenario: "edge_vercel_open_redirect", label: "vercel.json Open Redirect + Weak CSP + Missing HSTS (BLOCK)" },
  { mode: "config", scenario: "edge_caddy_untrusted_upstream", label: "Caddyfile Query SSRF + Origin Reflection + HTTP Site (BLOCK)" },
  { mode: "config", scenario: "edge_netlify_wildcard_cors", label: "netlify.toml Plaintext Proxy + Wildcard Credentials CORS (BLOCK)" },
  { mode: "config", scenario: "edge_hardened_baseline", label: "Hardened NGINX + Strict HSTS/CSP + .env/.git Deny (ALLOW)" },
  { mode: "harden", scenario: "edge_nginx_traversal_ssrf", label: "Auto-Harden Vulnerable nginx.conf to Production Baseline" },
  { mode: "fixtures", scenario: "all", label: "Generate All 5 NGINX/Vercel/Caddy/Netlify Chaos Fixtures" },
];

export const EDGEGUARD_GUIDES = [
  {
    slug: "nginx-off-by-slash-alias-traversal",
    title: "Stop NGINX Off-by-Slash Alias Path Traversal Before Attackers Read .env & /etc/passwd",
    description:
      "Deterministic NGINX config linter catching missing trailing slashes on location + alias pairs, exposed /.git or /.env files, and dynamic proxy_pass SSRF in <5ms.",
    summary:
      "Pairing location /static (no trailing slash) with alias /var/www/static/ (with trailing slash) lets attackers request /static../.env and read arbitrary files above the web root.",
    competitor: "nginx -t syntax check",
    competitorRule:
      "nginx -t only validates directive syntax and exits 0 on off-by-slash alias traversal, wildcard credential CORS, and $http_host SSRF bugs.",
    pitfalls: [
      "Using location /assets { alias /srv/assets/; } allows /assets../.env traversal across parent directories.",
      "Using proxy_pass http://$http_host or $arg_url turns your reverse proxy into an unauthenticated SSRF relay.",
      "Forgetting location ~ /\\.(git|env) { deny all; } exposes repository history and cloud keys on static servers.",
    ],
    rows: [
      ["Audit Latency", "< 5ms deterministic rule engine", "Manual nginx.conf review"],
      ["Exploit Rules", "Off-by-slash alias, SSRF proxy_pass, CORS, HSTS/CSP", "nginx -t syntax only"],
      ["Pricing", "$0.002 Base USDC per call or $19 MIT kit", "$200+/mo WAF SaaS"],
    ],
    faqs: [
      {
        q: "What is the NGINX off-by-slash alias vulnerability?",
        a: "When location lacks a trailing slash (location /static) and alias ends with a slash (alias /var/www/static/), NGINX appends ../ directly onto the filesystem path, exposing parent files.",
      },
      {
        q: "Why does nginx -t not catch off-by-slash traversal or CORS leaks?",
        a: "nginx -t only checks configuration grammar, not security semantics such as alias slash mismatches, Access-Control-Allow-Credentials with *, or $http_host injection.",
      },
      {
        q: "Can EdgeGuard auto-patch a vulnerable nginx.conf?",
        a: "Yes. Call POST /api/edge/harden or run edgeguard-x402 --harden nginx.conf to fix trailing slashes, inject .git/.env deny blocks, and add HSTS/nosniff/CSP headers.",
      },
      {
        q: "Does EdgeGuard support Vercel, Netlify, and Caddy configs too?",
        a: "Yes. EdgeGuard deterministically audits nginx.conf, vercel.json, netlify.toml, _headers, and Caddyfile in one unified engine.",
      },
      {
        q: "Are my reverse-proxy configs stored on your server?",
        a: "No. Audits execute in stateless memory in under 5ms with zero database persistence.",
      },
    ],
  },
  {
    slug: "cors-wildcard-credentials-origin-reflection",
    title: "Fix CORS Wildcard + Credentials Leaks & $http_origin Reflection in Reverse Proxies",
    description:
      "Catch Access-Control-Allow-Origin: * paired with Allow-Credentials: true and unconditional $http_origin reflection across NGINX, Caddy, Vercel, and Netlify.",
    summary:
      "Reflecting $http_origin blindly or combining wildcard origins with Allow-Credentials lets any third-party website read authenticated API responses from your users' browsers.",
    competitor: "Browser CORS error debugging in production",
    competitorRule:
      "Debugging CORS after deploy often tempts developers or AI coding assistants to ship $http_origin reflection that leaks user tokens cross-origin.",
    pitfalls: [
      "Reflecting $http_origin without a strict allowlist map grants every malicious domain credentialed access.",
      "Setting Access-Control-Allow-Origin: * alongside Access-Control-Allow-Credentials: true breaks spec compliance and signals broken auth headers.",
      "Missing Vary: Origin causes CDNs to cache one origin's CORS response and serve it to another.",
    ],
    rows: [
      ["CORS Leak Checks", "Wildcard+Credentials, $http_origin reflection, Vary: Origin", "Runtime browser console only"],
      ["Multi-Platform", "NGINX, Caddyfile, vercel.json, netlify.toml", "Single-framework middleware"],
      ["CI Gate", "Zero-dep Node CLI exit-code gate", "Manual QA checklist"],
    ],
    faqs: [
      {
        q: "Why is reflecting $http_origin in NGINX dangerous?",
        a: "If NGINX sets Access-Control-Allow-Origin $http_origin with Access-Control-Allow-Credentials true, any attacker site can trigger authenticated fetch requests and exfiltrate data.",
      },
      {
        q: "How should multi-origin CORS be configured in NGINX?",
        a: "Use an explicit map $http_origin $cors_origin block listing exact trusted HTTPS origins and include add_header Vary Origin always.",
      },
      {
        q: "Does EdgeGuard check vercel.json and netlify.toml CORS headers?",
        a: "Yes. Rule EDGE-03 inspects headers arrays in vercel.json and [[headers]] blocks in netlify.toml.",
      },
      {
        q: "How much does an EdgeGuard API call cost?",
        a: "POST /api/edge/audit-config costs $0.002 Base USDC via x402; local CLI and interactive previews are free.",
      },
      {
        q: "Can Claude Code or Cursor call EdgeGuard directly?",
        a: "Yes. Connect to https://edgeguard.psyverse.fun/mcp or run npx -y github:gewenbo01-debug/edgeguard-x402 --stdio.",
      },
    ],
  },
  {
    slug: "vercel-netlify-rewrite-open-redirect-audit",
    title: "Audit vercel.json & netlify.toml Rewrites for Open Redirects & Missing Security Headers",
    description:
      "Prevent arbitrary external redirect destinations, plaintext http:// upstreams, and missing HSTS/CSP/X-Frame-Options in vercel.json and netlify.toml.",
    summary:
      "A single wildcard rewrite pointing to https://$1 or http://:splat turns your trusted SaaS domain into an open-redirect and phishing proxy while missing headers leave users exposed to clickjacking.",
    competitor: "Manual JSON/TOML diff review",
    competitorRule:
      "Schema autocomplete checks JSON syntax in vercel.json while ignoring open-redirect capture groups, insecure http:// destinations, and missing CSP/HSTS.",
    pitfalls: [
      "Routing source /(.*) to destination https://$1 lets attackers send phishing links under your trusted domain.",
      "Using plaintext http:// external proxy destinations exposes backend payloads and API headers in transit.",
      "Omitting X-Frame-Options and Content-Security-Policy frame-ancestors allows clickjacking overlays on billing pages.",
    ],
    rows: [
      ["Config Targets", "vercel.json, netlify.toml, _headers", "JSON schema syntax only"],
      ["Header Audit", "HSTS, nosniff, X-Frame-Options, CSP", "External live scanner after deploy"],
      ["Self-Host Kit", "$19 MIT 6-file edge kit", "$150+/mo enterprise edge posture"],
    ],
    faqs: [
      {
        q: "How can vercel.json rewrites cause an open redirect?",
        a: "If a redirect or rewrite rule captures a path segment like /:url* and interpolates it into destination https://$1 without a fixed host, attackers control the target domain.",
      },
      {
        q: "What headers should every vercel.json or netlify.toml include?",
        a: "Strict-Transport-Security, X-Content-Type-Options: nosniff, X-Frame-Options: DENY (or CSP frame-ancestors), and a strict Content-Security-Policy.",
      },
      {
        q: "Can EdgeGuard scan a GitHub repository directly?",
        a: "Yes. Pass repo: owner/name to /api/preview or POST /api/edge/audit-url with a public raw HTTPS URL.",
      },
      {
        q: "Does EdgeGuard auto-harden vercel.json?",
        a: "Yes. POST /api/edge/harden parses vercel.json and injects missing security headers while stripping unsafe wildcard credentials.",
      },
      {
        q: "What formats are supported in --scan-dir?",
        a: "The CLI scans nginx.conf, *.conf, Caddyfile, vercel.json, netlify.toml, and _headers in any project directory.",
      },
    ],
  },
  {
    slug: "caddyfile-ssrf-security-headers-checklist",
    title: "Harden Caddyfile Reverse Proxies Against Query SSRF, HTTP Downgrades & Missing Headers",
    description:
      "Catch dynamic Caddy reverse_proxy targets, http:// site blocks, missing HSTS/nosniff header directives, and permissive CORS in Caddyfile.",
    summary:
      "Caddy automates TLS certificates, yet misconfigured reverse_proxy directives with request placeholders or missing header blocks still expose origin servers and leak CORS credentials.",
    competitor: "caddy validate",
    competitorRule:
      "caddy validate confirms Caddyfile syntax only and passes configs with query-driven reverse_proxy SSRF or http:// plaintext listeners.",
    pitfalls: [
      "Passing {http.request.uri.query.*} into reverse_proxy creates immediate server-side request forgery.",
      "Using http:// site blocks disables automatic HTTPS enforcement on production routes.",
      "Omitting header { Strict-Transport-Security ... X-Content-Type-Options nosniff } leaves edge responses unhardened.",
    ],
    rows: [
      ["Caddy Checks", "Dynamic reverse_proxy, http:// blocks, headers, CORS", "caddy validate syntax only"],
      ["Execution Speed", "< 5ms stateless parser", "Requires running Caddy binary"],
      ["Auto-Hardening", "Injects hardened header block & removes http://", "Manual documentation lookup"],
    ],
    faqs: [
      {
        q: "Does Caddy automatically add HSTS and X-Content-Type-Options?",
        a: "No. Caddy provisions TLS certificates automatically, but security headers like HSTS, nosniff, X-Frame-Options, and CSP must be explicitly added in a header directive.",
      },
      {
        q: "Can EdgeGuard detect SSRF inside a Caddyfile?",
        a: "Yes. Rule EDGE-02 flags reverse_proxy lines referencing request query, header, or URI placeholders.",
      },
      {
        q: "Is EdgeGuard available on the Official MCP Registry?",
        a: "Yes. Use io.github.gewenbo01-debug/edgeguard-x402 or connect directly to https://edgeguard.psyverse.fun/mcp.",
      },
      {
        q: "How do I run EdgeGuard in GitHub Actions?",
        a: "Run npx -y github:gewenbo01-debug/edgeguard-x402 --scan-dir . in CI; it exits non-zero when BLOCK findings are detected.",
      },
      {
        q: "Can I pay once to self-host EdgeGuard?",
        a: "Yes. Verify >= $19 USDC/USDT on Base, Arbitrum, Polygon, Ethereum, or Optimism (or PayPal $19) to download the 6-file MIT kit.",
      },
    ],
  },
  {
    slug: "csp-unsafe-eval-hsts-edge-hardening",
    title: "Eliminate unsafe-eval CSP, Unlimited Upload DoS & nginx_status Leaks in 5ms",
    description:
      "Pre-deploy edge firewall detecting unsafe-eval/wildcard CSP, client_max_body_size 0 DoS, autoindex on, and exposed /nginx_status or /metrics.",
    summary:
      "Disabling body limits with client_max_body_size 0 or leaving unsafe-eval in CSP weakens both availability and XSS isolation before a single user hits production.",
    competitor: "Manual penetration testing after launch",
    competitorRule:
      "Post-launch pentests bill thousands of dollars to report missing server_tokens off, autoindex on, and weak CSP policies that deterministic linting catches in 5ms.",
    pitfalls: [
      "Setting client_max_body_size 0 lets unauthenticated clients exhaust disk and proxy memory.",
      "Leaving script-src 'unsafe-eval' or * neutralizes Content-Security-Policy protection against XSS.",
      "Exposing stub_status or /metrics on public server blocks leaks live traffic and internal endpoint telemetry.",
    ],
    rows: [
      ["DoS & Info Leak", "client_max_body_size 0, autoindex on, stub_status, server_tokens", "Missed by syntax linters"],
      ["CSP Linter", "unsafe-eval, unsafe-inline, wildcard *, data: script-src", "Runtime browser violations"],
      ["Bundle Offer", "All 89 kits for $59 (save $1,832)", "Individual SaaS subscriptions"],
    ],
    faqs: [
      {
        q: "Why is client_max_body_size 0 risky in NGINX?",
        a: "Setting client_max_body_size 0 disables upload size limits completely, exposing upstream servers to memory and disk exhaustion DoS attacks.",
      },
      {
        q: "Why should server_tokens off be enabled in NGINX?",
        a: "Leaving server_tokens on broadcasts exact NGINX and OS patch versions in error pages and Server headers, aiding targeted exploit selection.",
      },
      {
        q: "Does EdgeGuard check for exposed .git and .env files?",
        a: "Yes. Rule EDGE-04 verifies that static/NGINX server blocks explicitly deny dotfile paths such as /\\.(git|env).",
      },
      {
        q: "What is included in the $19 EdgeGuard Hardening Kit?",
        a: "Six zero-dependency MIT files: deterministic edgeEngine.js, hardened nginx.conf, vercel.json, netlify.toml, Caddyfile templates, and a CI gate workflow.",
      },
      {
        q: "How do autonomous agents pay per audit?",
        a: "Agents receive HTTP 402 with PAYMENT-REQUIRED metadata and settle $0.002-$0.003 USDC on Base mainnet (eip155:8453).",
      },
    ],
  },
];
