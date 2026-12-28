import {
  BASE_USDC_ADDRESS,
  CANONICAL_URL,
  EDGEGUARD_GUIDES,
  GITHUB_REPO_URL,
  HUB_URL,
  PAYMENT_PORTAL,
  PAY_TO_ADDRESS,
  PRICING,
  SERVICE_ID,
  SERVICE_NAME,
  SERVICE_VERSION,
} from "./config.js";
import {
  generateEdgeFixtures,
  getSampleEdgeAudit,
  getSampleHardenPlan,
} from "./edgeEngine.js";

function buildAccept(amountAtomic, description, resourceUrl) {
  return [
    {
      scheme: "exact",
      network: "eip155:8453",
      amount: String(amountAtomic),
      asset: BASE_USDC_ADDRESS,
      payTo: PAY_TO_ADDRESS,
      maxTimeoutSeconds: 120,
      extra: {
        name: "USD Coin",
        version: "2",
        resource: resourceUrl,
        description,
      },
    },
  ];
}

export function buildX402Catalog(baseUrl = CANONICAL_URL) {
  const endpoints = [
    {
      method: "POST",
      url: `${baseUrl}/api/edge/audit-config`,
      pricing: "$0.002 USDC (Base)",
      description:
        "Deterministic nginx.conf, vercel.json, netlify.toml & Caddyfile firewall: catches off-by-slash alias traversal, SSRF proxy_pass, wildcard+credentials CORS, exposed .git/.env & unsafe CSP ($0.002 Base USDC)",
      accepts: buildAccept(
        PRICING.auditConfigAtomic,
        "Edge config security & CORS/CSP firewall audit ($0.002 Base USDC)",
        `${baseUrl}/api/edge/audit-config`
      ),
    },
    {
      method: "POST",
      url: `${baseUrl}/api/edge/audit-url`,
      pricing: "$0.003 USDC (Base)",
      description:
        "SSRF-safe live HTTPS edge config URL firewall: fetches public nginx.conf, vercel.json, netlify.toml or Caddyfile with DNS-rebinding & private-IP blocks and runs 10 deterministic checks ($0.003 Base USDC)",
      accepts: buildAccept(
        PRICING.auditUrlAtomic,
        "Live HTTPS edge config URL security audit ($0.003 Base USDC)",
        `${baseUrl}/api/edge/audit-url`
      ),
    },
    {
      method: "POST",
      url: `${baseUrl}/api/edge/harden`,
      pricing: "$0.003 USDC (Base)",
      description:
        "Audit nginx.conf, vercel.json, netlify.toml or Caddyfile and emit a hardened production config fixing off-by-slash aliases, SSRF proxies, CORS leaks & missing HSTS/CSP headers ($0.003 Base USDC)",
      accepts: buildAccept(
        PRICING.hardenAtomic,
        "Deterministic edge config auto-hardening plan ($0.003 Base USDC)",
        `${baseUrl}/api/edge/harden`
      ),
    },
    {
      method: "GET",
      url: `${baseUrl}/api/edge/fixtures`,
      pricing: "$0.002 USDC (Base)",
      description:
        "Generate 5 calibrated NGINX, Vercel, Caddy & Netlify reverse-proxy and CORS/CSP chaos fixtures ($0.002 Base USDC)",
      accepts: buildAccept(
        PRICING.fixturesAtomic,
        "Calibrated edge proxy & CORS/CSP security chaos fixtures ($0.002 Base USDC)",
        `${baseUrl}/api/edge/fixtures`
      ),
    },
  ];

  return {
    version: "x402/2",
    x402Version: 2,
    service: `${SERVICE_NAME} — Deterministic NGINX, Caddy, Vercel & Netlify Security Firewall`,
    payTo: PAY_TO_ADDRESS,
    network: "eip155:8453",
    sampleUrl: `${baseUrl}/api/sample/config`,
    resources: endpoints.map((e) => e.url),
    accepts: endpoints[0].accepts,
    endpoints,
    discovery: {
      mcp: `${baseUrl}/mcp`,
      mcpManifest: `${baseUrl}/.well-known/mcp.json`,
      openapi: `${baseUrl}/openapi.json`,
      llms: `${baseUrl}/llms.txt`,
    },
    hub: HUB_URL,
  };
}

export function buildMcpManifest(baseUrl = CANONICAL_URL) {
  return {
    name: SERVICE_ID,
    displayName: SERVICE_NAME,
    version: SERVICE_VERSION,
    description:
      "NGINX, Caddy, Vercel & Netlify reverse-proxy, off-by-slash, SSRF & CORS/CSP security firewall via x402 ($0.002), Streamable HTTP MCP & zero-network CLI.",
    url: baseUrl,
    remotes: [{ type: "streamable-http", url: `${baseUrl}/mcp` }],
    x402: {
      network: "eip155:8453",
      asset: BASE_USDC_ADDRESS,
      payTo: PAY_TO_ADDRESS,
      endpoints: [
        { path: "/api/edge/audit-config", method: "POST", priceUsd: "0.002", amountAtomic: PRICING.auditConfigAtomic },
        { path: "/api/edge/audit-url", method: "POST", priceUsd: "0.003", amountAtomic: PRICING.auditUrlAtomic },
        { path: "/api/edge/harden", method: "POST", priceUsd: "0.003", amountAtomic: PRICING.hardenAtomic },
        { path: "/api/edge/fixtures", method: "GET", priceUsd: "0.002", amountAtomic: PRICING.fixturesAtomic },
      ],
    },
    repository: GITHUB_REPO_URL,
  };
}

export function buildOpenApiSpec(baseUrl = CANONICAL_URL) {
  const sampleAudit = getSampleEdgeAudit("edge_nginx_traversal_ssrf");
  const sampleHarden = getSampleHardenPlan("edge_nginx_traversal_ssrf");
  const sampleFixtures = generateEdgeFixtures({ scenario: "all" });

  return {
    openapi: "3.1.0",
    info: {
      title: SERVICE_NAME,
      version: SERVICE_VERSION,
      description:
        "Deterministic NGINX, Caddy, Vercel & Netlify reverse-proxy, off-by-slash, SSRF & CORS/CSP security firewall via x402 ($0.002) & MCP.",
      contact: { name: "Psyverse", url: PAYMENT_PORTAL },
      "x-guidance": `1. Test FREE /api/health, /api/sample/config, /api/sample/harden, /api/sample/fixtures, or /mcp first. 2. Paid x402 routes require EIP-3009 Base USDC to ${PAY_TO_ADDRESS} via PAYMENT-SIGNATURE ($0.002-$0.003). 3. Self-host the $19 EdgeGuard Hardening Kit via POST /api/verify-tx.`,
    },
    servers: [{ url: baseUrl }],
    paths: {
      "/api/health": {
        get: {
          operationId: "getHealth",
          summary: "Service health and endpoint pricing",
          security: [],
          responses: { "200": { description: "Healthy service status JSON" } },
        },
      },
      "/api/sample/config": {
        get: {
          operationId: "getSampleConfigAudit",
          summary: "Free calibrated NGINX/Vercel/Caddy/Netlify edge audit sample",
          security: [],
          responses: { "200": { description: "Deterministic edge audit JSON" } },
        },
      },
      "/api/sample/harden": {
        get: {
          operationId: "getSampleEdgeHarden",
          summary: "Free calibrated edge auto-hardening plan",
          security: [],
          responses: { "200": { description: "Pre/post audit + hardened config" } },
        },
      },
      "/api/sample/fixtures": {
        get: {
          operationId: "getSampleEdgeFixtures",
          summary: "Free calibrated 5-scenario edge chaos fixtures",
          security: [],
          responses: { "200": { description: "5 chaos edge configs with expected findings" } },
        },
      },
      "/api/edge/audit-config": {
        post: {
          operationId: "auditEdgeConfigPaid",
          summary: "Audit nginx.conf, vercel.json, netlify.toml or Caddyfile ($0.002 Base USDC)",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: BASE_USDC_ADDRESS, amount: PRICING.auditConfigAtomic } }],
            price: { mode: "fixed", amount: String(PRICING.auditConfigUsd), currency: "USD" },
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  additionalProperties: false,
                  properties: {
                    content: { type: "string" },
                    filename: { type: "string" },
                    sample: { type: "boolean" },
                  },
                },
                example: {
                  content: "server { listen 80; location /static { alias /var/www/static/; } }",
                  filename: "nginx.conf",
                },
              },
            },
          },
          responses: {
            "200": {
              description: "Audit report JSON",
              content: { "application/json": { example: sampleAudit } },
            },
            "402": { description: "Payment Required (x402 Base USDC)" },
            "429": { description: "Rate Limit Exceeded" },
          },
        },
      },
      "/api/edge/audit-url": {
        post: {
          operationId: "auditEdgeUrlPaid",
          summary: "SSRF-safe live HTTPS edge config URL firewall ($0.003 Base USDC)",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: BASE_USDC_ADDRESS, amount: PRICING.auditUrlAtomic } }],
            price: { mode: "fixed", amount: String(PRICING.auditUrlUsd), currency: "USD" },
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  additionalProperties: false,
                  properties: {
                    url: { type: "string", format: "uri" },
                    sample: { type: "boolean" },
                  },
                },
                example: { url: "https://raw.githubusercontent.com/gewenbo01-debug/edgeguard-x402/main/README.md" },
              },
            },
          },
          responses: {
            "200": { description: "Remote edge config audit JSON" },
            "402": { description: "Payment Required (x402 Base USDC)" },
            "429": { description: "Rate Limit Exceeded" },
          },
        },
      },
      "/api/edge/harden": {
        post: {
          operationId: "hardenEdgeConfigPaid",
          summary: "Auto-harden nginx.conf, vercel.json, netlify.toml or Caddyfile ($0.003 Base USDC)",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: BASE_USDC_ADDRESS, amount: PRICING.hardenAtomic } }],
            price: { mode: "fixed", amount: String(PRICING.hardenUsd), currency: "USD" },
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  additionalProperties: false,
                  properties: {
                    content: { type: "string" },
                    filename: { type: "string" },
                    sample: { type: "boolean" },
                  },
                },
                example: {
                  content: "server { listen 80; location /static { alias /var/www/static/; } }",
                  filename: "nginx.conf",
                },
              },
            },
          },
          responses: {
            "200": {
              description: "Pre/post audit + hardened config",
              content: { "application/json": { example: sampleHarden } },
            },
            "402": { description: "Payment Required (x402 Base USDC)" },
            "429": { description: "Rate Limit Exceeded" },
          },
        },
      },
      "/api/edge/fixtures": {
        get: {
          operationId: "getEdgeFixturesPaid",
          summary: "Generate 5 calibrated edge security chaos fixtures ($0.002 Base USDC)",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: BASE_USDC_ADDRESS, amount: PRICING.fixturesAtomic } }],
            price: { mode: "fixed", amount: String(PRICING.fixturesUsd), currency: "USD" },
          },
          responses: {
            "200": {
              description: "Chaos fixture bundle",
              content: { "application/json": { example: sampleFixtures } },
            },
            "402": { description: "Payment Required (x402 Base USDC)" },
            "429": { description: "Rate Limit Exceeded" },
          },
        },
      },
    },
  };
}

export function buildLlmsTxt(baseUrl = CANONICAL_URL) {
  return [
    `# ${SERVICE_NAME}`,
    "",
    "> Deterministic sub-5ms NGINX, Caddy, Vercel & Netlify reverse-proxy, off-by-slash, SSRF & CORS/CSP security firewall.",
    "",
    "## Free Preview & Discovery",
    `- Health: ${baseUrl}/api/health`,
    `- Sample Audit: ${baseUrl}/api/sample/config`,
    `- Sample Auto-Harden: ${baseUrl}/api/sample/harden`,
    `- Sample 5 Chaos Fixtures: ${baseUrl}/api/sample/fixtures`,
    `- Free 2-File Sample Kit ZIP: ${baseUrl}/api/sample-kit`,
    `- OpenAPI 3.1: ${baseUrl}/openapi.json`,
    `- x402 Catalog: ${baseUrl}/.well-known/x402.json`,
    `- Streamable HTTP MCP: ${baseUrl}/mcp`,
    "",
    "## Paid x402 Endpoints (Base USDC · eip155:8453)",
    `- POST ${baseUrl}/api/edge/audit-config ($0.002 Base USDC)`,
    `- POST ${baseUrl}/api/edge/audit-url ($0.003 Base USDC)`,
    `- POST ${baseUrl}/api/edge/harden ($0.003 Base USDC)`,
    `- GET ${baseUrl}/api/edge/fixtures ($0.002 Base USDC)`,
    "",
    "## Guides",
    ...EDGEGUARD_GUIDES.map((g) => `- [${g.title}](${baseUrl}/guides/${g.slug})`),
    "",
    "## Self-Host MIT Kit & Bundle",
    `- $19 EdgeGuard Hardening Kit (6 MIT files): ${baseUrl}/#kit`,
    `- $59 Sovereign AI All-Kit Bundle: ${HUB_URL}`,
    `- Settlement Portal: ${PAYMENT_PORTAL}`,
  ].join("\n");
}
