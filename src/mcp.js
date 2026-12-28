import { CANONICAL_URL, PRICING, SERVICE_ID, SERVICE_NAME, SERVICE_VERSION } from "./config.js";
import {
  auditEdgeConfig,
  auditLiveEdgeUrl,
  getSampleEdgeAudit,
  getSampleHardenPlan,
  hardenEdgeConfig,
  validateEdgeInput,
} from "./edgeEngine.js";
import { buildPaymentRequiredBody, extractPaymentHeader, verifyAndSettleX402 } from "./x402.js";

const TOOL_LIST = [
  {
    name: "audit_edge_config",
    description:
      "Deterministic pre-deploy NGINX, Caddyfile, vercel.json & netlify.toml firewall: catches off-by-slash alias path traversal, dynamic proxy_pass SSRF, wildcard+credentials CORS, exposed .env/.git, and unsafe CSP.",
    annotations: {
      title: "Edge Proxy & CORS/CSP Firewall",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        content: { type: "string", maxLength: 524288, description: "Raw nginx.conf, vercel.json, netlify.toml, or Caddyfile content" },
        filename: { type: "string", description: "Config filename (e.g. nginx.conf, vercel.json, Caddyfile, netlify.toml)" },
        sample: { type: "boolean", description: "Return calibrated NGINX off-by-slash + SSRF + CORS leak sample audit" },
      },
    },
  },
  {
    name: "audit_live_edge_url",
    description:
      "SSRF-safe live HTTPS edge config URL firewall: fetches a public nginx.conf, vercel.json, netlify.toml, or Caddyfile (blocking private/loopback IPs and redirects) and scores security posture.",
    annotations: {
      title: "Live HTTPS Edge Config Auditor",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        url: { type: "string", format: "uri", description: "Public https:// config URL (supports GitHub blob URLs)" },
        sample: { type: "boolean", description: "Return calibrated sample audit instead of fetching a URL" },
      },
    },
  },
  {
    name: "harden_edge_config",
    description:
      "Audit nginx.conf, vercel.json, netlify.toml, or Caddyfile and emit a hardened production config fixing off-by-slash aliases, SSRF proxy_pass, CORS wildcard+credentials, and missing HSTS/nosniff/CSP headers.",
    annotations: {
      title: "Edge Config Auto-Hardener",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        content: { type: "string", maxLength: 524288, description: "Raw nginx.conf, vercel.json, netlify.toml, or Caddyfile content" },
        filename: { type: "string", description: "Config filename (default nginx.conf)" },
        sample: { type: "boolean", description: "Return calibrated NGINX auto-hardening plan sample" },
      },
    },
  },
  {
    name: "get_edgeguard_health",
    description: "Check EdgeGuard x402 service health, Base USDC treasury address, and deterministic rule engine status.",
    annotations: {
      title: "EdgeGuard Service Health",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {},
    },
  },
];

export const MCP_TOOLS = TOOL_LIST;

function jsonRpcResult(id, result) {
  return { jsonrpc: "2.0", id: id ?? null, result };
}

function jsonRpcError(id, code, message) {
  return { jsonrpc: "2.0", id: id ?? null, error: { code, message } };
}

async function runWithOptionalX402({ headers, baseUrl, pathname, amountAtomic, description, runner }) {
  const paymentPayload = extractPaymentHeader(headers);
  if (paymentPayload) {
    const resourceUrl = `${baseUrl}${pathname}`;
    const settled = await verifyAndSettleX402({ paymentPayload, amountAtomic, resourceUrl, description });
    if (!settled.ok) {
      return {
        isError: true,
        content: [{ type: "text", text: JSON.stringify(buildPaymentRequiredBody({ amountAtomic, resourceUrl, description })) }],
      };
    }
  }
  const out = await runner();
  return { content: [{ type: "text", text: JSON.stringify(out, null, 2) }] };
}

export async function handleMcpRequest(rpc, { baseUrl = CANONICAL_URL, headers = {} } = {}) {
  if (!rpc || typeof rpc !== "object") return jsonRpcError(null, -32600, "Invalid JSON-RPC request");
  const { id, method, params } = rpc;

  if (method === "notifications/initialized" || method === "notifications/cancelled") {
    return null;
  }

  if (method === "initialize") {
    return jsonRpcResult(id, {
      protocolVersion: "2024-11-05",
      capabilities: { tools: {} },
      serverInfo: { name: SERVICE_ID, title: SERVICE_NAME, version: SERVICE_VERSION },
    });
  }

  if (method === "ping") {
    return jsonRpcResult(id, {});
  }

  if (method === "tools/list") {
    return jsonRpcResult(id, { tools: TOOL_LIST });
  }

  if (method === "tools/call") {
    const name = params?.name;
    const args = params?.arguments || {};

    if (name === "get_edgeguard_health") {
      return jsonRpcResult(id, {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                ok: true,
                service: SERVICE_ID,
                version: SERVICE_VERSION,
                canonicalUrl: CANONICAL_URL,
                tools: TOOL_LIST.length,
                runtime: "pure-node-zero-dep",
                pricingUsd: PRICING,
              },
              null,
              2
            ),
          },
        ],
      });
    }

    if (name === "audit_edge_config") {
      const err = validateEdgeInput(args);
      if (err) return jsonRpcError(id, -32602, err);
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/edge/audit-config",
        amountAtomic: PRICING.auditConfigAtomic,
        description: "Edge config security & CORS/CSP firewall audit ($0.002 Base USDC)",
        runner: async () =>
          args.sample || !args.content
            ? getSampleEdgeAudit("edge_nginx_traversal_ssrf")
            : auditEdgeConfig({ content: args.content, filename: args.filename || "nginx.conf" }),
      });
      return jsonRpcResult(id, res);
    }

    if (name === "audit_live_edge_url") {
      const err = validateEdgeInput(args);
      if (err) return jsonRpcError(id, -32602, err);
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/edge/audit-url",
        amountAtomic: PRICING.auditUrlAtomic,
        description: "Live HTTPS edge config URL security audit ($0.003 Base USDC)",
        runner: async () =>
          args.sample || !args.url
            ? getSampleEdgeAudit("edge_vercel_open_redirect")
            : auditLiveEdgeUrl(args.url),
      });
      return jsonRpcResult(id, res);
    }

    if (name === "harden_edge_config") {
      const err = validateEdgeInput(args);
      if (err) return jsonRpcError(id, -32602, err);
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/edge/harden",
        amountAtomic: PRICING.hardenAtomic,
        description: "Deterministic edge config auto-hardening plan ($0.003 Base USDC)",
        runner: async () =>
          args.sample || !args.content
            ? getSampleHardenPlan("edge_nginx_traversal_ssrf")
            : hardenEdgeConfig({ content: args.content, filename: args.filename || "nginx.conf" }),
      });
      return jsonRpcResult(id, res);
    }

    return jsonRpcError(id, -32601, `Unknown tool: ${name}`);
  }

  return jsonRpcError(id, -32601, `Method not found: ${method}`);
}
