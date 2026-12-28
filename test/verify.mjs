import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  auditEdgeConfig,
  generateEdgeFixtures,
  getSampleEdgeAudit,
  hardenEdgeConfig,
  validateEdgeInput,
} from "../src/edgeEngine.js";
import { routeRequest } from "../src/router.js";
import { buildZipBuffer, evaluateTransferReceipt, signKitToken, verifyKitToken } from "../src/txVerifier.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

// 1. Deterministic engine checks across NGINX, Vercel, Caddy, Netlify, and hardened baseline
const nginxAudit = getSampleEdgeAudit("edge_nginx_traversal_ssrf");
assert.equal(nginxAudit.verdict, "BLOCK");
assert.equal(nginxAudit.platform, "nginx");
assert.ok(nginxAudit.findings.some((f) => f.ruleId === "EDGE-01"));
assert.ok(nginxAudit.findings.some((f) => f.ruleId === "EDGE-02"));
assert.ok(nginxAudit.findings.some((f) => f.ruleId === "EDGE-03"));
assert.ok(nginxAudit.findings.some((f) => f.ruleId === "EDGE-04"));

const vercelAudit = getSampleEdgeAudit("edge_vercel_open_redirect");
assert.equal(vercelAudit.verdict, "BLOCK");
assert.equal(vercelAudit.platform, "vercel");
assert.ok(vercelAudit.findings.some((f) => f.ruleId === "EDGE-05"));
assert.ok(vercelAudit.findings.some((f) => f.ruleId === "EDGE-07"));

const caddyAudit = getSampleEdgeAudit("edge_caddy_untrusted_upstream");
assert.equal(caddyAudit.verdict, "BLOCK");
assert.equal(caddyAudit.platform, "caddy");
assert.ok(caddyAudit.findings.some((f) => f.ruleId === "EDGE-02"));
assert.ok(caddyAudit.findings.some((f) => f.ruleId === "EDGE-10"));

const netlifyAudit = getSampleEdgeAudit("edge_netlify_wildcard_cors");
assert.equal(netlifyAudit.verdict, "BLOCK");
assert.equal(netlifyAudit.platform, "netlify");
assert.ok(netlifyAudit.findings.some((f) => f.ruleId === "EDGE-03"));
assert.ok(netlifyAudit.findings.some((f) => f.ruleId === "EDGE-10"));

const cleanAudit = getSampleEdgeAudit("edge_hardened_baseline");
assert.equal(cleanAudit.verdict, "ALLOW");
assert.equal(cleanAudit.riskScore, 0);
assert.equal(cleanAudit.readinessScore, 100);

const hardened = hardenEdgeConfig({
  content: "server {\n  listen 80;\n  location /static {\n    alias /var/www/static/;\n  }\n}",
  filename: "nginx.conf",
});
assert.ok(hardened.hardenedContent.includes("location /static/"));
assert.ok(hardened.hardenedContent.includes("server_tokens off;"));
assert.ok(hardened.postAudit.readinessScore > hardened.preAudit.readinessScore);

const fixtures = generateEdgeFixtures({ scenario: "all" });
assert.equal(fixtures.fixturesCount, 5);

assert.ok(validateEdgeInput({ url: "http://169.254.169.254/latest/meta-data" }));
assert.ok(validateEdgeInput({ repo: "http://127.0.0.1/a/b" }));
assert.equal(validateEdgeInput({ repo: "gewenbo01-debug/edgeguard-x402" }), null);

// 2. ZIP & HMAC & Multi-Chain ERC20 receipt verification
const zipBuf = buildZipBuffer();
assert.equal(zipBuf.readUInt32LE(0), 0x04034b50);
const tok = signKitToken({ txHash: "0x" + "e".repeat(64), chain: "base", symbol: "USDC", amountUsd: 19 });
assert.equal(verifyKitToken(tok).valid, true);
assert.equal(verifyKitToken(tok + "x").valid, false);

const arbReceipt = {
  status: "0x1",
  logs: [
    {
      address: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9",
      topics: [
        "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
        "0x" + "0".repeat(64),
        "0x" + "0".repeat(24) + "240c74a953fc04fe8cd713c68b53e94d9b449f8c",
      ],
      data: "0x" + (19_000_000).toString(16),
    },
  ],
};
assert.equal(evaluateTransferReceipt({ receipt: arbReceipt, chainKey: "arbitrum" }).ok, true);

// 3. HTTP server & x402 / MCP integration checks
const server = http.createServer((req, res) => routeRequest(req, res));
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const port = server.address().port;
const base = `http://127.0.0.1:${port}`;

try {
  for (const p of [
    "/",
    "/icon.svg",
    "/robots.txt",
    "/sitemap.xml",
    "/llms.txt",
    "/.well-known/x402.json",
    "/.well-known/mcp.json",
    "/openapi.json",
    "/api/health",
    "/api/sample/config",
    "/api/sample/harden",
    "/api/sample/fixtures",
    "/api/kit-manifest",
    "/api/sample-kit",
    "/badge.svg",
    "/report",
    "/guides/nginx-off-by-slash-alias-traversal",
  ]) {
    const r = await fetch(`${base}${p}`);
    assert.equal(r.status, 200, `GET ${p} failed`);
    const hr = await fetch(`${base}${p}`, { method: "HEAD" });
    assert.equal(hr.status, 200, `HEAD ${p} failed`);
  }

  for (const p of [
    "/api/edge/audit-config",
    "/api/edge/audit-url",
    "/api/edge/harden",
    "/api/edge/fixtures",
  ]) {
    const r = await fetch(`${base}${p}`, { method: p.endsWith("fixtures") ? "GET" : "POST" });
    assert.equal(r.status, 402, `${p} expected 402`);
    const hdr = r.headers.get("payment-required");
    assert.ok(hdr && hdr.length <= 8192, `${p} PAYMENT-REQUIRED header missing or > 8KB (${hdr?.length})`);
  }

  const previewRes = await fetch(`${base}/api/preview`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      filename: "nginx.conf",
      content: "server { listen 80; location /static { alias /var/www/static/; } }",
    }),
  }).then((r) => r.json());
  assert.equal(previewRes.verdict, "BLOCK");
  assert.ok(previewRes.findings.some((f) => f.ruleId === "EDGE-01"));

  const mcpRes = await fetch(`${base}/mcp`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
  }).then((r) => r.json());
  assert.equal(mcpRes.result.tools.length, 4);
  for (const t of mcpRes.result.tools) {
    assert.equal(t.annotations.readOnlyHint, true);
    assert.equal(t.inputSchema.additionalProperties, false);
  }
} finally {
  server.close();
}

// 4. CLI stdio & sample smoke check
const cliRes = spawnSync("node", [path.join(ROOT, "bin/cli.mjs"), "--audit", "--sample"], { encoding: "utf8" });
assert.equal(cliRes.status, 0);
assert.equal(JSON.parse(cliRes.stdout).verdict, "BLOCK");

const stdioRes = spawnSync("node", [path.join(ROOT, "bin/cli.mjs"), "--stdio"], {
  input: JSON.stringify({ jsonrpc: "2.0", id: 7, method: "tools/list" }) + "\n",
  encoding: "utf8",
});
assert.equal(stdioRes.status, 0);
assert.equal(JSON.parse(stdioRes.stdout.trim()).result.tools.length, 4);

console.log("EdgeGuard x402 verification passed (all checks OK).");
