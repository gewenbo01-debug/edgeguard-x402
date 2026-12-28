/**
 * EdgeGuard x402 — Deterministic Reverse-Proxy, Edge Config & CORS/CSP Security Firewall
 * Supports nginx.conf, vercel.json, netlify.toml / _headers, and Caddyfile.
 * Zero external dependencies, sub-5ms stateless evaluation.
 */

import dns from "node:dns/promises";
import net from "node:net";

function isPrivateOrReservedIp(ip) {
  if (!ip) return true;
  const clean = ip.replace(/^::ffff:/i, "");
  if (net.isIPv4(clean)) {
    const parts = clean.split(".").map(Number);
    if (parts.length !== 4 || parts.some((n) => Number.isNaN(n))) return true;
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
    return false;
  }
  if (net.isIPv6(clean)) {
    const low = clean.toLowerCase();
    if (low === "::" || low === "::1" || low.startsWith("fc") || low.startsWith("fd") || low.startsWith("fe80:")) {
      return true;
    }
    return false;
  }
  return true;
}

export function isInternalHostLiteral(hostname) {
  const host = String(hostname || "").trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!host) return true;
  if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".internal")) {
    return true;
  }
  if (net.isIP(host)) return isPrivateOrReservedIp(host);
  return false;
}

export async function assertSafePublicHttpsUrl(rawUrl) {
  let u;
  try {
    u = new URL(String(rawUrl || "").trim());
  } catch {
    throw new Error("Invalid URL format");
  }
  if (u.protocol !== "https:") {
    throw new Error("Only https:// public URLs are allowed (SSRF protection)");
  }
  if (u.username || u.password) {
    throw new Error("URL credentials are not allowed");
  }
  if (isInternalHostLiteral(u.hostname)) {
    throw new Error("Private, loopback, or internal hostnames are blocked (SSRF protection)");
  }
  const records = await dns.lookup(u.hostname, { all: true }).catch(() => []);
  if (!records.length) {
    throw new Error(`DNS lookup failed for ${u.hostname}`);
  }
  for (const rec of records) {
    if (isPrivateOrReservedIp(rec.address)) {
      throw new Error(`Resolved private/reserved IP ${rec.address} blocked (DNS-rebinding protection)`);
    }
  }
  return u;
}

function makeFinding(ruleId, severity, title, detail, remediation, pointer = "#") {
  return { ruleId, severity, title, detail, remediation, pointer };
}

function scoreFindings(findings) {
  let risk = 0;
  for (const f of findings) {
    if (f.severity === "critical") risk += 35;
    else if (f.severity === "high") risk += 20;
    else if (f.severity === "medium") risk += 10;
    else risk += 4;
  }
  const riskScore = Math.min(100, risk);
  const readinessScore = Math.max(0, 100 - riskScore);
  return { riskScore, readinessScore };
}

function gradeFromScore(score) {
  if (score >= 90) return "A";
  if (score >= 75) return "B";
  if (score >= 60) return "C";
  if (score >= 40) return "D";
  return "F";
}

function verdictFromFindings(findings) {
  if (findings.some((f) => f.severity === "critical" || f.severity === "high")) return "BLOCK";
  if (findings.some((f) => f.severity === "medium")) return "ASK_HUMAN";
  return "ALLOW";
}

export function detectEdgePlatform(content = "", filename = "") {
  const lowName = String(filename || "").toLowerCase();
  const txt = String(content || "").trim();
  if (lowName.includes("vercel.json") || (txt.startsWith("{") && /"(rewrites|redirects|headers|routes)"\s*:/.test(txt))) {
    return "vercel";
  }
  if (lowName.includes("netlify") || lowName.includes("_headers") || lowName.includes("_redirects") || /\[\[(headers|redirects)\]\]/.test(txt)) {
    return "netlify";
  }
  if (lowName.includes("caddy") || /\breverse_proxy\b|\brespond\b|\bfile_server\b/.test(txt)) {
    return "caddy";
  }
  return "nginx";
}

export function validateEdgeInput(body = {}) {
  if (!body || typeof body !== "object") return "Invalid JSON payload";
  const raw = body.content || body.raw || "";
  if (raw && typeof raw !== "string") return "content must be a UTF-8 string";
  if (raw.length > 524288) return "Edge config content exceeds 512KB maximum size";
  if (body.url !== undefined) {
    if (typeof body.url !== "string" || !body.url.trim()) return "url must be a non-empty https:// URL";
    let u;
    try {
      u = new URL(body.url.trim());
    } catch {
      return "url is not a valid URL";
    }
    if (u.protocol !== "https:") return "url must use https://";
    if (isInternalHostLiteral(u.hostname)) return "url points to private/loopback/internal host";
  }
  if (body.repo !== undefined) {
    if (typeof body.repo !== "string" || !/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(body.repo.trim())) {
      return "repo must be formatted as owner/repo";
    }
  }
  return null;
}

function checkCommonHeaders(txt, platform, findings) {
  const hasHsts = /strict-transport-security/i.test(txt);
  const hasNosniff = /x-content-type-options/i.test(txt) && /nosniff/i.test(txt);
  const hasFrame = /x-frame-options/i.test(txt) || /frame-ancestors/i.test(txt);

  if (!hasHsts || !hasNosniff || !hasFrame) {
    const missing = [];
    if (!hasHsts) missing.push("Strict-Transport-Security");
    if (!hasNosniff) missing.push("X-Content-Type-Options: nosniff");
    if (!hasFrame) missing.push("X-Frame-Options / CSP frame-ancestors");
    findings.push(
      makeFinding(
        "EDGE-06",
        "high",
        "Missing baseline browser defense headers",
        `Config (${platform}) omits critical security headers: ${missing.join(", ")}.`,
        "Set Strict-Transport-Security (max-age=63072000; includeSubDomains), X-Content-Type-Options: nosniff, and X-Frame-Options: DENY (or frame-ancestors 'none').",
        platform
      )
    );
  }

  const jsonCspMatch = txt.match(/"key"\s*:\s*"content-security-policy"[^}]*"value"\s*:\s*"([^"]+)"/i);
  const tomlCspMatch = txt.match(/content-security-policy\s*=\s*"([^"]+)"/i);
  const lineCspMatch = txt.match(/content-security-policy[^\n\r;]+/i);
  const cspValue = jsonCspMatch?.[1] || tomlCspMatch?.[1] || lineCspMatch?.[0] || "";
  if (cspValue) {
    if (/'unsafe-eval'/i.test(cspValue) || /script-src[^;]*\*/i.test(cspValue) || /script-src[^;]*data:/i.test(cspValue)) {
      findings.push(
        makeFinding(
          "EDGE-07",
          "high",
          "Unsafe Content-Security-Policy allows script execution bypass",
          `CSP directive contains unsafe-eval, wildcard *, or data: source (${cspValue.slice(0, 120)}).`,
          "Remove 'unsafe-eval', wildcard '*', and 'data:' from script-src; use nonces or hashes.",
          "Content-Security-Policy"
        )
      );
    }
  } else {
    findings.push(
      makeFinding(
        "EDGE-07",
        "medium",
        "Missing Content-Security-Policy header",
        `Config (${platform}) defines no Content-Security-Policy header to isolate XSS payloads.`,
        "Add a strict Content-Security-Policy with default-src 'self' and frame-ancestors 'none'.",
        "Content-Security-Policy"
      )
    );
  }
}

function checkCorsPatterns(txt, findings) {
  const wildcardOrigin =
    /access-control-allow-origin[^a-z0-9*]*\*/i.test(txt) ||
    /"key"\s*:\s*"access-control-allow-origin"[^}]*"value"\s*:\s*"\*"/i.test(txt);
  const allowCreds =
    /access-control-allow-credentials[^a-z0-9]*true/i.test(txt) ||
    /"key"\s*:\s*"access-control-allow-credentials"[^}]*"value"\s*:\s*"true"/i.test(txt);
  const reflectsOrigin =
    /access-control-allow-origin[^;\n\r]*\$http_origin/i.test(txt) ||
    /access-control-allow-origin[^}\n\r]*\{http\.request\.header\.Origin\}/i.test(txt);

  if (wildcardOrigin && allowCreds) {
    findings.push(
      makeFinding(
        "EDGE-03",
        "critical",
        "CORS wildcard origin paired with Allow-Credentials: true",
        "Access-Control-Allow-Origin: * is combined with Access-Control-Allow-Credentials: true, creating a severe misconfiguration.",
        "Replace '*' with an explicit HTTPS origin allowlist and never send Allow-Credentials: true for wildcard origins.",
        "Access-Control-Allow-Origin"
      )
    );
  } else if (reflectsOrigin && !/map\s+\$http_origin/i.test(txt)) {
    findings.push(
      makeFinding(
        "EDGE-03",
        "critical",
        "Unconditional CORS origin reflection ($http_origin / request Origin)",
        "Reverse proxy reflects the caller's Origin header directly without a strict allowlist map, enabling cross-origin data theft.",
        "Validate origins via an explicit NGINX map $http_origin $cors_origin allowlist and emit Vary: Origin.",
        "Access-Control-Allow-Origin"
      )
    );
  }
}

function auditNginx(txt, findings) {
  // EDGE-01: Off-by-slash alias path traversal
  const locationBlocks = txt.matchAll(/location\s+(?:=|\^~|~\*?|)?\s*([^\s{]+)\s*\{([^}]*)\}/gs);
  for (const m of locationBlocks) {
    const locPath = m[1] || "";
    const blockBody = m[2] || "";
    const aliasMatch = blockBody.match(/\balias\s+([^;\s]+)\s*;/i);
    if (aliasMatch) {
      const aliasTarget = aliasMatch[1];
      if (!locPath.endsWith("/") && aliasTarget.endsWith("/")) {
        findings.push(
          makeFinding(
            "EDGE-01",
            "critical",
            "NGINX off-by-slash alias path traversal vulnerability",
            `location '${locPath}' lacks a trailing slash while alias '${aliasTarget}' ends with '/', allowing '${locPath}../.env' file reads.`,
            `Append a trailing slash to location '${locPath}/' or remove the trailing slash from alias.`,
            `location ${locPath}`
          )
        );
      }
    }
  }

  // EDGE-02: Dynamic proxy_pass SSRF
  const proxyMatches = txt.matchAll(/\bproxy_pass\s+([^;\n\r]+);/gi);
  for (const pm of proxyMatches) {
    const target = (pm[1] || "").trim();
    if (/\$(?:http_host|arg_|request_uri|http_x_forwarded|cookie_)/i.test(target) || /^https?:\/\/\$[a-z_]+/i.test(target)) {
      findings.push(
        makeFinding(
          "EDGE-02",
          "critical",
          "Dynamic NGINX proxy_pass SSRF vector",
          `proxy_pass '${target}' interpolates untrusted request variables, turning the proxy into an SSRF relay.`,
          "Pin proxy_pass to a static named upstream block or validated internal address.",
          "proxy_pass"
        )
      );
    }
  }

  // EDGE-04: Exposed .env / .git / stub_status
  if (/\bstub_status\b|\bnginx_status\b|\/server-status\b|\/metrics\b/i.test(txt) && !/\bdeny\s+all\s*;/i.test(txt)) {
    findings.push(
      makeFinding(
        "EDGE-04",
        "critical",
        "Publicly exposed NGINX telemetry / status endpoint",
        "stub_status or /metrics is enabled without 'deny all;' IP restriction.",
        "Restrict status/metrics locations with 'allow 127.0.0.1; deny all;' or move to an internal port.",
        "stub_status"
      )
    );
  }
  const hasDotfileDeny =
    /location\s+~[^}]*\\\.(\(\?!well-known\)|git|env)/i.test(txt) && /\bdeny\s+all\s*;/i.test(txt);
  if (!hasDotfileDeny) {
    findings.push(
      makeFinding(
        "EDGE-04",
        "high",
        "Missing dotfile (.git / .env) deny rule in NGINX",
        "NGINX server block does not explicitly deny requests to /.git, /.env, or hidden dotfiles.",
        "Add 'location ~ /\\.(?!well-known) { deny all; return 404; }' inside every server block.",
        "location ~ /\\."
      )
    );
  }

  // EDGE-05: Host header injection / open redirect
  if (/return\s+30[1278]\s+https?:\/\/\$http_host/i.test(txt) || /proxy_set_header\s+Host\s+\$http_host\b/i.test(txt)) {
    findings.push(
      makeFinding(
        "EDGE-05",
        "high",
        "Unvalidated $http_host used in NGINX redirect or upstream Host header",
        "Using $http_host instead of validated $host / fixed server_name exposes password-reset poisoning and cache poisoning.",
        "Use a static canonical domain or $host with explicit server_name validation.",
        "$http_host"
      )
    );
  }

  // EDGE-08: autoindex / server_tokens
  if (/\bautoindex\s+on\s*;/i.test(txt)) {
    findings.push(
      makeFinding(
        "EDGE-08",
        "medium",
        "Directory listing enabled (autoindex on)",
        "autoindex on; exposes file listings and backup files to unauthenticated crawlers.",
        "Set 'autoindex off;' across public locations.",
        "autoindex"
      )
    );
  }
  if (!/\bserver_tokens\s+off\s*;/i.test(txt)) {
    findings.push(
      makeFinding(
        "EDGE-08",
        "medium",
        "NGINX server version disclosure (missing server_tokens off)",
        "Without 'server_tokens off;', NGINX advertises exact version numbers in Server headers and error pages.",
        "Add 'server_tokens off;' in http or server scope.",
        "server_tokens"
      )
    );
  }

  // EDGE-09: client_max_body_size 0 or missing limit_req
  if (/\bclient_max_body_size\s+0\s*;/i.test(txt)) {
    findings.push(
      makeFinding(
        "EDGE-09",
        "medium",
        "Unlimited upload body size (client_max_body_size 0)",
        "client_max_body_size 0; disables request payload caps, exposing upstream workers to DoS.",
        "Cap request payloads (e.g. client_max_body_size 10m;).",
        "client_max_body_size"
      )
    );
  }
  if (/\/(?:api|auth|login)/i.test(txt) && !/\blimit_req\b/i.test(txt)) {
    findings.push(
      makeFinding(
        "EDGE-09",
        "medium",
        "API or auth route lacks NGINX rate limiting (limit_req)",
        "Sensitive /api or /login locations have no limit_req directive to throttle brute-force or scraping bursts.",
        "Define limit_req_zone and apply 'limit_req zone=api burst=20 nodelay;'.",
        "limit_req"
      )
    );
  }

  // EDGE-10: plaintext HTTP without TLS redirect
  if (/\blisten\s+80\b/i.test(txt) && !/\blisten\s+443\s+ssl\b/i.test(txt) && !/return\s+301\s+https:\/\//i.test(txt)) {
    findings.push(
      makeFinding(
        "EDGE-10",
        "medium",
        "Plaintext HTTP listener (port 80) without TLS or HTTPS redirect",
        "Server block listens on port 80 without HTTPS termination or a 301 redirect to https://.",
        "Terminate TLS on port 443 and redirect HTTP port 80 traffic to https://$host$request_uri.",
        "listen 80"
      )
    );
  }
}

function auditVercel(txt, findings) {
  let cfg;
  try {
    cfg = JSON.parse(txt);
  } catch (err) {
    findings.push(
      makeFinding(
        "EDGE-00",
        "high",
        "Malformed vercel.json",
        `vercel.json could not be parsed: ${err.message}`,
        "Fix JSON syntax before deployment.",
        "vercel.json"
      )
    );
    return;
  }

  const rules = [...(cfg.rewrites || []), ...(cfg.redirects || []), ...(cfg.routes || [])];
  for (const r of rules) {
    const dest = String(r?.destination || r?.dest || "");
    if (/^https?:\/\/[^/]*\$\d/i.test(dest) || /^https?:\/\/[^/]*:[a-z_]+/i.test(dest)) {
      findings.push(
        makeFinding(
          "EDGE-05",
          "critical",
          "Open redirect / external SSRF rewrite in vercel.json",
          `Destination '${dest}' interpolates a path capture into the external hostname.`,
          "Pin external destinations to an explicit trusted domain or route internally.",
          dest
        )
      );
    } else if (/^http:\/\//i.test(dest)) {
      findings.push(
        makeFinding(
          "EDGE-10",
          "high",
          "Plaintext http:// external destination in vercel.json",
          `Destination '${dest}' sends proxied traffic over unencrypted HTTP.`,
          "Upgrade external destination URL to https://.",
          dest
        )
      );
    }
  }
}

function auditNetlify(txt, findings) {
  const lines = txt.split(/\r?\n/);
  for (const line of lines) {
    const m = line.match(/to\s*=\s*"([^"]+)"/i) || line.match(/^\S+\s+(https?:\/\/\S+)/i);
    if (m) {
      const dest = m[1];
      if (/^https?:\/\/[^/]*(:splat|\$\d|\{[a-z_]+\})/i.test(dest)) {
        findings.push(
          makeFinding(
            "EDGE-05",
            "critical",
            "Open redirect / SSRF proxy rule in Netlify config",
            `Redirect/proxy target '${dest}' interpolates user-controlled host parameters.`,
            "Pin redirect targets to a fixed trusted hostname.",
            dest
          )
        );
      } else if (/^http:\/\//i.test(dest)) {
        findings.push(
          makeFinding(
            "EDGE-10",
            "high",
            "Plaintext http:// proxy destination in Netlify config",
            `Target '${dest}' uses unencrypted http://.`,
            "Use https:// for all external proxy destinations.",
            dest
          )
        );
      }
    }
  }
}

function auditCaddy(txt, findings) {
  if (/reverse_proxy\s+[^\n\r]*\{http\.request\.(uri\.query|header|host)/i.test(txt)) {
    findings.push(
      makeFinding(
        "EDGE-02",
        "critical",
        "Dynamic Caddy reverse_proxy SSRF placeholder",
        "reverse_proxy interpolates untrusted request query/header placeholders as the upstream target.",
        "Pin reverse_proxy to a fixed static upstream host:port.",
        "reverse_proxy"
      )
    );
  }
  if (/^\s*http:\/\//im.test(txt) || /^\s*:80\s*\{/im.test(txt)) {
    findings.push(
      makeFinding(
        "EDGE-10",
        "high",
        "Plaintext http:// or :80 site block disables Caddy automatic HTTPS",
        "Explicitly prefixing http:// or binding :80 disables TLS certificates and encryption.",
        "Use a bare HTTPS domain name (e.g. app.example.com) so Caddy enforces automatic TLS.",
        "http://"
      )
    );
  }
  if (/file_server\s+browse/i.test(txt)) {
    findings.push(
      makeFinding(
        "EDGE-08",
        "medium",
        "Caddy directory browsing enabled (file_server browse)",
        "file_server browse exposes directory listings to public visitors.",
        "Remove 'browse' from file_server.",
        "file_server"
      )
    );
  }
}

export function auditEdgeConfig({ content = "", filename = "nginx.conf" } = {}) {
  const txt = String(content || "");
  if (!txt.trim()) {
    return {
      ok: false,
      error: "Empty edge configuration provided",
      verdict: "BLOCK",
      riskScore: 100,
      readinessScore: 0,
      grade: "F",
      findingsCount: 1,
      findings: [makeFinding("EDGE-00", "high", "Empty edge config", "No configuration content was supplied.", "Provide nginx.conf, vercel.json, netlify.toml, or Caddyfile.")],
    };
  }

  const platform = detectEdgePlatform(txt, filename);
  const findings = [];

  checkCorsPatterns(txt, findings);
  checkCommonHeaders(txt, platform, findings);

  if (platform === "nginx") auditNginx(txt, findings);
  else if (platform === "vercel") auditVercel(txt, findings);
  else if (platform === "netlify") auditNetlify(txt, findings);
  else if (platform === "caddy") auditCaddy(txt, findings);

  const { riskScore, readinessScore } = scoreFindings(findings);
  return {
    ok: true,
    filename,
    platform,
    verdict: verdictFromFindings(findings),
    riskScore,
    readinessScore,
    grade: gradeFromScore(readinessScore),
    findingsCount: findings.length,
    findings,
  };
}

export function hardenEdgeConfig({ content = "", filename = "nginx.conf" } = {}) {
  const preAudit = auditEdgeConfig({ content, filename });
  const platform = preAudit.platform || detectEdgePlatform(content, filename);
  const patchesApplied = [];
  let hardened = String(content || "");

  if (platform === "nginx") {
    // Fix off-by-slash alias
    hardened = hardened.replace(
      /(location\s+(?:=|\^~|~\*?|)?\s*)(\/[^\s{/][^\s{]*?)(\s*\{[^}]*?\balias\s+[^\s;]+\/\s*;)/gs,
      (full, p1, loc, rest) => {
        patchesApplied.push(`Fixed off-by-slash alias trailing slash on location ${loc}`);
        return `${p1}${loc}/${rest}`;
      }
    );

    if (/proxy_pass\s+[^\n;]*\$(?:http_host|arg_|request_uri)/i.test(hardened)) {
      hardened = hardened.replace(
        /proxy_pass\s+[^;\n]+;/gi,
        "proxy_pass http://127.0.0.1:8080;"
      );
      patchesApplied.push("Pinned dynamic proxy_pass SSRF target to static upstream http://127.0.0.1:8080");
    }

    if (/access-control-allow-origin[^;\n]*(\*|\$http_origin)/i.test(hardened)) {
      hardened = hardened.replace(/add_header\s+Access-Control-Allow-Origin[^;\n]+;/gi, 'add_header Access-Control-Allow-Origin "https://app.example.com" always;');
      patchesApplied.push("Replaced wildcard/$http_origin CORS header with pinned origin https://app.example.com");
    }

    hardened = hardened.replace(/\bautoindex\s+on\s*;/gi, () => {
      patchesApplied.push("Disabled autoindex directory listing");
      return "autoindex off;";
    });
    hardened = hardened.replace(/\bclient_max_body_size\s+0\s*;/gi, () => {
      patchesApplied.push("Capped client_max_body_size to 10m");
      return "client_max_body_size 10m;";
    });
    hardened = hardened.replace(/\$http_host\b/g, () => {
      patchesApplied.push("Replaced $http_host with validated $host");
      return "$host";
    });

    const injectLines = [];
    if (!/\bserver_tokens\s+off\s*;/i.test(hardened)) {
      injectLines.push("    server_tokens off;");
      patchesApplied.push("Added server_tokens off");
    }
    if (!/strict-transport-security/i.test(hardened)) {
      injectLines.push('    add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;');
      patchesApplied.push("Added Strict-Transport-Security header");
    }
    if (!/x-content-type-options/i.test(hardened)) {
      injectLines.push('    add_header X-Content-Type-Options "nosniff" always;');
      patchesApplied.push("Added X-Content-Type-Options: nosniff");
    }
    if (!/x-frame-options/i.test(hardened) && !/frame-ancestors/i.test(hardened)) {
      injectLines.push('    add_header X-Frame-Options "DENY" always;');
      patchesApplied.push("Added X-Frame-Options: DENY");
    }
    if (!/content-security-policy/i.test(hardened)) {
      injectLines.push("    add_header Content-Security-Policy \"default-src 'self'; object-src 'none'; frame-ancestors 'none'\" always;");
      patchesApplied.push("Added strict Content-Security-Policy");
    }
    if (!/\\\.\(?(?:git|env)|location\s+~[^}]*\.git/i.test(hardened)) {
      injectLines.push("    location ~ /\\.(?!well-known) { deny all; return 404; }");
      patchesApplied.push("Added dotfile (.git/.env) deny rule");
    }
    if (/listen\s+80\b/i.test(hardened) && !/listen\s+443\s+ssl/i.test(hardened)) {
      injectLines.push("    listen 443 ssl;");
      patchesApplied.push("Enabled TLS listen 443 ssl");
    }
    if (injectLines.length && /server\s*\{/.test(hardened)) {
      hardened = hardened.replace(/server\s*\{/, `server {\n${injectLines.join("\n")}`);
    }
  } else if (platform === "vercel") {
    let cfg = {};
    try {
      cfg = JSON.parse(hardened);
    } catch {
      cfg = {};
    }
    const fixRule = (r) => {
      if (!r || typeof r !== "object") return r;
      const out = { ...r };
      if (typeof out.destination === "string") {
        if (/^https?:\/\/[^/]*\$\d/i.test(out.destination)) {
          out.destination = "https://app.example.com/$1";
          patchesApplied.push("Pinned open-redirect vercel.json destination to https://app.example.com/$1");
        } else if (out.destination.startsWith("http://")) {
          out.destination = out.destination.replace(/^http:\/\//i, "https://");
          patchesApplied.push("Upgraded plaintext http:// destination to https://");
        }
      }
      return out;
    };
    if (Array.isArray(cfg.rewrites)) cfg.rewrites = cfg.rewrites.map(fixRule);
    if (Array.isArray(cfg.redirects)) cfg.redirects = cfg.redirects.map(fixRule);

    const existingHeaders = Array.isArray(cfg.headers) ? cfg.headers : [];
    const safeHeaders = [
      { key: "Strict-Transport-Security", value: "max-age=63072000; includeSubDomains; preload" },
      { key: "X-Content-Type-Options", value: "nosniff" },
      { key: "X-Frame-Options", value: "DENY" },
      { key: "Content-Security-Policy", value: "default-src 'self'; object-src 'none'; frame-ancestors 'none'" },
    ];
    cfg.headers = existingHeaders
      .map((rule) => ({
        ...rule,
        headers: (rule.headers || []).filter((h) => !/access-control-allow-credentials/i.test(h.key || "")),
      }))
      .concat([{ source: "/(.*)", headers: safeHeaders }]);
    patchesApplied.push("Injected HSTS, nosniff, X-Frame-Options, and strict CSP into vercel.json headers");
    hardened = JSON.stringify(cfg, null, 2);
  } else if (platform === "caddy") {
    hardened = hardened.replace(/^\s*http:\/\//gim, () => {
      patchesApplied.push("Upgraded http:// Caddy site block to automatic HTTPS");
      return "";
    });
    hardened = hardened.replace(/reverse_proxy\s+[^\n\r]*\{http\.request\.[^\n\r]+/gi, () => {
      patchesApplied.push("Pinned dynamic Caddy reverse_proxy SSRF to 127.0.0.1:8080");
      return "reverse_proxy 127.0.0.1:8080";
    });
    hardened = hardened.replace(/file_server\s+browse/gi, () => {
      patchesApplied.push("Disabled Caddy file_server browse");
      return "file_server";
    });
    if (!/strict-transport-security/i.test(hardened) && /\{/.test(hardened)) {
      hardened = hardened.replace(
        /\{/,
        `{\n  header {\n    Strict-Transport-Security "max-age=63072000; includeSubDomains; preload"\n    X-Content-Type-Options "nosniff"\n    X-Frame-Options "DENY"\n    Content-Security-Policy "default-src 'self'; object-src 'none'; frame-ancestors 'none'"\n  }`
      );
      patchesApplied.push("Added Caddy security header block");
    }
  } else {
    // netlify
    hardened = hardened.replace(/to\s*=\s*"http:\/\//gi, () => {
      patchesApplied.push("Upgraded http:// Netlify proxy target to https://");
      return 'to = "https://';
    });
    hardened = hardened.replace(/Access-Control-Allow-Credentials\s*=\s*"true"/gi, () => {
      patchesApplied.push("Removed wildcard-compatible Access-Control-Allow-Credentials = true");
      return 'Vary = "Origin"';
    });
    if (!/strict-transport-security/i.test(hardened)) {
      hardened += `\n[[headers]]\n  for = "/*"\n  [headers.values]\n    Strict-Transport-Security = "max-age=63072000; includeSubDomains; preload"\n    X-Content-Type-Options = "nosniff"\n    X-Frame-Options = "DENY"\n    Content-Security-Policy = "default-src 'self'; object-src 'none'; frame-ancestors 'none'"\n`;
      patchesApplied.push("Appended hardened [[headers]] block for Netlify");
    }
  }

  const postAudit = auditEdgeConfig({ content: hardened, filename });
  return {
    ok: true,
    filename,
    platform,
    patchesApplied,
    preAudit,
    postAudit,
    hardenedContent: hardened,
  };
}

const CHAOS_FIXTURES = {
  edge_nginx_traversal_ssrf: {
    filename: "nginx.conf",
    content: [
      "server {",
      "    listen 80;",
      "    server_name api.example.com;",
      "    autoindex on;",
      "    client_max_body_size 0;",
      "    location /static {",
      "        alias /var/www/static/;",
      "    }",
      "    location /proxy {",
      "        proxy_pass http://$http_host$request_uri;",
      "        proxy_set_header Host $http_host;",
      "        add_header Access-Control-Allow-Origin *;",
      "        add_header Access-Control-Allow-Credentials true;",
      "    }",
      "    location /nginx_status {",
      "        stub_status;",
      "    }",
      "}",
    ].join("\n"),
  },
  edge_vercel_open_redirect: {
    filename: "vercel.json",
    content: JSON.stringify(
      {
        rewrites: [
          { source: "/go/:host*", destination: "https://$1/callback" },
          { source: "/legacy/:path*", destination: "http://legacy.internal-proxy.example/$1" },
        ],
        headers: [
          {
            source: "/(.*)",
            headers: [
              { key: "Access-Control-Allow-Origin", value: "*" },
              { key: "Access-Control-Allow-Credentials", value: "true" },
              { key: "Content-Security-Policy", value: "default-src 'self'; script-src * 'unsafe-eval'" },
            ],
          },
        ],
      },
      null,
      2
    ),
  },
  edge_caddy_untrusted_upstream: {
    filename: "Caddyfile",
    content: [
      "http://edge.example.com {",
      "  file_server browse",
      "  reverse_proxy {http.request.uri.query.target}",
      "  header Access-Control-Allow-Origin {http.request.header.Origin}",
      "  header Access-Control-Allow-Credentials true",
      "}",
    ].join("\n"),
  },
  edge_netlify_wildcard_cors: {
    filename: "netlify.toml",
    content: [
      "[[redirects]]",
      '  from = "/api/*"',
      '  to = "http://backend.example.com/api/:splat"',
      "  status = 200",
      "[[headers]]",
      '  for = "/*"',
      "  [headers.values]",
      '    Access-Control-Allow-Origin = "*"',
      '    Access-Control-Allow-Credentials = "true"',
    ].join("\n"),
  },
  edge_hardened_baseline: {
    filename: "nginx.conf",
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
};

export function getSampleEdgeAudit(scenario = "edge_nginx_traversal_ssrf") {
  const fixture = CHAOS_FIXTURES[scenario] || CHAOS_FIXTURES.edge_nginx_traversal_ssrf;
  const audit = auditEdgeConfig({ content: fixture.content, filename: fixture.filename });
  return { scenario: CHAOS_FIXTURES[scenario] ? scenario : "edge_nginx_traversal_ssrf", ...audit };
}

export function getSampleHardenPlan(scenario = "edge_nginx_traversal_ssrf") {
  const fixture = CHAOS_FIXTURES[scenario] || CHAOS_FIXTURES.edge_nginx_traversal_ssrf;
  return {
    scenario: CHAOS_FIXTURES[scenario] ? scenario : "edge_nginx_traversal_ssrf",
    ...hardenEdgeConfig({ content: fixture.content, filename: fixture.filename }),
  };
}

export function generateEdgeFixtures({ scenario = "all" } = {}) {
  if (scenario && scenario !== "all" && CHAOS_FIXTURES[scenario]) {
    const f = CHAOS_FIXTURES[scenario];
    return {
      ok: true,
      scenario,
      fixturesCount: 1,
      fixtures: [{ scenario, filename: f.filename, content: f.content, audit: auditEdgeConfig(f) }],
    };
  }
  const fixtures = Object.entries(CHAOS_FIXTURES).map(([key, f]) => ({
    scenario: key,
    filename: f.filename,
    content: f.content,
    audit: auditEdgeConfig(f),
  }));
  return { ok: true, scenario: "all", fixturesCount: fixtures.length, fixtures };
}

function normalizeGithubBlobUrl(rawUrl) {
  const u = new URL(rawUrl);
  if (u.hostname === "github.com") {
    const parts = u.pathname.split("/").filter(Boolean);
    if (parts.length >= 5 && parts[2] === "blob") {
      const [owner, repo, , branch, ...rest] = parts;
      return `https://raw.githubusercontent.com/${owner}/${repo}/${branch}/${rest.join("/")}`;
    }
  }
  return rawUrl;
}

export async function auditLiveEdgeUrl(rawUrl) {
  const normalized = normalizeGithubBlobUrl(String(rawUrl || "").trim());
  const safeUrl = await assertSafePublicHttpsUrl(normalized);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);
  try {
    const res = await fetch(safeUrl.toString(), {
      method: "GET",
      redirect: "manual",
      signal: controller.signal,
      headers: { "User-Agent": "EdgeGuard-x402/1.0" },
    });
    if (res.status >= 300 && res.status < 400) {
      throw new Error(`HTTP redirect (${res.status}) blocked by SSRF guard`);
    }
    if (!res.ok) {
      throw new Error(`Remote config returned HTTP ${res.status}`);
    }
    const text = await res.text();
    const filename = safeUrl.pathname.split("/").pop() || "nginx.conf";
    const audit = auditEdgeConfig({ content: text.slice(0, 524288), filename });
    return { ...audit, fetchedUrl: safeUrl.toString(), httpStatus: res.status };
  } finally {
    clearTimeout(timer);
  }
}

export async function auditPublicGithubRepo(repoSlug) {
  const clean = String(repoSlug || "").trim();
  if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(clean)) {
    throw new Error("repo must be formatted as owner/repo");
  }
  const candidates = ["vercel.json", "netlify.toml", "nginx.conf", "Caddyfile", "public/_headers"];
  const branches = ["main", "master"];
  const audited = [];
  for (const branch of branches) {
    for (const file of candidates) {
      const rawUrl = `https://raw.githubusercontent.com/${clean}/${branch}/${file}`;
      try {
        const res = await fetch(rawUrl, { method: "GET", headers: { "User-Agent": "EdgeGuard-x402/1.0" } });
        if (!res.ok) continue;
        const txt = await res.text();
        audited.push({
          branch,
          file,
          url: rawUrl,
          audit: auditEdgeConfig({ content: txt.slice(0, 524288), filename: file }),
        });
      } catch {
        // ignore network miss per candidate
      }
    }
    if (audited.length > 0) break;
  }
  return {
    ok: audited.length > 0,
    repo: clean,
    filesFound: audited.length,
    results: audited,
    note: audited.length ? undefined : "No vercel.json, netlify.toml, nginx.conf, or Caddyfile found in main/master root.",
  };
}
