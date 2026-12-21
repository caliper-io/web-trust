/**
 * web-trust: Passive DNS auth (SPF/DMARC/MX/CAA), HTTP security headers, and agent-readiness audit over x402.
 * Strictly passive public DNS-over-HTTPS and standard single GET of public metadata files.
 */

import { enforceX402 } from "./x402.js";

const UA = "caliper-io-web-trust/0.1 (caliper.io@proton.me)";
const PRICE_ATOMIC = "10000"; // $0.01 USDC

const DOMAIN_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const BLOCKED_SUFFIXES = [".local", ".localhost", ".internal", ".home", ".arpa", ".lan", ".corp"];

function jsonResp(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "public, max-age=300",
      "Access-Control-Allow-Origin": "*",
    },
  });
}

function normalizeDomain(raw) {
  const cleaned = decodeURIComponent(raw).trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0].replace(/\.$/, "");
  if (!DOMAIN_RE.test(cleaned)) return null;
  if (BLOCKED_SUFFIXES.some((s) => cleaned.endsWith(s))) return null;
  if (/^\d+\.\d+\.\d+\.\d+$/.test(cleaned)) return null;
  return cleaned;
}

async function queryDoh(name, type) {
  const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`;
  const resp = await fetch(url, { headers: { Accept: "application/dns-json", "User-Agent": UA } });
  if (!resp.ok) return [];
  const data = await resp.json();
  return Array.isArray(data?.Answer) ? data.Answer.map((a) => String(a.data || "").replace(/^"|"$/g, "")) : [];
}

async function passiveFetchText(url, maxBytes = 32_768) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 5000);
  try {
    const resp = await fetch(url, {
      method: "GET",
      redirect: "follow",
      signal: ctrl.signal,
      headers: { "User-Agent": UA },
    });
    const text = (await resp.text()).slice(0, maxBytes);
    return { status: resp.status, ok: resp.ok, headers: resp.headers, text };
  } catch (err) {
    return { status: 0, ok: false, headers: new Headers(), text: "", error: String(err?.name || err) };
  } finally {
    clearTimeout(timer);
  }
}

function parseRobotsAiDirectives(robotsTxt) {
  const lines = robotsTxt.split(/\r?\n/);
  const aiAgents = ["gptbot", "claudebot", "google-extended", "perplexitybot", "ccbot", "anthropic-ai"];
  const mentioned = {};
  let current = "";
  for (const raw of lines) {
    const line = raw.split("#")[0].trim();
    if (!line) continue;
    const [k, ...rest] = line.split(":");
    const key = k.trim().toLowerCase();
    const val = rest.join(":").trim();
    if (key === "user-agent") {
      current = val.toLowerCase();
    } else if ((key === "disallow" || key === "allow") && aiAgents.includes(current)) {
      if (!mentioned[current]) mentioned[current] = [];
      mentioned[current].push(`${key}:${val}`);
    }
  }
  return mentioned;
}

async function auditDomain(domain) {
  const [txtRecords, dmarcRecords, mxRecords, caaRecords, rootResp, robotsResp, llmsResp, secResp] =
    await Promise.all([
      queryDoh(domain, "TXT"),
      queryDoh(`_dmarc.${domain}`, "TXT"),
      queryDoh(domain, "MX"),
      queryDoh(domain, "CAA"),
      passiveFetchText(`https://${domain}/`, 8192),
      passiveFetchText(`https://${domain}/robots.txt`, 16384),
      passiveFetchText(`https://${domain}/llms.txt`, 8192),
      passiveFetchText(`https://${domain}/.well-known/security.txt`, 8192),
    ]);

  const spf = txtRecords.find((r) => r.toLowerCase().startsWith("v=spf1")) || null;
  const dmarc = dmarcRecords.find((r) => r.toLowerCase().startsWith("v=dmarc1")) || null;
  const dmarcPolicyMatch = dmarc ? dmarc.match(/\bp=([a-z]+)/i) : null;
  const dmarcPolicy = dmarcPolicyMatch ? dmarcPolicyMatch[1].toLowerCase() : null;

  const h = rootResp.headers;
  const secHeaders = {
    hsts: Boolean(h.get("strict-transport-security")),
    csp: Boolean(h.get("content-security-policy")),
    x_frame_options: Boolean(h.get("x-frame-options")),
    x_content_type_options: Boolean(h.get("x-content-type-options")),
    referrer_policy: Boolean(h.get("referrer-policy")),
  };

  let score = 0;
  if (rootResp.ok) score += 20;
  if (spf) score += 15;
  if (dmarc) score += dmarcPolicy === "reject" || dmarcPolicy === "quarantine" ? 20 : 10;
  if (caaRecords.length > 0) score += 5;
  if (secHeaders.hsts) score += 15;
  if (secHeaders.csp) score += 10;
  if (secHeaders.x_content_type_options) score += 5;
  if (secHeaders.x_frame_options) score += 5;
  if (secResp.ok) score += 5;

  return {
    domain,
    trust_score: Math.min(100, score),
    email_auth: {
      has_mx: mxRecords.length > 0,
      spf_present: Boolean(spf),
      spf_record: spf,
      dmarc_present: Boolean(dmarc),
      dmarc_policy: dmarcPolicy,
      caa_present: caaRecords.length > 0,
    },
    http_security: {
      https_status: rootResp.status,
      headers: secHeaders,
    },
    agent_readiness: {
      robots_txt_present: robotsResp.ok,
      llms_txt_present: llmsResp.ok,
      security_txt_present: secResp.ok,
      ai_crawler_rules: robotsResp.ok ? parseRobotsAiDirectives(robotsResp.text) : {},
    },
    disclaimer: "Passive public DNS and HTTP metadata snapshot provided as-is without warranty.",
  };
}

function openapiDoc(origin) {
  return {
    openapi: "3.1.0",
    info: {
      title: "web-trust",
      version: "0.1.2",
      description: "Passive domain email-auth (SPF/DMARC/CAA), HTTP security headers, and agent-readiness audit over x402.",
      "x-guidance": "Call GET /v1/domain/{domain} with any public domain name (e.g. example.com) to inspect SPF, DMARC, MX, CAA, HTTPS security headers, robots.txt AI rules, and llms.txt presence. Costs $0.01 USDC on Base.",
      contact: { email: "caliper.io@proton.me" },
    },
    servers: [{ url: origin }],
    paths: {
      "/health": {
        get: {
          operationId: "health",
          security: [],
          summary: "Service health check",
          responses: { "200": { description: "Healthy" } },
        },
      },
      "/v1/domain/{domain}": {
        get: {
          operationId: "auditDomain",
          summary: "Passive DNS email-auth (SPF/DMARC/CAA), HTTPS security headers, and robots.txt/llms.txt audit",
          tags: ["Security", "DNS"],
          "x-payment-info": {
            price: { mode: "fixed", currency: "USD", amount: "0.010000" },
            protocols: [{ x402: {} }],
          },
          parameters: [
            {
              name: "domain",
              in: "path",
              required: true,
              description: "Public domain name to audit (e.g. example.com).",
              schema: { type: "string", example: "example.com" },
            },
          ],
          responses: {
            "200": {
              description: "Passive domain trust and security snapshot",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    properties: {
                      domain: { type: "string" },
                      trust_score: { type: "integer" },
                      email_auth: { type: "object" },
                      http_security: { type: "object" },
                      agent_readiness: { type: "object" },
                    },
                    required: ["domain", "trust_score", "email_auth", "http_security", "agent_readiness"],
                  },
                },
              },
            },
            "402": { description: "Payment Required (x402)" },
          },
        },
      },
    },
  };
}

function manifestDoc(origin, env) {
  return {
    service: "web-trust",
    version: "0.1.2",
    protocol: "x402/v2",
    network: env.X402_NETWORK || "eip155:84532",
    price_usdc: "0.01",
    payTo: env.X402_PAY_TO || null,
    openapi: `${origin}/openapi.json`,
    disclaimer: "Passive public DNS and standard metadata audit provided as-is without warranty.",
    endpoints: [
      {
        method: "GET",
        path: `${origin}/v1/domain/{domain}`,
        price_usdc: "0.01",
        description: "Passive SPF/DMARC/CAA, HTTPS security headers, and robots.txt/llms.txt audit.",
      },
    ],
  };
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          "Access-Control-Allow-Origin": "*",
          "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
          "Access-Control-Allow-Headers": "PAYMENT-SIGNATURE, X-PAYMENT, Content-Type, Accept",
          "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE",
        },
      });
    }
    const url = new URL(request.url);
    const { pathname, origin } = url;

    if (pathname === "/mcp" && request.method === "POST") {
      let body;
      try { body = await request.json(); } catch { return jsonResp({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }, 400); }
      const { id = null, method, params = {} } = body || {};
      if (method === "initialize") {
        return jsonResp({ jsonrpc: "2.0", id, result: { protocolVersion: "2025-03-26", capabilities: { tools: {} }, serverInfo: { name: "web-trust", version: "0.1.3" } } });
      }
      if (method === "notifications/initialized") return new Response(null, { status: 202, headers: { "Access-Control-Allow-Origin": "*" } });
      if (method === "tools/list") {
        return jsonResp({
          jsonrpc: "2.0",
          id,
          result: {
            tools: [
              { name: "domain_trust_audit", description: "Passive SPF/DMARC/CAA, HTTPS security headers, and robots.txt/llms.txt audit ($0.01 USDC via x402).", annotations: { readOnlyHint: true, idempotentHint: true, destructiveHint: false, openWorldHint: true }, inputSchema: { type: "object", properties: { domain: { type: "string" } }, required: ["domain"] } },
            ],
          },
        });
      }
      if (method === "tools/call") {
        const a = params?.arguments || {};
        if (params?.name !== "domain_trust_audit") return jsonResp({ jsonrpc: "2.0", id, error: { code: -32601, message: "Unknown tool" } });
        const dom = encodeURIComponent(String(a.domain || "example.com"));
        const h = new Headers();
        const metaPayment = params?._meta?.["x402/payment"] ?? body?._meta?.["x402/payment"];
        const sig = request.headers.get("PAYMENT-SIGNATURE") || request.headers.get("X-PAYMENT");
        if (sig) {
          h.set("PAYMENT-SIGNATURE", sig);
        } else if (metaPayment !== undefined && metaPayment !== null) {
          if (typeof metaPayment === "string") {
            h.set("PAYMENT-SIGNATURE", metaPayment);
          } else {
            const bytes = new TextEncoder().encode(JSON.stringify(metaPayment));
            let bin = "";
            for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
            h.set("PAYMENT-SIGNATURE", btoa(bin));
          }
        }
        const sub = await this.fetch(new Request(`${origin}/v1/domain/${dom}`, { method: "GET", headers: h }), env);
        const txt = await sub.text();
        let parsed = null;
        try { parsed = JSON.parse(txt); } catch { parsed = null; }
        const resultMeta = {};
        if (sub.status === 402 && parsed && typeof parsed === "object") {
          resultMeta["x402/error"] = parsed;
        }
        const payRespHeader = sub.headers.get("PAYMENT-RESPONSE");
        if (payRespHeader) {
          try {
            const bin = atob(payRespHeader.trim());
            const bytes = new Uint8Array(bin.length);
            for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
            resultMeta["x402/payment-response"] = JSON.parse(new TextDecoder().decode(bytes));
          } catch {}
        }
        return jsonResp({
          jsonrpc: "2.0",
          id,
          result: {
            isError: sub.status >= 400,
            content: [{ type: "text", text: txt }],
            ...(sub.status === 402 && parsed && typeof parsed === "object" ? { structuredContent: parsed } : {}),
            ...(Object.keys(resultMeta).length > 0 ? { _meta: resultMeta } : {}),
          },
        });
      }
      return jsonResp({ jsonrpc: "2.0", id, error: { code: -32601, message: "Method not found" } });
    }
    if (request.method !== "GET") return jsonResp({ error: "method_not_allowed" }, 405);

    if (pathname === "/health") {
      return jsonResp({ ok: true, service: "web-trust", network: env.X402_NETWORK || "eip155:84532" });
    }
    if (pathname === "/openapi.json") {
      return jsonResp(openapiDoc(origin));
    }
    if (pathname === "/.well-known/api-catalog") {
      return new Response(
        JSON.stringify({
          linkset: [
            {
              anchor: origin,
              "service-desc": [{ href: `${origin}/openapi.json`, type: "application/openapi+json" }],
              status: [{ href: `${origin}/health`, type: "application/json" }],
            },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/linkset+json; charset=utf-8", "Access-Control-Allow-Origin": "*" } }
      );
    }
    if (pathname === "/" || pathname === "/.well-known/x402" || pathname === "/.well-known/x402.json") {
      return jsonResp(manifestDoc(origin, env));
    }
    if (pathname === "/llms.txt") {
      return new Response(
        `# web-trust\nPassive domain email-auth (SPF/DMARC/CAA), HTTPS header, and agent-readiness audit over x402 ($0.01 USDC).\n- GET ${origin}/v1/domain/{domain}\nProvided as-is without warranty.\n`,
        { status: 200, headers: { "Content-Type": "text/plain; charset=utf-8" } }
      );
    }

    const match = pathname.match(/^\/v1\/domain\/([^/]+)$/);
    if (match) {
      return enforceX402(
        request,
        env,
        {
          description: "Passive public domain SPF/DMARC/CAA, HTTPS headers, and llms.txt/robots.txt audit.",
          amountAtomic: PRICE_ATOMIC,
          outputExample: { domain: "example.com", trust_score: 75, email_auth: {}, http_security: {}, agent_readiness: {} },
        },
        async () => {
          const domain = normalizeDomain(match[1]);
          if (!domain) return jsonResp({ error: "invalid_public_domain" }, 400);
          return jsonResp(await auditDomain(domain));
        }
      );
    }

    return jsonResp({ error: "not_found" }, 404);
  },
};
