#!/usr/bin/env node
/**
 * Minimal stdio JSON-RPC 2.0 MCP client for web-trust.
 */

import readline from "node:readline";

const BASE_URL = (process.env.WEB_TRUST_URL || "https://web-trust.caliper-io.workers.dev").replace(/\/+$/, "");

const TOOLS = [
  {
    name: "domain_trust_audit",
    description: "Passive SPF/DMARC/CAA, HTTPS security header, and robots.txt/llms.txt audit ($0.01 USDC via x402).",
    inputSchema: {
      type: "object",
      properties: {
        domain: { type: "string", description: "Public domain name (e.g. cloudflare.com)." },
        payment_signature: { type: "string" },
      },
      required: ["domain"],
    },
  },
];

function send(msg) {
  process.stdout.write(JSON.stringify(msg) + "\n");
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on("line", async (line) => {
  if (!line.trim()) return;
  let req;
  try {
    req = JSON.parse(line);
  } catch {
    return;
  }
  const { id, method, params } = req;
  if (method === "initialize") {
    return send({
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: "2024-11-05",
        capabilities: { tools: {} },
        serverInfo: { name: "web-trust-mcp", version: "0.1.0" },
      },
    });
  }
  if (method === "tools/list") {
    return send({ jsonrpc: "2.0", id, result: { tools: TOOLS } });
  }
  if (method === "tools/call") {
    const { name, arguments: args = {} } = params || {};
    if (name !== "domain_trust_audit") {
      return send({ jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown tool: ${name}` } });
    }
    try {
      const headers = { Accept: "application/json" };
      const sig = args.payment_signature || process.env.X402_PAYMENT_SIGNATURE;
      if (sig) headers["PAYMENT-SIGNATURE"] = sig;
      const resp = await fetch(`${BASE_URL}/v1/domain/${encodeURIComponent(args.domain)}`, { headers });
      const body = JSON.parse(await resp.text());
      const out = {
        status: resp.status,
        payment_required_header: resp.headers.get("PAYMENT-REQUIRED"),
        payment_response_header: resp.headers.get("PAYMENT-RESPONSE"),
        body,
      };
      return send({ jsonrpc: "2.0", id, result: { content: [{ type: "text", text: JSON.stringify(out, null, 2) }] } });
    } catch (err) {
      return send({ jsonrpc: "2.0", id, result: { isError: true, content: [{ type: "text", text: String(err?.message || err) }] } });
    }
  }
  if (id !== undefined) {
    send({ jsonrpc: "2.0", id, error: { code: -32601, message: `Unsupported method: ${method}` } });
  }
});
