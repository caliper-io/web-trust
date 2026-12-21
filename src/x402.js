/**
 * Multi-chain x402 v2 (+ v1 header compat) payment gate for Cloudflare Workers.
 * Settles USDC across Base, Solana, Arbitrum, and Polygon via Coinbase CDP Facilitator.
 */

export const NETWORK_ASSETS = {
  "eip155:8453": {
    kind: "evm",
    v1Name: "base",
    asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    extra: { name: "USD Coin", version: "2" },
  },
  "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp": {
    kind: "solana",
    v1Name: "solana",
    asset: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
    extra: { feePayer: "BENrLoUbndxoNMUS5JXApGMtNykLjFXXixMtpDwDR9SP" },
  },
  "eip155:42161": {
    kind: "evm",
    v1Name: "arbitrum",
    asset: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
    extra: { name: "USD Coin", version: "2" },
  },
  "eip155:137": {
    kind: "evm",
    v1Name: "polygon",
    asset: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
    extra: { name: "USD Coin", version: "2" },
  },
  "eip155:84532": {
    kind: "evm",
    v1Name: "base-sepolia",
    asset: "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
    extra: { name: "USDC", version: "2" },
  },
};

function toBase64Json(obj) {
  const bytes = new TextEncoder().encode(JSON.stringify(obj));
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function fromBase64Json(b64) {
  const bin = atob(b64.trim());
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return JSON.parse(new TextDecoder().decode(bytes));
}

function base64UrlEncode(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function decodePemToDer(pem) {
  const cleaned = pem
    .replace(/\\n/g, "\n")
    .replace(/-----BEGIN [A-Z ]+-----/g, "")
    .replace(/-----END [A-Z ]+-----/g, "")
    .replace(/\s+/g, "");
  const bin = atob(cleaned);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
}

async function buildFacilitatorHeaders(env, method, pathOnly) {
  const headers = { "Content-Type": "application/json" };
  if (env.CDP_API_KEY_ID && env.CDP_API_KEY_SECRET) {
    try {
      const now = Math.floor(Date.now() / 1000);
      const nonceBytes = crypto.getRandomValues(new Uint8Array(16));
      const nonce = Array.from(nonceBytes, (b) => b.toString(16).padStart(2, "0")).join("");
      const host = new URL(env.FACILITATOR_URL).host;
      const header = { alg: "ES256", kid: env.CDP_API_KEY_ID, typ: "JWT", nonce };
      const payload = {
        sub: env.CDP_API_KEY_ID,
        iss: "cdp",
        nbf: now,
        exp: now + 120,
        uri: `${method.toUpperCase()} ${host}${pathOnly}`,
      };
      const enc = new TextEncoder();
      const signingInput = `${base64UrlEncode(enc.encode(JSON.stringify(header)))}.${base64UrlEncode(
        enc.encode(JSON.stringify(payload))
      )}`;
      const key = await crypto.subtle.importKey(
        "pkcs8",
        decodePemToDer(env.CDP_API_KEY_SECRET),
        { name: "ECDSA", namedCurve: "P-256" },
        false,
        ["sign"]
      );
      const sig = await crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-256" },
        key,
        enc.encode(signingInput)
      );
      headers.Authorization = `Bearer ${signingInput}.${base64UrlEncode(new Uint8Array(sig))}`;
    } catch {
      headers.Authorization = `Bearer ${env.CDP_API_KEY_SECRET}`;
    }
  }
  return headers;
}

export function buildActiveAccepts(amountAtomic, env) {
  const primaryNet = env.X402_NETWORK || "eip155:8453";
  const evmPayTo = env.X402_PAY_TO;
  const solPayTo = env.X402_SOLANA_PAY_TO || "";
  if (!evmPayTo || !/^0x[0-9a-fA-F]{40}$/.test(evmPayTo)) {
    throw new Error("Missing or invalid receive-only X402_PAY_TO address");
  }

  // Always list primary EVM Base option first so strict Base clients pick accepts[0] cleanly
  const chains = primaryNet === "eip155:84532"
    ? ["eip155:84532"]
    : [
        "eip155:8453",
        ...(solPayTo ? ["solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"] : []),
        "eip155:42161",
        "eip155:137",
      ];

  return chains.map((net) => {
    const cfg = NETWORK_ASSETS[net];
    const payTo = cfg.kind === "solana" ? solPayTo : evmPayTo;
    return {
      scheme: "exact",
      network: net,
      amount: String(amountAtomic),
      asset: cfg.asset,
      payTo,
      maxTimeoutSeconds: 300,
      extra: { ...cfg.extra },
    };
  });
}

export function buildPaymentRequired({ requestUrl, description, amountAtomic, env, outputExample, serviceName, tags }) {
  const accepts = buildActiveAccepts(amountAtomic, env);
  const doc = {
    x402Version: 2,
    error: "Payment required",
    resource: {
      url: requestUrl,
      description,
      mimeType: "application/json",
      ...(serviceName ? { serviceName } : {}),
      ...(tags ? { tags } : {}),
    },
    accepts,
    extensions: {
      bazaar: {
        info: {
          input: { type: "http", method: "GET" },
          output: { type: "json", example: outputExample || { ok: true } },
        },
        schema: {
          type: "object",
          properties: {
            input: {
              type: "object",
              properties: { type: { type: "string", const: "http" }, method: { type: "string", const: "GET" } },
              required: ["type", "method"],
            },
            output: { type: "object" },
          },
          required: ["input"],
        },
      },
    },
  };
  return { doc, accepts };
}

function matchRequirement(accepts, paymentPayload, requestUrl, description) {
  const pVer = Number(paymentPayload?.x402Version || 2);
  const targetNet = paymentPayload?.accepted?.network || paymentPayload?.network || "";
  if (pVer === 1) {
    const found = accepts.find((a) => NETWORK_ASSETS[a.network]?.v1Name === targetNet || a.network === targetNet) || accepts[0];
    const cfg = NETWORK_ASSETS[found.network];
    return {
      x402Version: 1,
      requirement: {
        scheme: "exact",
        network: cfg.v1Name,
        maxAmountRequired: found.amount,
        resource: requestUrl,
        description,
        mimeType: "application/json",
        payTo: found.payTo,
        maxTimeoutSeconds: found.maxTimeoutSeconds,
        asset: found.asset,
        extra: found.extra,
      },
    };
  }
  const found = accepts.find((a) => a.network === targetNet) || accepts[0];
  return { x402Version: 2, requirement: found };
}

export async function enforceX402(request, env, routeCfg, handler) {
  const { doc, accepts } = buildPaymentRequired({
    requestUrl: request.url,
    description: routeCfg.description,
    amountAtomic: routeCfg.amountAtomic,
    env,
    outputExample: routeCfg.outputExample,
    serviceName: routeCfg.serviceName || "caliper-hub",
    tags: routeCfg.tags || [],
  });

  const sigHeader =
    request.headers.get("PAYMENT-SIGNATURE") || request.headers.get("X-PAYMENT");

  if (!sigHeader) {
    return new Response(JSON.stringify(doc), {
      status: 402,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Access-Control-Allow-Origin": "*",
        "PAYMENT-REQUIRED": toBase64Json(doc),
        "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE",
      },
    });
  }

  let paymentPayload;
  try {
    paymentPayload = fromBase64Json(sigHeader);
  } catch {
    const errDoc = { ...doc, error: "invalid_payment_signature_encoding" };
    return new Response(JSON.stringify(errDoc), {
      status: 402,
      headers: {
        "Content-Type": "application/json",
        "Access-Control-Allow-Origin": "*",
        "PAYMENT-REQUIRED": toBase64Json(errDoc),
        "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE",
      },
    });
  }

  const matched = matchRequirement(accepts, paymentPayload, request.url, routeCfg.description);

  if (env.X402_TEST_MODE === "1" && paymentPayload?.payload?.signature === "0xTEST_VALID") {
    const bodyResp = await handler();
    const settlement = {
      success: true,
      transaction: "0x" + "0".repeat(63) + "1",
      network: matched.requirement.network,
      payer: paymentPayload?.payload?.authorization?.from || "0x0000000000000000000000000000000000000000",
    };
    const outHeaders = new Headers(bodyResp.headers);
    outHeaders.set("PAYMENT-RESPONSE", toBase64Json(settlement));
    outHeaders.set("Access-Control-Expose-Headers", "PAYMENT-REQUIRED, PAYMENT-RESPONSE");
    return new Response(bodyResp.body, { status: bodyResp.status, headers: outHeaders });
  }

  const facilitatorBase = (env.FACILITATOR_URL || "https://api.cdp.coinbase.com/platform/v2/x402").replace(/\/+$/, "");
  const payloadBody = JSON.stringify({
    x402Version: matched.x402Version,
    paymentPayload,
    paymentRequirements: matched.requirement,
  });

  const verifyUrl = `${facilitatorBase}/verify`;
  const verifyResp = await fetch(verifyUrl, {
    method: "POST",
    headers: await buildFacilitatorHeaders(env, "POST", new URL(verifyUrl).pathname),
    body: payloadBody,
  });

  let verifyJson = {};
  try {
    verifyJson = await verifyResp.json();
  } catch {
    verifyJson = {};
  }
  if (!verifyResp.ok && verifyJson.isValid === undefined) {
    const errDoc = { ...doc, error: "facilitator_verify_error", status: verifyResp.status };
    return new Response(JSON.stringify(errDoc), {
      status: 402,
      headers: {
        "Content-Type": "application/json",
        "Access-Control-Allow-Origin": "*",
        "PAYMENT-REQUIRED": toBase64Json(errDoc),
        "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE",
      },
    });
  }
  if (!verifyJson.isValid) {
    const invalidDoc = {
      ...doc,
      error: verifyJson.invalidReason ? `payment_invalid: ${verifyJson.invalidReason}` : "payment_invalid",
      reason: verifyJson.invalidReason || "rejected",
    };
    return new Response(
      JSON.stringify(invalidDoc),
      {
        status: 402,
        headers: {
          "Content-Type": "application/json",
          "Access-Control-Allow-Origin": "*",
          "PAYMENT-REQUIRED": toBase64Json(invalidDoc),
          "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE",
        },
      }
    );
  }

  // Execute upstream handler before settling so 4xx/5xx responses never charge callers
  const upstreamResp = await handler();
  if (!upstreamResp.ok) {
    return upstreamResp;
  }

  const settleUrl = `${facilitatorBase}/settle`;
  const settleResp = await fetch(settleUrl, {
    method: "POST",
    headers: await buildFacilitatorHeaders(env, "POST", new URL(settleUrl).pathname),
    body: payloadBody,
  });

  if (!settleResp.ok) {
    return new Response(JSON.stringify({ error: "settlement_failed", status: settleResp.status }), {
      status: 402,
      headers: { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*" },
    });
  }

  const settlement = await settleResp.json();
  if (settlement.success === false) {
    return new Response(JSON.stringify({ error: "settlement_rejected", detail: settlement }), {
      status: 402,
      headers: { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*" },
    });
  }

  const outHeaders = new Headers(upstreamResp.headers);
  outHeaders.set("PAYMENT-RESPONSE", toBase64Json(settlement));
  outHeaders.set("Access-Control-Expose-Headers", "PAYMENT-REQUIRED, PAYMENT-RESPONSE");
  return new Response(upstreamResp.body, { status: upstreamResp.status, headers: outHeaders });
}
