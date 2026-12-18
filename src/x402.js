/**
 * Zero-dependency x402 v2 payment gate for Cloudflare Workers.
 * Emits full x402 v2 challenge in both PAYMENT-REQUIRED header and JSON body.
 */

export const NETWORK_ASSETS = {
  "eip155:8453": {
    asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    name: "USD Coin",
    version: "2",
  },
  "eip155:84532": {
    asset: "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
    name: "USDC",
    version: "2",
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

export function buildPaymentRequired({ requestUrl, description, amountAtomic, env, outputExample, serviceName, tags }) {
  const network = env.X402_NETWORK || "eip155:8453";
  const assetCfg = NETWORK_ASSETS[network];
  if (!assetCfg) throw new Error(`Unsupported X402_NETWORK: ${network}`);
  const payTo = env.X402_PAY_TO;
  if (!payTo || !/^0x[0-9a-fA-F]{40}$/.test(payTo)) {
    throw new Error("Missing or invalid receive-only X402_PAY_TO address");
  }

  const requirement = {
    scheme: "exact",
    network,
    amount: String(amountAtomic),
    asset: assetCfg.asset,
    payTo,
    maxTimeoutSeconds: 300,
    extra: { name: assetCfg.name, version: assetCfg.version },
  };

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
    accepts: [requirement],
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
  return { doc, requirement };
}

export async function enforceX402(request, env, routeCfg, handler) {
  const { doc, requirement } = buildPaymentRequired({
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
    return new Response(JSON.stringify({ error: "invalid_payment_signature_encoding" }), {
      status: 400,
      headers: { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*" },
    });
  }

  if (env.X402_TEST_MODE === "1" && paymentPayload?.payload?.signature === "0xTEST_VALID") {
    const bodyResp = await handler();
    const settlement = {
      success: true,
      transaction: "0x" + "0".repeat(63) + "1",
      network: requirement.network,
      payer: paymentPayload?.payload?.authorization?.from || "0x0000000000000000000000000000000000000000",
    };
    const outHeaders = new Headers(bodyResp.headers);
    outHeaders.set("PAYMENT-RESPONSE", toBase64Json(settlement));
    outHeaders.set("Access-Control-Expose-Headers", "PAYMENT-REQUIRED, PAYMENT-RESPONSE");
    return new Response(bodyResp.body, { status: bodyResp.status, headers: outHeaders });
  }

  const facilitatorBase = (env.FACILITATOR_URL || "https://api.cdp.coinbase.com/platform/v2/x402").replace(/\/+$/, "");
  const payloadBody = JSON.stringify({
    x402Version: 2,
    paymentPayload,
    paymentRequirements: requirement,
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
    return new Response(JSON.stringify({ ...doc, error: "facilitator_verify_error", status: verifyResp.status }), {
      status: 402,
      headers: {
        "Content-Type": "application/json",
        "Access-Control-Allow-Origin": "*",
        "PAYMENT-REQUIRED": toBase64Json(doc),
        "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE",
      },
    });
  }
  if (!verifyJson.isValid) {
    return new Response(
      JSON.stringify({ ...doc, error: "payment_invalid", reason: verifyJson.invalidReason || "rejected" }),
      {
        status: 402,
        headers: {
          "Content-Type": "application/json",
          "Access-Control-Allow-Origin": "*",
          "PAYMENT-REQUIRED": toBase64Json(doc),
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
