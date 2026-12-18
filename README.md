# web-trust

Passive public domain audit (SPF, DMARC, CAA, HTTPS security headers, `robots.txt`, `llms.txt`, `security.txt`) over x402 ($0.01 USDC per request on Base).

## Endpoints

- `GET /health` — status
- `GET /.well-known/x402` — manifest and schema
- `GET /v1/domain/:domain` — passive public domain report ($0.01 USDC)

## Usage

```sh
curl -i https://web-trust.caliper-io.workers.dev/v1/domain/cloudflare.com
```

Responds with `402 Payment Required` and a Base64 `PAYMENT-REQUIRED` header (x402 v2). Retry with `PAYMENT-SIGNATURE`.

## MCP Client

```sh
WEB_TRUST_URL=https://web-trust.caliper-io.workers.dev npx @caliper-io/web-trust
```

## Notes & License

Strictly passive public DNS-over-HTTPS and single GET metadata checks. Private/local domains are rejected.
Provided AS-IS, without warranty. MIT License.
