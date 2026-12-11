# `@l4s3r/authnz-sdk` — TypeScript / Node.js SDK

Zero-dependency TypeScript & Node.js 18+ SDK for the **Auth N&Z v2.0** Rust IAM service:
- **`JWKSVerifier`**: Caches `/.well-known/jwks.json` and verifies EdDSA (Ed25519) access tokens locally using built-in `node:crypto`.
- **`AuthNZClient`**: Calls RFC 7662 `POST /oauth/introspect`, `POST /authz/check`, and `POST /authz/check/batch`.
- **Middleware**: `expressRequireAuth`, `fastifyRequireAuth`, and `authenticateHeaders` returning uniform RFC 7807 error responses.
- **Standard Webhooks**: `signStandardWebhook` & constant-time `verifyStandardWebhook`.

## Usage

```ts
import { AuthNZClient, JWKSVerifier, expressRequireAuth } from "@l4s3r/authnz-sdk";

const verifier = new JWKSVerifier("http://127.0.0.1:8000");
const client = new AuthNZClient({ baseUrl: "http://127.0.0.1:8000" });

app.get("/api/admin", expressRequireAuth({ verifier, client, requiredRole: "admin" }), (req, res) => {
  res.json({ sub: req.authnz?.sub, roles: req.authnz?.roles });
});
```

## Testing

```bash
# Unit test (offline)
node --test test/sdk.test.ts

# Live integration test against Rust `authnz serve`
AUTHNZ_BASE_URL=http://127.0.0.1:8000 node --test test/sdk.test.ts
```
