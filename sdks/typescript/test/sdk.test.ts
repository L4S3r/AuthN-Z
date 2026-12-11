import assert from "node:assert/strict";
import test from "node:test";
import {
  AuthNZClient,
  JWKSVerifier,
  expressRequireAuth,
  signStandardWebhook,
  verifyStandardWebhook,
} from "../src/index.ts";

test("Standard Webhooks HMAC-SHA256 signing and verification", () => {
  const secret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
  const msgId = "msg_node_sdk_test";
  const ts = 1700000000;
  const payload = JSON.stringify({ type: "user.created", data: { id: "u-1" } });

  const sig = signStandardWebhook(secret, msgId, ts, payload);
  assert.ok(sig.startsWith("v1,"));
  assert.equal(verifyStandardWebhook(secret, msgId, ts, payload, sig, 300, ts + 20), true);
  assert.equal(verifyStandardWebhook(secret, msgId, ts, payload, sig, 300, ts + 500), false);
  assert.equal(verifyStandardWebhook(secret, msgId, ts, '{"tampered":true}', sig, 300, ts), false);
});

test("Live Auth N&Z Rust server JWKS + Express middleware + Introspection + Authz Check", async (t) => {
  const baseUrl = process.env.AUTHNZ_BASE_URL;
  if (!baseUrl) {
    t.skip("Set AUTHNZ_BASE_URL to run live Rust server SDK integration test.");
    return;
  }

  const suffix = Math.random().toString(16).slice(2, 10);
  const email = `ts_sdk_${suffix}@example.com`;
  const password = "TypeScriptSdk!2026";

  const reg = await fetch(`${baseUrl}/auth/register`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username: `ts_${suffix}`, email, password }),
  });
  assert.equal(reg.status, 201);

  const login = await fetch(`${baseUrl}/auth/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ identifier: email, password }),
  });
  assert.equal(login.status, 200);
  const { access_token: accessToken, user_id: userId } = (await login.json()) as {
    access_token: string;
    user_id: string;
  };

  // 1. Stateless EdDSA JWKS verification
  const verifier = new JWKSVerifier(baseUrl);
  const claims = await verifier.verifyAccessToken(accessToken);
  assert.equal(claims.sub, userId);

  // 2. Express middleware (allow authenticated viewer, deny admin route)
  const mw = expressRequireAuth({ verifier });
  let nextCalled = false;
  const req: { headers: Record<string, string>; authnz?: unknown } = {
    headers: { authorization: `Bearer ${accessToken}` },
  };
  await mw(
    req,
    { status: () => ({ json: () => {} }) },
    () => {
      nextCalled = true;
    },
  );
  assert.equal(nextCalled, true);
  assert.ok(req.authnz);

  let deniedStatus = 0;
  const adminMw = expressRequireAuth({ verifier, requiredRole: "admin" });
  await adminMw(
    { headers: { authorization: `Bearer ${accessToken}` } },
    {
      status: (s) => {
        deniedStatus = s;
        return { json: () => {} };
      },
    },
    () => {},
  );
  assert.equal(deniedStatus, 403);

  // 3. Introspect + Authz check client
  const client = new AuthNZClient({ baseUrl });
  const intro = await client.introspect(accessToken);
  assert.equal(intro.active, true);
  assert.equal(intro.sub, userId);

  const canDelete = await client.checkPermission(accessToken, {
    action: "delete",
    resource_type: "workspaces",
    resource_id: "ws-1",
  });
  assert.equal(canDelete, false);
});
