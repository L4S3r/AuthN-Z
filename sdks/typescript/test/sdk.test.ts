import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import test from "node:test";
import {
  AuthNZClient,
  JWKSVerifier,
  WebhookReplayCache,
  expressRequireAuth,
  hasRole,
  hasWorkspaceRole,
  signStandardWebhook,
  verifyStandardWebhook,
} from "../src/index.ts";

test("Fail-closed role hierarchy and workspace role checks", () => {
  assert.equal(hasRole(["developer"], "viewer"), true);
  assert.equal(hasRole(["developer"], "admin"), false);
  assert.equal(hasRole(["superadmin"], "admn"), false);
  assert.equal(hasRole(["guest"], "viewer"), false);

  const wsClaims = { roles: ["viewer"], workspace_id: "ws-1", workspace_role: "admin" };
  assert.equal(hasRole(wsClaims.roles, "admin"), false);
  assert.equal(hasWorkspaceRole(wsClaims, "ws-1", "admin"), true);
  assert.equal(hasWorkspaceRole(wsClaims, "ws-1", "editor"), true);
  assert.equal(hasWorkspaceRole(wsClaims, "ws-2", "viewer"), false);
  assert.equal(hasWorkspaceRole(wsClaims, "ws-1", "admn"), false);
  assert.equal(hasWorkspaceRole({ roles: ["superadmin"] }, "ws-2", "admin"), true);

  const dummyVerifier = new JWKSVerifier("http://localhost:8000");
  assert.throws(() => expressRequireAuth({ verifier: dummyVerifier, requiredRole: "admn" }));
  assert.throws(() =>
    expressRequireAuth({ verifier: dummyVerifier, requiredWorkspaceRole: "superadmin" }),
  );
});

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
  // toleranceSecs <= 0 defaults to 300s (never disables replay window)
  assert.equal(verifyStandardWebhook(secret, msgId, ts, payload, sig, 0, ts + 999), false);

  // Replay cache blocks duplicate webhook-id deliveries
  const replay = new WebhookReplayCache();
  assert.equal(verifyStandardWebhook(secret, msgId, ts, payload, sig, 300, ts + 5, replay), true);
  assert.equal(verifyStandardWebhook(secret, msgId, ts, payload, sig, 300, ts + 6, replay), false);
});

test("Wave 4 TS SDK: HTTPS enforcement, JWKS single-flight/cooldown, OKP filter, iss/aud, and introspect option", async () => {
  // 1. HTTPS enforcement for non-loopback hosts
  assert.throws(() => new JWKSVerifier("http://auth.remote.example"), /Insecure HTTP/);
  assert.throws(() => new AuthNZClient({ baseUrl: "http://auth.remote.example" }), /Insecure HTTP/);
  assert.doesNotThrow(() => new JWKSVerifier("http://auth.remote.example", { allowInsecureHttp: true }));
  assert.throws(
    () => expressRequireAuth({ verifier: new JWKSVerifier("https://auth.example.test"), introspect: true }),
    /AuthNZClient/,
  );

  // 2. Single-flight + unknown-kid cooldown + OKP/Ed25519 filter + iss/aud
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const jwk = publicKey.export({ format: "jwk" });
  const rsaPair = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const rsaJwk = rsaPair.publicKey.export({ format: "jwk" });
  let fetchCount = 0;

  const mockFetch: typeof fetch = async () => {
    fetchCount += 1;
    await new Promise((r) => setTimeout(r, 15));
    return new Response(
      JSON.stringify({
        keys: [
          { ...jwk, kid: "ed-k1", alg: "EdDSA", use: "sig" },
          { ...rsaJwk, kid: "rsa-ignored", alg: "RS256", use: "sig" },
        ],
      }),
      { status: 200, headers: { "Content-Type": "application/json" } },
    );
  };

  const makeJwt = (header: Record<string, unknown>, payload: Record<string, unknown>) => {
    const h = Buffer.from(JSON.stringify(header)).toString("base64url");
    const p = Buffer.from(JSON.stringify(payload)).toString("base64url");
    const s = sign(null, Buffer.from(`${h}.${p}`), privateKey).toString("base64url");
    return `${h}.${p}.${s}`;
  };

  const verifier = new JWKSVerifier("https://auth.example.test", {
    issuer: "https://auth.example.test",
    audience: "https://svc-a.example.test",
    minRefreshIntervalSeconds: 60,
    fetch: mockFetch,
  });

  const now = Math.floor(Date.now() / 1000);
  const validTok = makeJwt(
    { alg: "EdDSA", kid: "ed-k1", typ: "JWT" },
    {
      sub: "u-1",
      jti: "j-1",
      iat: now,
      exp: now + 300,
      type: "access",
      iss: "https://auth.example.test",
      aud: "https://svc-a.example.test",
    },
  );

  // 5 concurrent verifications coalesce into 1 JWKS fetch
  const verified = await Promise.all(Array.from({ length: 5 }, () => verifier.verifyAccessToken(validTok)));
  assert.equal(verified.length, 5);
  assert.equal(fetchCount, 1);

  // Unknown kid flood within cooldown triggers 0 extra fetches
  for (let i = 0; i < 5; i += 1) {
    const badKid = makeJwt(
      { alg: "EdDSA", kid: `evil-${i}` },
      { sub: "u-1", jti: "j-x", iat: now, exp: now + 300, type: "access" },
    );
    await assert.rejects(() => verifier.verifyAccessToken(badKid), /Unknown signing key/);
  }
  // Filtered non-OKP key kid is also absent (not imported)
  const rsaKid = makeJwt(
    { alg: "EdDSA", kid: "rsa-ignored" },
    { sub: "u-1", jti: "j-r", iat: now, exp: now + 300, type: "access" },
  );
  await assert.rejects(() => verifier.verifyAccessToken(rsaKid), /Unknown signing key/);
  assert.equal(fetchCount, 1);

  // Wrong audience rejected
  const wrongAud = makeJwt(
    { alg: "EdDSA", kid: "ed-k1" },
    {
      sub: "u-1",
      jti: "j-aud",
      iat: now,
      exp: now + 300,
      type: "access",
      iss: "https://auth.example.test",
      aud: "https://svc-b.example.test",
    },
  );
  await assert.rejects(() => verifier.verifyAccessToken(wrongAud), /audience mismatch/);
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
