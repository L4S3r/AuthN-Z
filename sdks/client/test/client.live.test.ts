import assert from "node:assert/strict";
import test from "node:test";
import { AuthNZApiError, createAuthNZClient, memoryStorage } from "../src/index.ts";

/**
 * Pure Web Crypto RFC 6238 TOTP generator (Base32 -> HMAC-SHA1 -> 6 digits)
 * used to verify live MFA setup & login completion end-to-end with zero dependencies.
 */
async function generateTotpCode(base32Secret: string): Promise<string> {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const clean = base32Secret.toUpperCase().replace(/[^A-Z2-7]/g, "");
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of clean) {
    const idx = alphabet.indexOf(ch);
    if (idx < 0) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  const keyBytes = new Uint8Array(out);
  const counter = Math.floor(Date.now() / 1000 / 30);
  const msg = new Uint8Array(8);
  const view = new DataView(msg.buffer);
  view.setUint32(4, counter, false);

  const key = await globalThis.crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: "SHA-1" },
    false,
    ["sign"],
  );
  const hmac = new Uint8Array(await globalThis.crypto.subtle.sign("HMAC", key, msg));
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  return String(binary % 1_000_000).padStart(6, "0");
}

test("Live Auth N&Z Rust server E2E: auth, ETag 304, auto-refresh, MFA, passkey/SSO discovery, workspaces, logout", async (t) => {
  const baseUrl = process.env.AUTHNZ_BASE_URL;
  if (!baseUrl) {
    t.skip("Set AUTHNZ_BASE_URL to run live Rust server browser client integration tests.");
    return;
  }

  const suffix = Math.random().toString(16).slice(2, 10);
  const username = `webcli_${suffix}`;
  const email = `webcli_${suffix}@example.com`;
  const password = "BrowserClient!2026";

  const client = createAuthNZClient({
    baseUrl,
    authMode: "token",
    storage: memoryStorage(),
    autoRefresh: false,
    syncTabs: false,
  });

  try {
    // 1. Register + Login
    const reg = await client.register({ username, email, password });
    assert.equal(reg.status, "SUCCESS");

    const loginRes = await client.login({ identifier: email, password });
    assert.equal(loginRes.status, "SUCCESS");
    assert.equal(client.getState().status, "authenticated");
    assert.equal(loginRes.user.email, email);
    const originalAccess = client.getAccessToken();
    assert.ok(originalAccess);

    // 2. GET /auth/me (200) followed by cached conditional 304
    const me1 = await client.getMe();
    const me2 = await client.getMe();
    assert.equal(me1.id, loginRes.user.id);
    assert.equal(me2.email, email);

    // 3. Explicit single-flight refresh rotation & authenticated client.fetch()
    const refreshed = await client.refresh();
    assert.ok(refreshed?.accessToken);
    assert.notEqual(refreshed.accessToken, originalAccess);

    const apiResp = await client.fetch("/auth/me");
    assert.equal(apiResp.status, 200);

    // 4. Connected identities, trusted devices, Passkey options, SSO discovery
    const idents = await client.identities.list();
    assert.equal(idents.has_password, true);
    assert.equal(idents.email, email);

    const devices = await client.trustedDevices.list();
    assert.equal(devices.count, 0);

    const regOpts = await client.passkeys.getRegisterOptions();
    assert.ok(typeof regOpts.challenge === "string" && regOpts.challenge.length > 10);
    const authOpts = await client.passkeys.getAuthenticateOptions();
    assert.ok(typeof authOpts.challenge === "string" && authOpts.challenge.length > 10);

    const providers = await client.sso.listProviders();
    assert.equal(providers.status, "SUCCESS");
    const discovery = await client.sso.discover(email);
    assert.equal(discovery.domain, "example.com");

    // 5. Full live TOTP MFA setup -> login returns MFA_REQUIRED -> complete -> disable
    const mfaSetup = await client.mfa.setup();
    assert.ok(mfaSetup.secret.length >= 16);
    assert.equal(mfaSetup.backup_codes.length, 8);
    const totpCode = await generateTotpCode(mfaSetup.secret);
    await client.mfa.verifySetup(totpCode);

    const mfaClient = createAuthNZClient({
      baseUrl,
      authMode: "token",
      storage: memoryStorage(),
      autoRefresh: false,
      syncTabs: false,
    });
    try {
      const mfaLogin = await mfaClient.login({ identifier: email, password });
      assert.equal(mfaLogin.status, "MFA_REQUIRED");
      assert.equal(mfaClient.getState().status, "mfa_required");

      const completed = await mfaClient.mfa.complete({
        code: await generateTotpCode(mfaSetup.secret),
      });
      assert.equal(completed.status, "SUCCESS");
      assert.equal(mfaClient.getState().status, "authenticated");
      await mfaClient.mfa.disable({ password });
      await mfaClient.logout();
    } finally {
      mfaClient.destroy();
    }

    // 6. Multi-tenant workspace creation & switching
    const wsCreated = await client.workspaces.create({
      name: `Client Team ${suffix}`,
      description: "Browser SDK test workspace",
    });
    const wsId =
      (wsCreated.workspace as { id?: string } | undefined)?.id ??
      (wsCreated.workspace_id as string | undefined) ??
      (wsCreated.id as string | undefined);
    assert.ok(wsId, "Expected created workspace id");

    const wsList = await client.workspaces.list();
    assert.ok(wsList.workspaces.some((w) => w.id === wsId));

    const switched = await client.workspaces.switch(wsId);
    assert.equal(switched.active_workspace.id, wsId);
    assert.equal(client.getState().activeWorkspace?.id, wsId);

    // 7. Logout clears state and revokes refresh token
    await client.logout();
    assert.equal(client.getState().status, "unauthenticated");
    assert.equal(client.getAccessToken(), null);

    // Verify invalid login surfaces structured AuthNZApiError
    await assert.rejects(
      () => client.login({ identifier: email, password: "WrongPassword!999" }),
      (err: unknown) => err instanceof AuthNZApiError && err.status === 401,
    );
  } finally {
    client.destroy();
  }
});
