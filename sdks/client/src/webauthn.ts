import type {
  BrowserAssertionCredentialJson,
  BrowserRegistrationCredentialJson,
  WebAuthnAuthenticateOptionsPayload,
  WebAuthnRegisterOptionsPayload,
} from "./types.ts";

/**
 * Decode an RFC 4648 base64url string (with or without padding) into a `Uint8Array`.
 * Uses pure Web Platform APIs (`atob`) — zero Node.js `Buffer` dependencies.
 */
export function base64UrlToUint8Array(input: string): Uint8Array {
  const normalized = input.replace(/-/g, "+").replace(/_/g, "/");
  const padLen = (4 - (normalized.length % 4)) % 4;
  const padded = normalized + "=".repeat(padLen);
  const binary = globalThis.atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

/**
 * Encode an `ArrayBuffer` or `Uint8Array` into an unpadded RFC 4648 base64url string.
 */
export function bufferToBase64Url(input: ArrayBuffer | ArrayBufferView): string {
  const bytes =
    input instanceof ArrayBuffer
      ? new Uint8Array(input)
      : new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...chunk);
  }
  return globalThis.btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

/**
 * Returns `true` when the current environment exposes the W3C WebAuthn browser API.
 */
export function isWebAuthnSupported(): boolean {
  return (
    typeof globalThis.PublicKeyCredential !== "undefined" &&
    typeof globalThis.navigator !== "undefined" &&
    typeof globalThis.navigator.credentials?.create === "function" &&
    typeof globalThis.navigator.credentials?.get === "function"
  );
}

/**
 * Returns `true` when the browser supports Passkey Conditional UI (autofill mediation).
 */
export async function isConditionalMediationAvailable(): Promise<boolean> {
  if (!isWebAuthnSupported()) {
    return false;
  }
  const pkc = globalThis.PublicKeyCredential as unknown as {
    isConditionalMediationAvailable?: () => Promise<boolean>;
  };
  if (typeof pkc.isConditionalMediationAvailable !== "function") {
    return false;
  }
  try {
    return Boolean(await pkc.isConditionalMediationAvailable());
  } catch {
    return false;
  }
}

/**
 * Convert Auth N&Z's JSON registration options into browser `PublicKeyCredentialCreationOptions`.
 */
export function prepareRegistrationOptions(
  serverOptions: WebAuthnRegisterOptionsPayload,
): PublicKeyCredentialCreationOptions {
  const src =
    (serverOptions.publicKey as unknown as WebAuthnRegisterOptionsPayload | undefined) ??
    serverOptions;

  return {
    rp: {
      id: src.rp.id,
      name: src.rp.name,
    },
    user: {
      id: toArrayBuffer(base64UrlToUint8Array(src.user.id)),
      name: src.user.name,
      displayName: src.user.displayName,
    },
    challenge: toArrayBuffer(base64UrlToUint8Array(src.challenge)),
    timeout: src.timeout ?? 60_000,
    attestation: src.attestation ?? "none",
    pubKeyCredParams: src.pubKeyCredParams.map((p) => ({
      type: "public-key",
      alg: p.alg,
    })),
    excludeCredentials: (src.excludeCredentials ?? []).map((cred) => ({
      type: "public-key",
      id: toArrayBuffer(base64UrlToUint8Array(cred.id)),
      ...(cred.transports ? { transports: cred.transports } : {}),
    })),
    ...(src.authenticatorSelection ? { authenticatorSelection: src.authenticatorSelection } : {}),
  };
}

/**
 * Convert Auth N&Z's JSON authentication options into browser `PublicKeyCredentialRequestOptions`.
 */
export function prepareAuthenticationOptions(
  serverOptions: WebAuthnAuthenticateOptionsPayload,
): PublicKeyCredentialRequestOptions {
  const src =
    (serverOptions.publicKey as unknown as WebAuthnAuthenticateOptionsPayload | undefined) ??
    serverOptions;

  return {
    challenge: toArrayBuffer(base64UrlToUint8Array(src.challenge)),
    timeout: src.timeout ?? 60_000,
    ...(src.rpId ? { rpId: src.rpId } : {}),
    allowCredentials: (src.allowCredentials ?? []).map((cred) => ({
      type: "public-key",
      id: toArrayBuffer(base64UrlToUint8Array(cred.id)),
      ...(cred.transports ? { transports: cred.transports } : {}),
    })),
    ...(src.userVerification ? { userVerification: src.userVerification } : {}),
  };
}

/**
 * Serialize a browser `PublicKeyCredential` from `navigator.credentials.create()` into
 * W3C WebAuthn Level 3 JSON accepted directly by `POST /auth/webauthn/register/verify`.
 */
export function serializeRegistrationCredential(
  credential: PublicKeyCredential,
  deviceLabel?: string,
): BrowserRegistrationCredentialJson {
  const resp = credential.response as AuthenticatorAttestationResponse;
  const transports =
    typeof resp.getTransports === "function" ? resp.getTransports() : undefined;
  const rawId = bufferToBase64Url(credential.rawId);

  return {
    id: credential.id || rawId,
    rawId,
    type: "public-key",
    ...(deviceLabel ? { device_label: deviceLabel } : {}),
    response: {
      clientDataJSON: bufferToBase64Url(resp.clientDataJSON),
      attestationObject: bufferToBase64Url(resp.attestationObject),
      ...(transports && transports.length > 0 ? { transports } : {}),
    },
  };
}

/**
 * Serialize a browser `PublicKeyCredential` from `navigator.credentials.get()` into
 * W3C WebAuthn Level 3 JSON accepted directly by `POST /auth/webauthn/authenticate/verify`.
 */
export function serializeAuthenticationCredential(
  credential: PublicKeyCredential,
  identifier?: string,
): BrowserAssertionCredentialJson {
  const resp = credential.response as AuthenticatorAssertionResponse;
  const rawId = bufferToBase64Url(credential.rawId);

  return {
    id: credential.id || rawId,
    rawId,
    type: "public-key",
    ...(identifier ? { identifier } : {}),
    response: {
      clientDataJSON: bufferToBase64Url(resp.clientDataJSON),
      authenticatorData: bufferToBase64Url(resp.authenticatorData),
      signature: bufferToBase64Url(resp.signature),
      userHandle: resp.userHandle ? bufferToBase64Url(resp.userHandle) : null,
    },
  };
}

/**
 * Execute browser `navigator.credentials.create()` using Auth N&Z registration options
 * and return the W3C Level 3 JSON payload ready for `POST /auth/webauthn/register/verify`.
 */
export async function createPasskeyCredential(
  serverOptions: WebAuthnRegisterOptionsPayload,
  opts?: {
    deviceLabel?: string;
    signal?: AbortSignal;
    credentialsContainer?: CredentialsContainer;
  },
): Promise<BrowserRegistrationCredentialJson> {
  const container = opts?.credentialsContainer ?? globalThis.navigator?.credentials;
  if (!container || typeof container.create !== "function") {
    throw new Error("WebAuthn navigator.credentials.create() is not available in this environment.");
  }
  const publicKey = prepareRegistrationOptions(serverOptions);
  const created = await container.create({
    publicKey,
    ...(opts?.signal ? { signal: opts.signal } : {}),
  });
  if (!created || created.type !== "public-key") {
    throw new Error("Passkey registration was cancelled or returned no public-key credential.");
  }
  return serializeRegistrationCredential(created as PublicKeyCredential, opts?.deviceLabel);
}

/**
 * Execute browser `navigator.credentials.get()` using Auth N&Z authentication options
 * and return the W3C Level 3 JSON payload ready for `POST /auth/webauthn/authenticate/verify`.
 */
export async function getPasskeyAssertion(
  serverOptions: WebAuthnAuthenticateOptionsPayload,
  opts?: {
    identifier?: string;
    mediation?: CredentialMediationRequirement;
    signal?: AbortSignal;
    credentialsContainer?: CredentialsContainer;
  },
): Promise<BrowserAssertionCredentialJson> {
  const container = opts?.credentialsContainer ?? globalThis.navigator?.credentials;
  if (!container || typeof container.get !== "function") {
    throw new Error("WebAuthn navigator.credentials.get() is not available in this environment.");
  }
  const publicKey = prepareAuthenticationOptions(serverOptions);
  const assertion = await container.get({
    publicKey,
    ...(opts?.mediation ? { mediation: opts.mediation } : {}),
    ...(opts?.signal ? { signal: opts.signal } : {}),
  });
  if (!assertion || assertion.type !== "public-key") {
    throw new Error("Passkey sign-in was cancelled or returned no public-key assertion.");
  }
  return serializeAuthenticationCredential(assertion as PublicKeyCredential, opts?.identifier);
}
