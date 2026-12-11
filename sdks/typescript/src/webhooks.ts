import { createHmac, timingSafeEqual } from "node:crypto";

function decodeWebhookSecret(secret: string): Buffer {
  if (secret.startsWith("whsec_")) {
    return Buffer.from(secret.slice(6), "base64");
  }
  return Buffer.from(secret, "utf8");
}

/** Sign a payload according to the Standard Webhooks v1 specification. */
export function signStandardWebhook(
  secret: string,
  msgId: string,
  timestampSecs: number,
  payload: string,
): string {
  const key = decodeWebhookSecret(secret);
  const mac = createHmac("sha256", key);
  mac.update(`${msgId}.${timestampSecs}.${payload}`);
  return `v1,${mac.digest("base64")}`;
}

/** Verify `webhook-id`, `webhook-timestamp`, and `webhook-signature` headers in constant time. */
export function verifyStandardWebhook(
  secret: string,
  msgId: string,
  timestampSecs: number,
  payload: string,
  signatureHeader: string,
  toleranceSecs = 300,
  nowSecs = Math.floor(Date.now() / 1000),
): boolean {
  if (toleranceSecs > 0 && Math.abs(nowSecs - timestampSecs) > toleranceSecs) {
    return false;
  }
  const expected = signStandardWebhook(secret, msgId, timestampSecs, payload).slice(3);
  const expectedBuf = Buffer.from(expected, "utf8");

  for (const part of signatureHeader.split(/\s+/)) {
    if (!part.startsWith("v1,")) continue;
    const candidateBuf = Buffer.from(part.slice(3), "utf8");
    if (
      candidateBuf.length === expectedBuf.length &&
      timingSafeEqual(candidateBuf, expectedBuf)
    ) {
      return true;
    }
  }
  return false;
}
