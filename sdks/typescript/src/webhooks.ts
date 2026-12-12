import { createHmac, timingSafeEqual } from "node:crypto";

function decodeWebhookSecret(secret: string): Buffer {
  if (secret.startsWith("whsec_")) {
    return Buffer.from(secret.slice(6), "base64");
  }
  return Buffer.from(secret, "utf8");
}

/** Bounded in-memory `webhook-id` deduplication cache to reject replays within the signature window. */
export class WebhookReplayCache {
  private readonly seen = new Map<string, number>();
  private readonly maxEntries: number;

  constructor(maxEntries = 10_000) {
    this.maxEntries = Math.max(16, maxEntries);
  }

  /** Returns `true` if `msgId` is fresh (and records it), or `false` if replayed within TTL. */
  checkAndRecord(msgId: string, ttlSeconds = 300, nowMs = Date.now()): boolean {
    if (this.seen.size >= this.maxEntries) {
      for (const [k, exp] of this.seen) {
        if (exp <= nowMs) {
          this.seen.delete(k);
        }
      }
      if (this.seen.size >= this.maxEntries) {
        const dropCount = Math.max(1, Math.floor(this.maxEntries / 10));
        let i = 0;
        for (const k of this.seen.keys()) {
          this.seen.delete(k);
          if (++i >= dropCount) break;
        }
      }
    }
    const existingExp = this.seen.get(msgId);
    if (existingExp !== undefined && existingExp > nowMs) {
      return false;
    }
    this.seen.set(msgId, nowMs + Math.max(1, ttlSeconds) * 1000);
    return true;
  }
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

/**
 * Verify `webhook-id`, `webhook-timestamp`, and `webhook-signature` headers in constant time.
 * Defaults `toleranceSecs` to `300` when `<= 0` or non-finite. Pass a `WebhookReplayCache`
 * to deduplicate `msgId` and block replays within the tolerance window.
 */
export function verifyStandardWebhook(
  secret: string,
  msgId: string,
  timestampSecs: number,
  payload: string,
  signatureHeader: string,
  toleranceSecs = 300,
  nowSecs = Math.floor(Date.now() / 1000),
  replayCache?: WebhookReplayCache,
): boolean {
  const effectiveTolerance =
    Number.isFinite(toleranceSecs) && toleranceSecs > 0 ? toleranceSecs : 300;
  if (Math.abs(nowSecs - timestampSecs) > effectiveTolerance) {
    return false;
  }
  const expected = signStandardWebhook(secret, msgId, timestampSecs, payload).slice(3);
  const expectedBuf = Buffer.from(expected, "utf8");

  let matched = false;
  for (const part of signatureHeader.split(/\s+/)) {
    if (!part.startsWith("v1,")) continue;
    const candidateBuf = Buffer.from(part.slice(3), "utf8");
    if (
      candidateBuf.length === expectedBuf.length &&
      timingSafeEqual(candidateBuf, expectedBuf)
    ) {
      matched = true;
      break;
    }
  }
  if (!matched) {
    return false;
  }
  if (replayCache && !replayCache.checkAndRecord(msgId, effectiveTolerance, nowSecs * 1000)) {
    return false;
  }
  return true;
}
