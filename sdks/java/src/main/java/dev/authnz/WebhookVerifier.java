package dev.authnz;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** Standard Webhooks HMAC-SHA256 signing & constant-time verification with replay deduplication. */
public final class WebhookVerifier {
    private WebhookVerifier() {}

    /** Bounded in-memory `webhook-id` deduplication cache to reject replays within the tolerance window. */
    public static final class ReplayCache {
        private final Map<String, Long> seen = new ConcurrentHashMap<>();
        private final int maxEntries;

        public ReplayCache() {
            this(10_000);
        }

        public ReplayCache(int maxEntries) {
            this.maxEntries = Math.max(16, maxEntries);
        }

        public synchronized boolean checkAndRecord(String msgId, long ttlSecs, long nowSecs) {
            if (msgId == null || msgId.isEmpty()) {
                return true;
            }
            long ttl = ttlSecs > 0 ? ttlSecs : 300;
            if (seen.size() >= maxEntries) {
                seen.entrySet().removeIf(e -> e.getValue() <= nowSecs);
                if (seen.size() >= maxEntries) {
                    seen.clear();
                }
            }
            Long existingExp = seen.get(msgId);
            if (existingExp != null && existingExp > nowSecs) {
                return false;
            }
            seen.put(msgId, nowSecs + ttl);
            return true;
        }
    }

    private static byte[] decodeSecret(String secret) {
        if (secret.startsWith("whsec_")) {
            return Base64.getDecoder().decode(secret.substring(6));
        }
        return secret.getBytes(StandardCharsets.UTF_8);
    }

    public static String sign(String secret, String msgId, long timestampSecs, String payload) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(decodeSecret(secret), "HmacSHA256"));
        byte[] digest = mac.doFinal((msgId + "." + timestampSecs + "." + payload).getBytes(StandardCharsets.UTF_8));
        return "v1," + Base64.getEncoder().encodeToString(digest);
    }

    /**
     * Verify a Standard Webhooks signature. Passing `toleranceSecs <= 0` defaults to `300` seconds
     * (never disables the replay window).
     */
    public static boolean verify(
        String secret,
        String msgId,
        long timestampSecs,
        String payload,
        String signatureHeader,
        long toleranceSecs,
        Long nowSecs
    ) {
        return verify(secret, msgId, timestampSecs, payload, signatureHeader, toleranceSecs, nowSecs, null);
    }

    public static boolean verify(
        String secret,
        String msgId,
        long timestampSecs,
        String payload,
        String signatureHeader,
        long toleranceSecs,
        Long nowSecs,
        ReplayCache replayCache
    ) {
        long effectiveTolerance = toleranceSecs > 0 ? toleranceSecs : 300L;
        long now = nowSecs != null ? nowSecs : Instant.now().getEpochSecond();
        if (Math.abs(now - timestampSecs) > effectiveTolerance) {
            return false;
        }
        try {
            byte[] expected = sign(secret, msgId, timestampSecs, payload)
                .substring(3)
                .getBytes(StandardCharsets.UTF_8);
            boolean matched = false;
            for (String part : signatureHeader.trim().split("\\s+")) {
                if (part.startsWith("v1,")) {
                    byte[] cand = part.substring(3).getBytes(StandardCharsets.UTF_8);
                    if (MessageDigest.isEqual(cand, expected)) {
                        matched = true;
                        break;
                    }
                }
            }
            if (!matched) {
                return false;
            }
            return replayCache == null || replayCache.checkAndRecord(msgId, effectiveTolerance, now);
        } catch (Exception e) {
            return false;
        }
    }
}
