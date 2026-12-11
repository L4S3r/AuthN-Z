package dev.authnz;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Base64;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** Standard Webhooks HMAC-SHA256 signing & constant-time verification. */
public final class WebhookVerifier {
    private WebhookVerifier() {}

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

    public static boolean verify(
        String secret,
        String msgId,
        long timestampSecs,
        String payload,
        String signatureHeader,
        long toleranceSecs,
        Long nowSecs
    ) {
        long now = nowSecs != null ? nowSecs : Instant.now().getEpochSecond();
        if (toleranceSecs > 0 && Math.abs(now - timestampSecs) > toleranceSecs) {
            return false;
        }
        try {
            byte[] expected = sign(secret, msgId, timestampSecs, payload)
                .substring(3)
                .getBytes(StandardCharsets.UTF_8);
            for (String part : signatureHeader.trim().split("\\s+")) {
                if (part.startsWith("v1,")) {
                    byte[] cand = part.substring(3).getBytes(StandardCharsets.UTF_8);
                    if (MessageDigest.isEqual(cand, expected)) {
                        return true;
                    }
                }
            }
            return false;
        } catch (Exception e) {
            return false;
        }
    }
}
