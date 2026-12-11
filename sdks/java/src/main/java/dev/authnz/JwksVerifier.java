package dev.authnz;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Zero-dependency EdDSA (Ed25519) JWKS verifier using Java 17+ built-in JDK cryptography.
 */
public final class JwksVerifier {
    // RFC 8410 ASN.1 SubjectPublicKeyInfo DER header for a 32-byte Ed25519 public key
    private static final byte[] ED25519_SPKI_PREFIX = new byte[] {
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00
    };

    private final URI jwksUri;
    private final Duration cacheTtl;
    private final HttpClient http;
    private final Map<String, PublicKey> keys = new ConcurrentHashMap<>();
    private volatile Instant expiresAt = Instant.EPOCH;

    public JwksVerifier(String baseUrl) {
        this(baseUrl, Duration.ofMinutes(5));
    }

    public JwksVerifier(String baseUrl, Duration cacheTtl) {
        this.jwksUri = URI.create(baseUrl.replaceAll("/+$", "") + "/.well-known/jwks.json");
        this.cacheTtl = cacheTtl;
        this.http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
    }

    public AuthNZClaims verifyAccessToken(String token) throws Exception {
        String[] parts = token.split("\\.");
        if (parts.length != 3) {
            throw new IllegalArgumentException("Malformed JWT.");
        }

        Map<String, Object> header = MiniJson.parseObject(
            new String(Base64.getUrlDecoder().decode(parts[0]), StandardCharsets.UTF_8)
        );
        String alg = String.valueOf(header.get("alg"));
        if (!"EdDSA".equals(alg)) {
            throw new SecurityException("Unsupported JWT algorithm: " + alg + " (expected EdDSA).");
        }
        String kid = header.get("kid") != null ? String.valueOf(header.get("kid")) : null;

        PublicKey pubKey = resolveKey(kid);
        Signature sig = Signature.getInstance("Ed25519");
        sig.initVerify(pubKey);
        sig.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII));
        byte[] sigBytes = Base64.getUrlDecoder().decode(parts[2]);
        if (!sig.verify(sigBytes)) {
            throw new SecurityException("Invalid JWT Ed25519 signature.");
        }

        Map<String, Object> payload = MiniJson.parseObject(
            new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8)
        );
        long iat = ((Number) payload.get("iat")).longValue();
        long exp = ((Number) payload.get("exp")).longValue();
        String type = String.valueOf(payload.get("type"));

        if (Instant.now().getEpochSecond() >= exp) {
            throw new SecurityException("Token expired.");
        }
        if (!"access".equals(type)) {
            throw new SecurityException("Invalid token type: " + type);
        }

        List<String> roles = new ArrayList<>();
        if (payload.get("roles") instanceof List<?> rawRoles) {
            for (Object r : rawRoles) {
                if (r != null) roles.add(String.valueOf(r));
            }
        }

        return new AuthNZClaims(
            String.valueOf(payload.get("sub")),
            iat,
            exp,
            String.valueOf(payload.get("jti")),
            type,
            payload.get("family_id") != null ? String.valueOf(payload.get("family_id")) : null,
            List.copyOf(roles),
            payload.get("workspace_id") != null ? String.valueOf(payload.get("workspace_id")) : null
        );
    }

    private PublicKey resolveKey(String kid) throws Exception {
        if (Instant.now().isAfter(expiresAt) || (kid != null && !keys.containsKey(kid))) {
            refresh();
        }
        PublicKey key = kid != null ? keys.get(kid) : keys.values().stream().findFirst().orElse(null);
        if (key == null) {
            throw new SecurityException("Signing key kid='" + kid + "' not found in JWKS.");
        }
        return key;
    }

    private synchronized void refresh() throws Exception {
        HttpRequest req = HttpRequest.newBuilder(jwksUri)
            .GET()
            .header("Accept", "application/json")
            .timeout(Duration.ofSeconds(5))
            .build();
        HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() != 200) {
            throw new IllegalStateException("JWKS fetch failed with HTTP " + resp.statusCode());
        }

        Map<String, Object> doc = MiniJson.parseObject(resp.body());
        KeyFactory kf = KeyFactory.getInstance("Ed25519");
        Map<String, PublicKey> next = new ConcurrentHashMap<>();
        if (doc.get("keys") instanceof List<?> list) {
            for (Object item : list) {
                if (item instanceof Map<?, ?> k
                    && "OKP".equals(k.get("kty"))
                    && "Ed25519".equals(k.get("crv"))
                    && k.get("kid") != null
                    && k.get("x") != null) {
                    byte[] rawPub = Base64.getUrlDecoder().decode(String.valueOf(k.get("x")));
                    if (rawPub.length == 32) {
                        byte[] spki = new byte[ED25519_SPKI_PREFIX.length + 32];
                        System.arraycopy(ED25519_SPKI_PREFIX, 0, spki, 0, ED25519_SPKI_PREFIX.length);
                        System.arraycopy(rawPub, 0, spki, ED25519_SPKI_PREFIX.length, 32);
                        next.put(String.valueOf(k.get("kid")), kf.generatePublic(new X509EncodedKeySpec(spki)));
                    }
                }
            }
        }
        keys.clear();
        keys.putAll(next);
        expiresAt = Instant.now().plus(cacheTtl);
    }
}
