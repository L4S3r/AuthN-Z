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
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Zero-dependency EdDSA (Ed25519) JWKS verifier using Java 17+ built-in JDK cryptography.
 * Includes single-flight JWKS refresh coalescing, unknown-kid cooldown + negative caching,
 * HTTPS enforcement (loopback allowed by default), and optional iss/aud claim validation.
 */
public final class JwksVerifier {
    // RFC 8410 ASN.1 SubjectPublicKeyInfo DER header for a 32-byte Ed25519 public key
    private static final byte[] ED25519_SPKI_PREFIX = new byte[] {
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00
    };
    private static final int MAX_NEGATIVE_CACHE_ENTRIES = 1000;

    private final URI jwksUri;
    private final Duration cacheTtl;
    private final Duration minRefreshInterval;
    private final String expectedIssuer;
    private final String expectedAudience;
    private final HttpClient http;
    private final Map<String, PublicKey> keys = new ConcurrentHashMap<>();
    private final Map<String, Instant> unknownKids = new ConcurrentHashMap<>();
    private volatile Instant expiresAt = Instant.EPOCH;
    private volatile Instant lastRefreshAt = Instant.EPOCH;

    public JwksVerifier(String baseUrl) {
        this(baseUrl, Duration.ofMinutes(5));
    }

    public JwksVerifier(String baseUrl, Duration cacheTtl) {
        this(baseUrl, cacheTtl, null, null, Duration.ofSeconds(30), false);
    }

    public JwksVerifier(
        String baseUrl,
        Duration cacheTtl,
        String expectedIssuer,
        String expectedAudience,
        Duration minRefreshInterval,
        boolean allowInsecureHttp
    ) {
        String validated = validateBaseUrl(baseUrl, allowInsecureHttp);
        this.jwksUri = URI.create(validated + "/.well-known/jwks.json");
        this.cacheTtl = cacheTtl != null && !cacheTtl.isNegative() && !cacheTtl.isZero()
            ? cacheTtl
            : Duration.ofMinutes(5);
        this.minRefreshInterval = minRefreshInterval != null && !minRefreshInterval.isNegative()
            ? minRefreshInterval
            : Duration.ofSeconds(30);
        this.expectedIssuer = expectedIssuer != null && !expectedIssuer.isBlank()
            ? expectedIssuer.trim().replaceAll("/+$", "")
            : null;
        this.expectedAudience = expectedAudience != null && !expectedAudience.isBlank()
            ? expectedAudience.trim()
            : null;
        this.http = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();
    }

    static String validateBaseUrl(String baseUrl, boolean allowInsecureHttp) {
        if (baseUrl == null || baseUrl.isBlank()) {
            throw new IllegalArgumentException("Auth N&Z baseUrl must not be blank.");
        }
        String cleaned = baseUrl.trim().replaceAll("/+$", "");
        URI uri = URI.create(cleaned);
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        if ("https".equals(scheme)) {
            if (uri.getHost() == null || uri.getHost().isBlank()) {
                throw new IllegalArgumentException("Invalid Auth N&Z baseUrl: " + baseUrl);
            }
            return cleaned;
        }
        if ("http".equals(scheme)) {
            String host = uri.getHost() == null ? "" : uri.getHost().toLowerCase(Locale.ROOT);
            if (allowInsecureHttp
                || "localhost".equals(host)
                || "127.0.0.1".equals(host)
                || "::1".equals(host)
                || "[::1]".equals(host)) {
                return cleaned;
            }
            throw new IllegalArgumentException(
                "Insecure HTTP baseUrl '" + baseUrl + "' is rejected for non-loopback hosts. "
                    + "Use https:// or pass allowInsecureHttp=true explicitly."
            );
        }
        throw new IllegalArgumentException("Unsupported Auth N&Z baseUrl scheme: " + scheme + " (expected https).");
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
        if (!(payload.get("iat") instanceof Number iatNum)
            || !(payload.get("exp") instanceof Number expNum)
            || payload.get("sub") == null
            || String.valueOf(payload.get("sub")).isBlank()
            || payload.get("jti") == null
            || String.valueOf(payload.get("jti")).isBlank()) {
            throw new SecurityException("JWT missing required claims (sub, jti, iat, exp).");
        }
        long iat = iatNum.longValue();
        long exp = expNum.longValue();
        String type = String.valueOf(payload.get("type"));

        if (Instant.now().getEpochSecond() >= exp) {
            throw new SecurityException("Token expired.");
        }
        if (!"access".equals(type)) {
            throw new SecurityException("Invalid token type: " + type);
        }

        String iss = payload.get("iss") != null ? String.valueOf(payload.get("iss")) : null;
        List<String> audList = new ArrayList<>();
        Object rawAud = payload.get("aud");
        if (rawAud instanceof String s && !s.isEmpty()) {
            audList.add(s);
        } else if (rawAud instanceof List<?> rawAudList) {
            for (Object item : rawAudList) {
                if (item != null) {
                    audList.add(String.valueOf(item));
                }
            }
        }

        if (expectedIssuer != null) {
            String actualIss = iss == null ? "" : iss.trim().replaceAll("/+$", "");
            if (!expectedIssuer.equals(actualIss)) {
                throw new SecurityException("JWT issuer mismatch: expected '" + expectedIssuer + "', got '" + actualIss + "'.");
            }
        }
        if (expectedAudience != null && !audList.contains(expectedAudience)) {
            throw new SecurityException("JWT audience mismatch: expected '" + expectedAudience + "'.");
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
            payload.get("workspace_id") != null ? String.valueOf(payload.get("workspace_id")) : null,
            payload.get("workspace_role") != null ? String.valueOf(payload.get("workspace_role")) : null,
            iss,
            List.copyOf(audList)
        );
    }

    private PublicKey resolveKey(String kid) throws Exception {
        Instant now = Instant.now();
        if (!lastRefreshAt.equals(Instant.EPOCH) && now.isBefore(expiresAt)) {
            if (kid != null) {
                PublicKey cached = keys.get(kid);
                if (cached != null) {
                    return cached;
                }
                Instant negExp = unknownKids.get(kid);
                if (negExp != null && now.isBefore(negExp)) {
                    throw new SecurityException("Signing key kid='" + kid + "' not found in JWKS.");
                }
            } else if (!keys.isEmpty()) {
                return keys.values().iterator().next();
            }
        }

        synchronized (this) {
            now = Instant.now();
            boolean expired = lastRefreshAt.equals(Instant.EPOCH) || !now.isBefore(expiresAt);
            boolean missingKid = kid != null && !keys.containsKey(kid);

            if (expired) {
                refreshLocked();
            } else if (missingKid) {
                Instant negExp = unknownKids.get(kid);
                if (negExp != null && now.isBefore(negExp)) {
                    throw new SecurityException("Signing key kid='" + kid + "' not found in JWKS.");
                }
                if (Duration.between(lastRefreshAt, now).compareTo(minRefreshInterval) >= 0) {
                    refreshLocked();
                }
            }

            PublicKey key = kid != null ? keys.get(kid) : keys.values().stream().findFirst().orElse(null);
            if (key == null) {
                if (kid != null) {
                    recordUnknownKid(kid);
                }
                throw new SecurityException("Signing key kid='" + kid + "' not found in JWKS.");
            }
            return key;
        }
    }

    private void recordUnknownKid(String kid) {
        Instant now = Instant.now();
        if (unknownKids.size() >= MAX_NEGATIVE_CACHE_ENTRIES) {
            unknownKids.entrySet().removeIf(e -> !now.isBefore(e.getValue()));
            if (unknownKids.size() >= MAX_NEGATIVE_CACHE_ENTRIES) {
                unknownKids.clear();
            }
        }
        Duration ttl = minRefreshInterval.compareTo(Duration.ofSeconds(1)) > 0
            ? minRefreshInterval
            : Duration.ofSeconds(1);
        unknownKids.put(kid, now.plus(ttl));
    }

    private void refreshLocked() throws Exception {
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
                    && (k.get("alg") == null || "EdDSA".equals(k.get("alg")))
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
        unknownKids.clear();
        Instant now = Instant.now();
        lastRefreshAt = now;
        expiresAt = now.plus(cacheTtl);
    }
}
