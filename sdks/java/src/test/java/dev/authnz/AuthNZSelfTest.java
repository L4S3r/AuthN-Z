package dev.authnz;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** Standalone zero-dependency test runner for the Auth N&Z Java 17+ SDK. */
public final class AuthNZSelfTest {
    public static void main(String[] args) throws Exception {
        // 1. Standard Webhooks
        String secret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
        String msgId = "msg_java_sdk_test";
        long ts = 1700000000L;
        String body = "{\"type\":\"user.created\",\"data\":{\"id\":\"u-1\"}}";
        String sig = WebhookVerifier.sign(secret, msgId, ts, body);
        assertTrue(sig.startsWith("v1,"), "signature prefix");
        assertTrue(WebhookVerifier.verify(secret, msgId, ts, body, sig, 300, ts + 10), "valid webhook");
        assertTrue(!WebhookVerifier.verify(secret, msgId, ts, body, sig, 300, ts + 500), "expired webhook");
        assertTrue(!WebhookVerifier.verify(secret, msgId, ts, "{\"tampered\":true}", sig, 300, ts), "tampered webhook");
        // Wave 4: tolerance <= 0 defaults to 300s + ReplayCache rejects duplicates
        assertTrue(!WebhookVerifier.verify(secret, msgId, ts, body, sig, 0, ts + 999), "tolerance 0 defaults to 300s");
        WebhookVerifier.ReplayCache replay = new WebhookVerifier.ReplayCache();
        assertTrue(WebhookVerifier.verify(secret, "msg_replay_j1", ts, body, WebhookVerifier.sign(secret, "msg_replay_j1", ts, body), 300, ts + 5, replay), "first delivery accepted");
        assertTrue(!WebhookVerifier.verify(secret, "msg_replay_j1", ts, body, WebhookVerifier.sign(secret, "msg_replay_j1", ts, body), 300, ts + 6, replay), "duplicate delivery rejected");

        // Wave 4: HTTPS enforcement for remote hosts
        boolean rejectedHttp = false;
        try {
            new JwksVerifier("http://auth.remote.example");
        } catch (IllegalArgumentException expected) {
            rejectedHttp = true;
        }
        assertTrue(rejectedHttp, "non-loopback http rejected by default");
        new JwksVerifier("http://localhost:8000");
        new JwksVerifier("http://auth.remote.example", java.time.Duration.ofMinutes(5), null, null, java.time.Duration.ofSeconds(30), true);

        // 2. Role hierarchy (fail-closed + workspace isolation)
        AuthNZClaims mockClaims = new AuthNZClaims("u-1", 0, 9999999999L, "j1", "access", null, List.of("developer"), "ws-1", "admin");
        assertTrue(mockClaims.hasRole("viewer"), "developer >= viewer");
        assertTrue(!mockClaims.hasRole("admin"), "developer < admin");
        assertTrue(!mockClaims.hasRole("admn"), "unknown required role fails closed");
        AuthNZClaims superClaims = new AuthNZClaims("u-s", 0, 9999999999L, "j2", "access", null, List.of("superadmin"), null, null);
        assertTrue(!superClaims.hasRole("admn"), "superadmin still denied for unknown required role");
        AuthNZClaims guestClaims = new AuthNZClaims("u-g", 0, 9999999999L, "j3", "access", null, List.of("guest"), null, null);
        assertTrue(!guestClaims.hasRole("viewer"), "unknown caller role fails closed");
        assertTrue(mockClaims.hasWorkspaceRole("ws-1", "admin"), "workspace admin passes on ws-1");
        assertTrue(mockClaims.hasWorkspaceRole("ws-1", "editor"), "workspace admin >= editor on ws-1");
        assertTrue(!mockClaims.hasWorkspaceRole("ws-2", "viewer"), "workspace role isolated to ws-1");
        assertTrue(!mockClaims.hasWorkspaceRole("ws-1", "admn"), "unknown workspace role fails closed");
        assertTrue(superClaims.hasWorkspaceRole("ws-2", "admin"), "global superadmin overrides workspace check");

        // 3. Optional live Rust server integration
        String baseUrl = System.getenv("AUTHNZ_BASE_URL");
        if (baseUrl != null && !baseUrl.isBlank()) {
            HttpClient http = HttpClient.newHttpClient();
            String suffix = UUID.randomUUID().toString().substring(0, 8);
            String email = "java_" + suffix + "@example.com";
            String pw = "JavaSdkPassword!2026";

            HttpResponse<String> reg = http.send(
                HttpRequest.newBuilder(URI.create(baseUrl + "/auth/register"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(
                        "{\"username\":\"jv_" + suffix + "\",\"email\":\"" + email + "\",\"password\":\"" + pw + "\"}"
                    ))
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertTrue(reg.statusCode() == 201, "register HTTP 201");

            HttpResponse<String> login = http.send(
                HttpRequest.newBuilder(URI.create(baseUrl + "/auth/login"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(
                        "{\"identifier\":\"" + email + "\",\"password\":\"" + pw + "\"}"
                    ))
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertTrue(login.statusCode() == 200, "login HTTP 200");
            Map<String, Object> loginBody = MiniJson.parseObject(login.body());
            String accessToken = String.valueOf(loginBody.get("access_token"));
            String userId = String.valueOf(loginBody.get("user_id"));

            JwksVerifier verifier = new JwksVerifier(baseUrl);
            AuthNZClaims verified = verifier.verifyAccessToken(accessToken);
            assertTrue(userId.equals(verified.sub()), "verified sub matches user_id");
            assertTrue(verified.hasRole("viewer"), "viewer role");
            assertTrue(!verified.hasRole("admin"), "not admin");

            AuthNZClient client = new AuthNZClient(baseUrl);
            Map<String, Object> intro = client.introspect(accessToken);
            assertTrue(Boolean.TRUE.equals(intro.get("active")), "introspect active");
            assertTrue(!client.checkPermission(accessToken, "delete", "workspaces", "ws-1"), "delete denied");
            System.out.println("Java SDK live Rust server integration test PASSED!");
        }

        System.out.println("Java SDK tests PASSED!");
    }

    private static void assertTrue(boolean cond, String label) {
        if (!cond) throw new AssertionError("Assertion failed: " + label);
    }
}
