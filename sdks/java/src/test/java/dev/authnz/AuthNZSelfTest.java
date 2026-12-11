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

        // 2. Role hierarchy
        AuthNZClaims mockClaims = new AuthNZClaims("u-1", 0, 9999999999L, "j1", "access", null, List.of("developer"), null);
        assertTrue(mockClaims.hasRole("viewer"), "developer >= viewer");
        assertTrue(!mockClaims.hasRole("admin"), "developer < admin");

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
