package dev.authnz;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.Map;

/** Zero-dependency Java 17+ HTTP client for RFC 7662 introspection and `/authz/check`. */
public final class AuthNZClient {
    private final String baseUrl;
    private final String clientId;
    private final String clientSecret;
    private final HttpClient http;

    public AuthNZClient(String baseUrl) {
        this(baseUrl, null, null, false);
    }

    public AuthNZClient(String baseUrl, String clientId, String clientSecret) {
        this(baseUrl, clientId, clientSecret, false);
    }

    public AuthNZClient(String baseUrl, String clientId, String clientSecret, boolean allowInsecureHttp) {
        this.baseUrl = JwksVerifier.validateBaseUrl(baseUrl, allowInsecureHttp);
        this.clientId = clientId;
        this.clientSecret = clientSecret;
        this.http = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();
    }

    public Map<String, Object> introspect(String token) throws Exception {
        String form = "token=" + URLEncoder.encode(token, StandardCharsets.UTF_8);
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(baseUrl + "/oauth/introspect"))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .header("Accept", "application/json")
            .timeout(Duration.ofSeconds(5))
            .POST(HttpRequest.BodyPublishers.ofString(form));

        if (clientId != null && clientSecret != null) {
            String basic = Base64.getEncoder().encodeToString(
                (clientId + ":" + clientSecret).getBytes(StandardCharsets.UTF_8)
            );
            builder.header("Authorization", "Basic " + basic);
        }

        HttpResponse<String> resp = http.send(builder.build(), HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() != 200) {
            throw new IllegalStateException("Introspect failed with HTTP " + resp.statusCode());
        }
        return MiniJson.parseObject(resp.body());
    }

    public boolean checkPermission(String accessToken, String action, String resourceType, String resourceId)
        throws Exception {
        String json = "{"
            + "\"action\":" + MiniJson.escapeString(action) + ","
            + "\"resource_type\":" + MiniJson.escapeString(resourceType) + ","
            + "\"resource_id\":" + MiniJson.escapeString(resourceId)
            + "}";
        HttpRequest req = HttpRequest.newBuilder(URI.create(baseUrl + "/authz/check"))
            .header("Content-Type", "application/json")
            .header("Authorization", "Bearer " + accessToken)
            .timeout(Duration.ofSeconds(5))
            .POST(HttpRequest.BodyPublishers.ofString(json))
            .build();
        HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() != 200) {
            throw new IllegalStateException("Authz check failed with HTTP " + resp.statusCode());
        }
        Map<String, Object> body = MiniJson.parseObject(resp.body());
        return Boolean.TRUE.equals(body.get("allowed"));
    }
}
