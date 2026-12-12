using System.Net.Http.Json;
using System.Text.Json;
using L4s3r.AuthNZ;
using Xunit;

namespace L4s3r.AuthNZ.Tests;

public class AuthNZTests
{
    [Fact]
    public void StandardWebhooks_SignAndVerify_WorksInConstantTime()
    {
        const string secret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
        const string msgId = "msg_dotnet_test";
        const long ts = 1700000000;
        const string body = "{\"type\":\"user.created\",\"data\":{\"id\":\"u-1\"}}";

        var sig = WebhookVerifier.Sign(secret, msgId, ts, body);
        Assert.StartsWith("v1,", sig);
        Assert.True(WebhookVerifier.Verify(secret, msgId, ts, body, sig, 300, ts + 15));
        Assert.False(WebhookVerifier.Verify(secret, msgId, ts, body, sig, 300, ts + 500));
        Assert.False(WebhookVerifier.Verify(secret, msgId, ts, "{\"tampered\":true}", sig, 300, ts));
    }

    [Fact]
    public void Claims_RoleHierarchy_EvaluatesFailClosedAndWorkspaceScoped()
    {
        var claims = new AuthNZClaims
        {
            Sub = "u-1",
            Roles = ["developer"],
            WorkspaceId = "ws-1",
            WorkspaceRole = "admin",
        };
        Assert.True(claims.HasRole("viewer"));
        Assert.True(claims.HasRole("developer"));
        Assert.False(claims.HasRole("admin"));
        Assert.False(claims.HasRole("admn"));
        Assert.False(new AuthNZClaims { Roles = ["superadmin"] }.HasRole("admn"));
        Assert.False(new AuthNZClaims { Roles = ["guest"] }.HasRole("viewer"));

        Assert.True(claims.HasWorkspaceRole("ws-1", "admin"));
        Assert.True(claims.HasWorkspaceRole("ws-1", "editor"));
        Assert.False(claims.HasWorkspaceRole("ws-2", "viewer"));
        Assert.False(claims.HasWorkspaceRole("ws-1", "admn"));
        Assert.True(new AuthNZClaims { Roles = ["superadmin"] }.HasWorkspaceRole("ws-2", "admin"));

        Assert.Throws<ArgumentException>(() => new AuthNZMiddleware(
            _ => Task.CompletedTask,
            new AuthNZMiddlewareOptions { Verifier = new JwksVerifier("http://localhost:8000"), RequiredRole = "admn" }
        ));
        Assert.Throws<ArgumentException>(() => new AuthNZMiddleware(
            _ => Task.CompletedTask,
            new AuthNZMiddlewareOptions { Verifier = new JwksVerifier("https://auth.example.test"), Introspect = true }
        ));
    }

    [Fact]
    public void Wave4_HttpsEnforcement_WebhookDefaults_AndReplayCache()
    {
        Assert.Throws<ArgumentException>(() => new JwksVerifier("http://auth.remote.example"));
        Assert.Throws<ArgumentException>(() => new AuthNZClient("http://auth.remote.example"));
        _ = new JwksVerifier("http://auth.remote.example", allowInsecureHttp: true);
        _ = new JwksVerifier("http://127.0.0.1:8000");

        const string secret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
        const string msgId = "msg_dotnet_replay";
        const long ts = 1700000000;
        const string body = "{\"type\":\"user.created\"}";
        var sig = WebhookVerifier.Sign(secret, msgId, ts, body);

        // toleranceSecs <= 0 defaults to 300s
        Assert.False(WebhookVerifier.Verify(secret, msgId, ts, body, sig, 0, ts + 999));

        // Replay cache rejects duplicate msgId
        var cache = new WebhookReplayCache();
        Assert.True(WebhookVerifier.Verify(secret, msgId, ts, body, sig, 300, ts + 5, cache));
        Assert.False(WebhookVerifier.Verify(secret, msgId, ts, body, sig, 300, ts + 6, cache));

        // Audience matching supports string and array claims
        var strAud = JsonSerializer.Deserialize<AuthNZClaims>("{\"aud\":\"https://api.test\"}");
        Assert.True(strAud!.MatchesAudience("https://api.test"));
        Assert.False(strAud.MatchesAudience("https://other.test"));
        var arrAud = JsonSerializer.Deserialize<AuthNZClaims>("{\"aud\":[\"https://a.test\",\"https://b.test\"]}");
        Assert.True(arrAud!.MatchesAudience("https://b.test"));
    }

    [Fact]
    public async Task LiveRustServer_JwksIntrospectAndAuthzCheck_PassWhenConfigured()
    {
        var baseUrl = Environment.GetEnvironmentVariable("AUTHNZ_BASE_URL");
        if (string.IsNullOrWhiteSpace(baseUrl))
            return;

        using var http = new HttpClient { BaseAddress = new Uri(baseUrl) };
        var suffix = Guid.NewGuid().ToString("N")[..8];
        var email = $"dotnet_{suffix}@example.com";
        const string password = "DotNetSdkPassword!2026";

        var reg = await http.PostAsJsonAsync("/auth/register", new { username = $"dn_{suffix}", email, password });
        reg.EnsureSuccessStatusCode();

        var login = await http.PostAsJsonAsync("/auth/login", new { identifier = email, password });
        login.EnsureSuccessStatusCode();
        using var loginDoc = JsonDocument.Parse(await login.Content.ReadAsStringAsync());
        var accessToken = loginDoc.RootElement.GetProperty("access_token").GetString()!;
        var userId = loginDoc.RootElement.GetProperty("user_id").GetString()!;

        var verifier = new JwksVerifier(baseUrl);
        var claims = await verifier.VerifyAccessTokenAsync(accessToken);
        Assert.Equal(userId, claims.Sub);
        Assert.True(claims.HasRole("viewer"));
        Assert.False(claims.HasRole("admin"));

        var client = new AuthNZClient(baseUrl);
        var intro = await client.IntrospectAsync(accessToken);
        Assert.True(intro.Active);
        Assert.Equal(userId, intro.Sub);

        var canDelete = await client.CheckPermissionAsync(accessToken, "delete", "workspaces", "ws-1");
        Assert.False(canDelete);
    }
}
