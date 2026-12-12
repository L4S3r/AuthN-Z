using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace L4s3r.AuthNZ;

public sealed class IntrospectResult
{
    [JsonPropertyName("active")] public bool Active { get; set; }
    [JsonPropertyName("sub")] public string? Sub { get; set; }
    [JsonPropertyName("jti")] public string? Jti { get; set; }
    [JsonPropertyName("iss")] public string? Iss { get; set; }
    [JsonPropertyName("roles")] public List<string>? Roles { get; set; }
    [JsonPropertyName("workspace_id")] public string? WorkspaceId { get; set; }
    [JsonPropertyName("workspace_role")] public string? WorkspaceRole { get; set; }
}

/// <summary>Async HTTP client for Auth N&amp;Z RFC 7662 introspection and <c>/authz/check</c>.</summary>
public sealed class AuthNZClient
{
    private readonly string _baseUrl;
    private readonly string? _clientId;
    private readonly string? _clientSecret;
    private readonly HttpClient _http;

    public AuthNZClient(
        string baseUrl,
        string? clientId = null,
        string? clientSecret = null,
        HttpClient? httpClient = null,
        bool allowInsecureHttp = false)
    {
        _baseUrl = JwksVerifier.ValidateBaseUrl(baseUrl, allowInsecureHttp);
        _clientId = clientId;
        _clientSecret = clientSecret;
        _http = httpClient ?? new HttpClient(new HttpClientHandler { AllowAutoRedirect = false })
        {
            Timeout = TimeSpan.FromSeconds(5),
        };
    }

    public async Task<IntrospectResult> IntrospectAsync(string token, CancellationToken ct = default)
    {
        using var req = new HttpRequestMessage(HttpMethod.Post, $"{_baseUrl}/oauth/introspect")
        {
            Content = new FormUrlEncodedContent([new KeyValuePair<string, string>("token", token)]),
        };
        if (!string.IsNullOrEmpty(_clientId) && !string.IsNullOrEmpty(_clientSecret))
        {
            var basic = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{_clientId}:{_clientSecret}"));
            req.Headers.Authorization = new AuthenticationHeaderValue("Basic", basic);
        }

        using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
        var raw = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        return JsonSerializer.Deserialize<IntrospectResult>(raw) ?? new IntrospectResult { Active = false };
    }

    public async Task<bool> CheckPermissionAsync(
        string accessToken,
        string action,
        string resourceType,
        string resourceId = "*",
        Dictionary<string, object?>? resourceAttributes = null,
        CancellationToken ct = default)
    {
        var body = JsonSerializer.Serialize(new
        {
            action,
            resource_type = resourceType,
            resource_id = resourceId,
            resource_attributes = resourceAttributes ?? new Dictionary<string, object?>(),
        });

        using var req = new HttpRequestMessage(HttpMethod.Post, $"{_baseUrl}/authz/check")
        {
            Content = new StringContent(body, Encoding.UTF8, "application/json"),
        };
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);

        using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
        using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false));
        return doc.RootElement.TryGetProperty("allowed", out var prop) && prop.GetBoolean();
    }
}
