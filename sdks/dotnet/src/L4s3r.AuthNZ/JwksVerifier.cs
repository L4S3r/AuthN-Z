using System.Collections.Concurrent;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace L4s3r.AuthNZ;

/// <summary>
/// Stateless EdDSA (Ed25519) JWT verifier backed by Auth N&amp;Z <c>/.well-known/jwks.json</c>.
/// Includes single-flight JWKS refresh coalescing, unknown-<c>kid</c> cooldown + negative caching,
/// HTTPS enforcement (loopback allowed by default), and optional <c>iss</c>/<c>aud</c> pinning.
/// </summary>
public sealed class JwksVerifier
{
    private const int MaxNegativeCacheEntries = 1000;

    private readonly string _jwksUrl;
    private readonly TimeSpan _cacheTtl;
    private readonly TimeSpan _minRefreshInterval;
    private readonly string? _expectedIssuer;
    private readonly string? _expectedAudience;
    private readonly HttpClient _http;
    private readonly SemaphoreSlim _lock = new(1, 1);

    private Dictionary<string, Ed25519PublicKeyParameters> _keys = new();
    private readonly ConcurrentDictionary<string, DateTimeOffset> _unknownKids = new();
    private DateTimeOffset _expiresAt = DateTimeOffset.MinValue;
    private DateTimeOffset _lastRefreshAt = DateTimeOffset.MinValue;

    public JwksVerifier(
        string baseUrl,
        TimeSpan? cacheTtl = null,
        HttpClient? httpClient = null,
        string? issuer = null,
        string? audience = null,
        TimeSpan? minRefreshInterval = null,
        bool allowInsecureHttp = false)
    {
        var validated = ValidateBaseUrl(baseUrl, allowInsecureHttp);
        _jwksUrl = $"{validated}/.well-known/jwks.json";
        _cacheTtl = cacheTtl ?? TimeSpan.FromMinutes(5);
        _minRefreshInterval = minRefreshInterval ?? TimeSpan.FromSeconds(30);
        if (_minRefreshInterval < TimeSpan.Zero)
            _minRefreshInterval = TimeSpan.Zero;
        _expectedIssuer = string.IsNullOrWhiteSpace(issuer) ? null : issuer.Trim().TrimEnd('/');
        _expectedAudience = string.IsNullOrWhiteSpace(audience) ? null : audience.Trim();
        _http = httpClient ?? new HttpClient(new HttpClientHandler { AllowAutoRedirect = false })
        {
            Timeout = TimeSpan.FromSeconds(5),
        };
    }

    internal static string ValidateBaseUrl(string baseUrl, bool allowInsecureHttp)
    {
        var cleaned = (baseUrl ?? string.Empty).Trim().TrimEnd('/');
        if (!Uri.TryCreate(cleaned, UriKind.Absolute, out var uri))
            throw new ArgumentException($"Invalid Auth N&Z base URL '{baseUrl}'.", nameof(baseUrl));
        if (string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
            return cleaned;
        if (string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase))
        {
            var host = uri.Host.ToLowerInvariant();
            if (allowInsecureHttp || host is "localhost" or "127.0.0.1" or "::1" or "[::1]")
                return cleaned;
            throw new ArgumentException(
                $"Insecure HTTP base URL '{baseUrl}' is rejected for non-loopback hosts. Use https:// or set allowInsecureHttp: true.",
                nameof(baseUrl));
        }
        throw new ArgumentException($"Unsupported Auth N&Z base URL scheme '{uri.Scheme}' (expected https).", nameof(baseUrl));
    }

    public async Task<AuthNZClaims> VerifyAccessTokenAsync(string token, CancellationToken ct = default)
    {
        var parts = token.Split('.');
        if (parts.Length != 3)
            throw new SecurityTokenValidationException("Malformed JWT format.");

        var headerJson = Encoding.UTF8.GetString(Base64UrlDecode(parts[0]));
        var header = JsonSerializer.Deserialize<JwtHeaderDto>(headerJson)
            ?? throw new SecurityTokenValidationException("Invalid JWT header.");

        if (!string.Equals(header.Alg, "EdDSA", StringComparison.Ordinal))
            throw new SecurityTokenValidationException($"Unsupported JWT algorithm '{header.Alg}' (expected EdDSA).");

        var pubKey = await ResolveKeyAsync(header.Kid, ct).ConfigureAwait(false);
        var signingInput = Encoding.ASCII.GetBytes($"{parts[0]}.{parts[1]}");
        var signature = Base64UrlDecode(parts[2]);

        var verifier = new Ed25519Signer();
        verifier.Init(false, pubKey);
        verifier.BlockUpdate(signingInput, 0, signingInput.Length);
        if (!verifier.VerifySignature(signature))
            throw new SecurityTokenValidationException("Invalid JWT Ed25519 signature.");

        var payloadJson = Encoding.UTF8.GetString(Base64UrlDecode(parts[1]));
        var claims = JsonSerializer.Deserialize<AuthNZClaims>(payloadJson)
            ?? throw new SecurityTokenValidationException("Invalid JWT claims payload.");

        if (string.IsNullOrWhiteSpace(claims.Sub) || string.IsNullOrWhiteSpace(claims.Jti) || claims.Iat <= 0 || claims.Exp <= 0)
            throw new SecurityTokenValidationException("JWT missing required claims (sub, jti, iat, exp).");

        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        if (now >= claims.Exp)
            throw new SecurityTokenValidationException("Token expired.");
        if (!string.Equals(claims.Type, "access", StringComparison.Ordinal))
            throw new SecurityTokenValidationException($"Invalid token type '{claims.Type}'.");

        if (_expectedIssuer is not null)
        {
            var actualIss = (claims.Iss ?? string.Empty).Trim().TrimEnd('/');
            if (!string.Equals(actualIss, _expectedIssuer, StringComparison.Ordinal))
                throw new SecurityTokenValidationException($"JWT issuer mismatch: expected '{_expectedIssuer}', got '{actualIss}'.");
        }
        if (_expectedAudience is not null && !claims.MatchesAudience(_expectedAudience))
        {
            throw new SecurityTokenValidationException($"JWT audience mismatch: expected '{_expectedAudience}'.");
        }

        return claims;
    }

    private async Task<Ed25519PublicKeyParameters> ResolveKeyAsync(string? kid, CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        var keys = _keys;
        if (_lastRefreshAt != DateTimeOffset.MinValue && now < _expiresAt)
        {
            if (kid is not null && keys.TryGetValue(kid, out var fastHit))
                return fastHit;
            if (kid is null && keys.Count > 0)
                return keys.Values.First();
            if (kid is not null && _unknownKids.TryGetValue(kid, out var negExp) && now < negExp)
                throw new SecurityTokenValidationException($"Signing key kid='{kid}' not found in JWKS.");
        }

        await _lock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            now = DateTimeOffset.UtcNow;
            var expired = _lastRefreshAt == DateTimeOffset.MinValue || now >= _expiresAt;
            var missingKid = kid is not null && !_keys.ContainsKey(kid);

            if (expired)
            {
                await RefreshLockedAsync(ct).ConfigureAwait(false);
            }
            else if (missingKid)
            {
                if (_unknownKids.TryGetValue(kid!, out var negExp) && now < negExp)
                    throw new SecurityTokenValidationException($"Signing key kid='{kid}' not found in JWKS.");
                if (now - _lastRefreshAt >= _minRefreshInterval)
                {
                    await RefreshLockedAsync(ct).ConfigureAwait(false);
                }
            }

            if (kid is not null && _keys.TryGetValue(kid, out var matched))
                return matched;
            if (kid is null && _keys.Count > 0)
                return _keys.Values.First();

            if (kid is not null)
                RecordUnknownKid(kid);
            throw new SecurityTokenValidationException($"Signing key kid='{kid}' not found in JWKS.");
        }
        finally
        {
            _lock.Release();
        }
    }

    private void RecordUnknownKid(string kid)
    {
        var now = DateTimeOffset.UtcNow;
        if (_unknownKids.Count >= MaxNegativeCacheEntries)
        {
            foreach (var kv in _unknownKids)
            {
                if (kv.Value <= now)
                    _unknownKids.TryRemove(kv.Key, out _);
            }
            if (_unknownKids.Count >= MaxNegativeCacheEntries)
                _unknownKids.Clear();
        }
        var ttl = _minRefreshInterval > TimeSpan.FromSeconds(1) ? _minRefreshInterval : TimeSpan.FromSeconds(1);
        _unknownKids[kid] = now.Add(ttl);
    }

    private async Task RefreshLockedAsync(CancellationToken ct)
    {
        using var resp = await _http.GetAsync(_jwksUrl, ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
        var raw = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        var doc = JsonSerializer.Deserialize<JwksDocDto>(raw);
        var next = new Dictionary<string, Ed25519PublicKeyParameters>();
        if (doc?.Keys is not null)
        {
            foreach (var k in doc.Keys)
            {
                if (k.Kty == "OKP" && k.Crv == "Ed25519"
                    && (string.IsNullOrEmpty(k.Alg) || k.Alg == "EdDSA")
                    && !string.IsNullOrEmpty(k.Kid) && !string.IsNullOrEmpty(k.X))
                {
                    var pubBytes = Base64UrlDecode(k.X);
                    if (pubBytes.Length == 32)
                    {
                        next[k.Kid] = new Ed25519PublicKeyParameters(pubBytes, 0);
                    }
                }
            }
        }
        var now = DateTimeOffset.UtcNow;
        _keys = next;
        _unknownKids.Clear();
        _lastRefreshAt = now;
        _expiresAt = now.Add(_cacheTtl);
    }

    private static byte[] Base64UrlDecode(string input)
    {
        var s = input.Replace('-', '+').Replace('_', '/');
        switch (s.Length % 4)
        {
            case 2: s += "=="; break;
            case 3: s += "="; break;
        }
        return Convert.FromBase64String(s);
    }

    private sealed class JwtHeaderDto
    {
        [JsonPropertyName("alg")] public string? Alg { get; set; }
        [JsonPropertyName("kid")] public string? Kid { get; set; }
    }

    private sealed class JwkKeyDto
    {
        [JsonPropertyName("kty")] public string? Kty { get; set; }
        [JsonPropertyName("crv")] public string? Crv { get; set; }
        [JsonPropertyName("alg")] public string? Alg { get; set; }
        [JsonPropertyName("kid")] public string? Kid { get; set; }
        [JsonPropertyName("x")] public string? X { get; set; }
    }

    private sealed class JwksDocDto
    {
        [JsonPropertyName("keys")] public List<JwkKeyDto>? Keys { get; set; }
    }
}

public sealed class SecurityTokenValidationException : Exception
{
    public SecurityTokenValidationException(string message) : base(message) { }
}
