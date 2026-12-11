using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace L4s3r.AuthNZ;

/// <summary>
/// Stateless EdDSA (Ed25519) JWT verifier backed by Auth N&amp;Z <c>/.well-known/jwks.json</c>.
/// </summary>
public sealed class JwksVerifier
{
    private readonly string _jwksUrl;
    private readonly TimeSpan _cacheTtl;
    private readonly HttpClient _http;
    private readonly SemaphoreSlim _lock = new(1, 1);

    private Dictionary<string, Ed25519PublicKeyParameters> _keys = new();
    private DateTimeOffset _expiresAt = DateTimeOffset.MinValue;

    public JwksVerifier(string baseUrl, TimeSpan? cacheTtl = null, HttpClient? httpClient = null)
    {
        _jwksUrl = $"{baseUrl.TrimEnd('/')}/.well-known/jwks.json";
        _cacheTtl = cacheTtl ?? TimeSpan.FromMinutes(5);
        _http = httpClient ?? new HttpClient { Timeout = TimeSpan.FromSeconds(5) };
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

        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        if (now >= claims.Exp)
            throw new SecurityTokenValidationException("Token expired.");
        if (!string.Equals(claims.Type, "access", StringComparison.Ordinal))
            throw new SecurityTokenValidationException($"Invalid token type '{claims.Type}'.");

        return claims;
    }

    private async Task<Ed25519PublicKeyParameters> ResolveKeyAsync(string? kid, CancellationToken ct)
    {
        if (DateTimeOffset.UtcNow >= _expiresAt || (kid is not null && !_keys.ContainsKey(kid)))
        {
            await RefreshAsync(ct).ConfigureAwait(false);
        }

        if (kid is not null && _keys.TryGetValue(kid, out var matched))
            return matched;
        if (kid is null && _keys.Count > 0)
            return _keys.Values.First();

        throw new SecurityTokenValidationException($"Signing key kid='{kid}' not found in JWKS.");
    }

    private async Task RefreshAsync(CancellationToken ct)
    {
        await _lock.WaitAsync(ct).ConfigureAwait(false);
        try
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
                    if (k.Kty == "OKP" && k.Crv == "Ed25519" && !string.IsNullOrEmpty(k.Kid) && !string.IsNullOrEmpty(k.X))
                    {
                        var pubBytes = Base64UrlDecode(k.X);
                        if (pubBytes.Length == 32)
                        {
                            next[k.Kid] = new Ed25519PublicKeyParameters(pubBytes, 0);
                        }
                    }
                }
            }
            _keys = next;
            _expiresAt = DateTimeOffset.UtcNow.Add(_cacheTtl);
        }
        finally
        {
            _lock.Release();
        }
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
