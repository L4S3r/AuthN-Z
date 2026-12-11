using System.Security.Cryptography;
using System.Text;

namespace L4s3r.AuthNZ;

/// <summary>Standard Webhooks HMAC-SHA256 signing and constant-time verification.</summary>
public static class WebhookVerifier
{
    private static byte[] DecodeSecret(string secret)
    {
        if (secret.StartsWith("whsec_", StringComparison.Ordinal))
            return Convert.FromBase64String(secret[6..]);
        return Encoding.UTF8.GetBytes(secret);
    }

    public static string Sign(string secret, string msgId, long timestampSecs, string payload)
    {
        var key = DecodeSecret(secret);
        var data = Encoding.UTF8.GetBytes($"{msgId}.{timestampSecs}.{payload}");
        using var hmac = new HMACSHA256(key);
        return $"v1,{Convert.ToBase64String(hmac.ComputeHash(data))}";
    }

    public static bool Verify(
        string secret,
        string msgId,
        long timestampSecs,
        string payload,
        string signatureHeader,
        long toleranceSecs = 300,
        long? nowSecs = null)
    {
        var now = nowSecs ?? DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        if (toleranceSecs > 0 && Math.Abs(now - timestampSecs) > toleranceSecs)
            return false;

        var expected = Encoding.UTF8.GetBytes(Sign(secret, msgId, timestampSecs, payload)[3..]);
        foreach (var part in signatureHeader.Split(' ', StringSplitOptions.RemoveEmptyEntries))
        {
            if (!part.StartsWith("v1,", StringComparison.Ordinal))
                continue;
            var candidate = Encoding.UTF8.GetBytes(part[3..]);
            if (candidate.Length == expected.Length && CryptographicOperations.FixedTimeEquals(candidate, expected))
                return true;
        }
        return false;
    }
}
