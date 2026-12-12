using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;

namespace L4s3r.AuthNZ;

/// <summary>Bounded in-memory <c>webhook-id</c> replay deduplication cache.</summary>
public sealed class WebhookReplayCache
{
    private readonly ConcurrentDictionary<string, long> _seen = new();
    private readonly int _maxEntries;

    public WebhookReplayCache(int maxEntries = 10_000)
    {
        _maxEntries = Math.Max(16, maxEntries);
    }

    public bool CheckAndRecord(string msgId, long ttlSecs = 300, long? nowSecs = null)
    {
        if (string.IsNullOrEmpty(msgId))
            return true;
        var now = nowSecs ?? DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var ttl = ttlSecs > 0 ? ttlSecs : 300;
        if (_seen.Count >= _maxEntries)
        {
            foreach (var kv in _seen)
            {
                if (kv.Value <= now)
                    _seen.TryRemove(kv.Key, out _);
            }
            if (_seen.Count >= _maxEntries)
                _seen.Clear();
        }
        var exp = now + ttl;
        while (true)
        {
            if (_seen.TryGetValue(msgId, out var existingExp))
            {
                if (existingExp > now)
                    return false;
                if (_seen.TryUpdate(msgId, exp, existingExp))
                    return true;
            }
            else if (_seen.TryAdd(msgId, exp))
            {
                return true;
            }
        }
    }
}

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
        long? nowSecs = null,
        WebhookReplayCache? replayCache = null)
    {
        var effectiveTolerance = toleranceSecs > 0 ? toleranceSecs : 300;
        var now = nowSecs ?? DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        if (Math.Abs(now - timestampSecs) > effectiveTolerance)
            return false;

        var expected = Encoding.UTF8.GetBytes(Sign(secret, msgId, timestampSecs, payload)[3..]);
        var matched = false;
        foreach (var part in signatureHeader.Split(' ', StringSplitOptions.RemoveEmptyEntries))
        {
            if (!part.StartsWith("v1,", StringComparison.Ordinal))
                continue;
            var candidate = Encoding.UTF8.GetBytes(part[3..]);
            if (candidate.Length == expected.Length && CryptographicOperations.FixedTimeEquals(candidate, expected))
            {
                matched = true;
                break;
            }
        }
        if (!matched)
            return false;
        return replayCache is null || replayCache.CheckAndRecord(msgId, effectiveTolerance, now);
    }
}
