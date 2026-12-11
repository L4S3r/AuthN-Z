<?php

declare(strict_types=1);

namespace L4s3r\AuthNZ;

/** Standard Webhooks HMAC-SHA256 signing & constant-time verification. */
final class WebhookVerifier
{
    private static function decodeSecret(string $secret): string
    {
        if (str_starts_with($secret, 'whsec_')) {
            $decoded = base64_decode(substr($secret, 6), true);
            return $decoded === false ? '' : $decoded;
        }
        return $secret;
    }

    public static function sign(string $secret, string $msgId, int $timestampSecs, string $payload): string
    {
        $key = self::decodeSecret($secret);
        $mac = hash_hmac('sha256', "{$msgId}.{$timestampSecs}.{$payload}", $key, true);
        return 'v1,' . base64_encode($mac);
    }

    public static function verify(
        string $secret,
        string $msgId,
        int $timestampSecs,
        string $payload,
        string $signatureHeader,
        int $toleranceSecs = 300,
        ?int $nowSecs = null,
    ): bool {
        $now = $nowSecs ?? time();
        if ($toleranceSecs > 0 && abs($now - $timestampSecs) > $toleranceSecs) {
            return false;
        }
        $expected = substr(self::sign($secret, $msgId, $timestampSecs, $payload), 3);
        foreach (preg_split('/\s+/', trim($signatureHeader)) ?: [] as $part) {
            if (str_starts_with($part, 'v1,') && hash_equals($expected, substr($part, 3))) {
                return true;
            }
        }
        return false;
    }
}
