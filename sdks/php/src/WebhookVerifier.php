<?php

declare(strict_types=1);

namespace L4s3r\AuthNZ;

/** Standard Webhooks HMAC-SHA256 signing & constant-time verification with optional replay deduplication. */
final class WebhookVerifier
{
    /** @var array<string, int> */
    private static array $defaultReplaySeen = [];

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

    /**
     * Verify a Standard Webhooks signature. Passing `$toleranceSecs <= 0` defaults to `300` seconds.
     * Pass `$deduplicateReplay = true` (or a custom `$replayStore` callback returning bool `isFresh`)
     * to reject replayed `webhook-id` deliveries within the tolerance window.
     *
     * @param null|callable(string, int, int): bool $replayStore
     */
    public static function verify(
        string $secret,
        string $msgId,
        int $timestampSecs,
        string $payload,
        string $signatureHeader,
        int $toleranceSecs = 300,
        ?int $nowSecs = null,
        ?callable $replayStore = null,
    ): bool {
        $effectiveTolerance = $toleranceSecs > 0 ? $toleranceSecs : 300;
        $now = $nowSecs ?? time();
        if (abs($now - $timestampSecs) > $effectiveTolerance) {
            return false;
        }
        $expected = substr(self::sign($secret, $msgId, $timestampSecs, $payload), 3);
        $matched = false;
        foreach (preg_split('/\s+/', trim($signatureHeader)) ?: [] as $part) {
            if (str_starts_with($part, 'v1,') && hash_equals($expected, substr($part, 3))) {
                $matched = true;
                break;
            }
        }
        if (!$matched) {
            return false;
        }
        if ($replayStore !== null && !$replayStore($msgId, $effectiveTolerance, $now)) {
            return false;
        }
        return true;
    }

    /** Helper in-memory replay check callback for `verify(..., replayStore: [WebhookVerifier::class, 'recordMessageId'])`. */
    public static function recordMessageId(string $msgId, int $ttlSecs = 300, ?int $nowSecs = null): bool
    {
        $now = $nowSecs ?? time();
        if (count(self::$defaultReplaySeen) >= 10000) {
            self::$defaultReplaySeen = array_filter(
                self::$defaultReplaySeen,
                static fn (int $exp): bool => $exp > $now,
            );
            if (count(self::$defaultReplaySeen) >= 10000) {
                self::$defaultReplaySeen = [];
            }
        }
        if (isset(self::$defaultReplaySeen[$msgId]) && self::$defaultReplaySeen[$msgId] > $now) {
            return false;
        }
        self::$defaultReplaySeen[$msgId] = $now + max(1, $ttlSecs);
        return true;
    }
}
