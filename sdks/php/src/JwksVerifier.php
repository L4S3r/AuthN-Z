<?php

declare(strict_types=1);

namespace L4s3r\AuthNZ;

use InvalidArgumentException;
use RuntimeException;

/**
 * Zero-dependency EdDSA (Ed25519) JWKS verifier using PHP built-in libsodium (`ext-sodium`).
 * Includes unknown-kid refresh cooldown + negative caching, HTTPS enforcement (loopback allowed),
 * disabled HTTP redirects (`follow_location => 0`), and optional `iss`/`aud` pinning.
 */
final class JwksVerifier
{
    private const MAX_NEGATIVE_CACHE_ENTRIES = 1000;

    private string $jwksUrl;
    private int $cacheTtlSeconds;
    private int $minRefreshIntervalSeconds;
    private ?string $expectedIssuer;
    private ?string $expectedAudience;
    /** @var array<string, string> kid => 32-byte raw Ed25519 public key */
    private array $keys = [];
    /** @var array<string, int> kid => unix expiry timestamp */
    private array $unknownKids = [];
    private int $expiresAt = 0;
    private int $lastRefreshAt = 0;

    public function __construct(
        string $baseUrl,
        int $cacheTtlSeconds = 300,
        ?string $issuer = null,
        ?string $audience = null,
        int $minRefreshIntervalSeconds = 30,
        bool $allowInsecureHttp = false,
    ) {
        $validated = self::validateBaseUrl($baseUrl, $allowInsecureHttp);
        $this->jwksUrl = $validated . '/.well-known/jwks.json';
        $this->cacheTtlSeconds = max(1, $cacheTtlSeconds);
        $this->minRefreshIntervalSeconds = max(0, $minRefreshIntervalSeconds);
        $this->expectedIssuer = ($issuer !== null && trim($issuer) !== '') ? rtrim(trim($issuer), '/') : null;
        $this->expectedAudience = ($audience !== null && trim($audience) !== '') ? trim($audience) : null;
    }

    public static function validateBaseUrl(string $baseUrl, bool $allowInsecureHttp = false): string
    {
        $cleaned = rtrim(trim($baseUrl), '/');
        $parts = parse_url($cleaned);
        if (!is_array($parts) || empty($parts['scheme']) || empty($parts['host'])) {
            throw new InvalidArgumentException("Invalid Auth N&Z base URL '{$baseUrl}'.");
        }
        $scheme = strtolower((string) $parts['scheme']);
        if ($scheme === 'https') {
            return $cleaned;
        }
        if ($scheme === 'http') {
            $host = strtolower((string) $parts['host']);
            if ($allowInsecureHttp || in_array($host, ['localhost', '127.0.0.1', '::1', '[::1]'], true)) {
                return $cleaned;
            }
            throw new InvalidArgumentException(
                "Insecure HTTP base URL '{$baseUrl}' is rejected for non-loopback hosts. Use https:// or pass allowInsecureHttp: true."
            );
        }
        throw new InvalidArgumentException("Unsupported Auth N&Z base URL scheme '{$scheme}' (expected https).");
    }

    public function verifyAccessToken(string $token): Claims
    {
        $parts = explode('.', $token);
        if (count($parts) !== 3) {
            throw new RuntimeException('Malformed JWT.');
        }

        [$headerB64, $payloadB64, $sigB64] = $parts;
        $header = json_decode(self::base64UrlDecode($headerB64), true, 512, JSON_THROW_ON_ERROR);
        if (($header['alg'] ?? null) !== 'EdDSA') {
            throw new RuntimeException('Unsupported JWT algorithm (expected EdDSA).');
        }

        $kid = isset($header['kid']) ? (string) $header['kid'] : null;
        $pubKey = $this->resolveKey($kid);
        $sig = self::base64UrlDecode($sigB64);

        if (!sodium_crypto_sign_verify_detached($sig, "{$headerB64}.{$payloadB64}", $pubKey)) {
            throw new RuntimeException('Invalid JWT Ed25519 signature.');
        }

        $payload = json_decode(self::base64UrlDecode($payloadB64), true, 512, JSON_THROW_ON_ERROR);
        $sub = isset($payload['sub']) ? (string) $payload['sub'] : '';
        $jti = isset($payload['jti']) ? (string) $payload['jti'] : '';
        $iat = isset($payload['iat']) && is_numeric($payload['iat']) ? (int) $payload['iat'] : 0;
        $exp = isset($payload['exp']) && is_numeric($payload['exp']) ? (int) $payload['exp'] : 0;
        if ($sub === '' || $jti === '' || $iat <= 0 || $exp <= 0) {
            throw new RuntimeException('JWT missing required claims (sub, jti, iat, exp).');
        }
        if (time() >= $exp) {
            throw new RuntimeException('Token expired.');
        }
        $type = (string) ($payload['type'] ?? '');
        if ($type !== 'access') {
            throw new RuntimeException("Invalid token type '{$type}'.");
        }

        $iss = isset($payload['iss']) ? (string) $payload['iss'] : null;
        $aud = [];
        if (isset($payload['aud']) && is_string($payload['aud']) && $payload['aud'] !== '') {
            $aud = [$payload['aud']];
        } elseif (isset($payload['aud']) && is_array($payload['aud'])) {
            $aud = array_values(array_map('strval', $payload['aud']));
        }

        if ($this->expectedIssuer !== null) {
            $actualIss = $iss !== null ? rtrim(trim($iss), '/') : '';
            if ($actualIss !== $this->expectedIssuer) {
                throw new RuntimeException("JWT issuer mismatch: expected '{$this->expectedIssuer}', got '{$actualIss}'.");
            }
        }
        if ($this->expectedAudience !== null && !in_array($this->expectedAudience, $aud, true)) {
            throw new RuntimeException("JWT audience mismatch: expected '{$this->expectedAudience}'.");
        }

        $roles = [];
        if (isset($payload['roles']) && is_array($payload['roles'])) {
            $roles = array_map('strval', $payload['roles']);
        }

        return new Claims(
            sub: $sub,
            iat: $iat,
            exp: $exp,
            jti: $jti,
            type: $type,
            familyId: isset($payload['family_id']) ? (string) $payload['family_id'] : null,
            roles: $roles,
            workspaceId: isset($payload['workspace_id']) ? (string) $payload['workspace_id'] : null,
            workspaceRole: isset($payload['workspace_role']) ? (string) $payload['workspace_role'] : null,
            iss: $iss,
            aud: $aud,
        );
    }

    private function resolveKey(?string $kid): string
    {
        $now = time();
        $expired = $this->lastRefreshAt === 0 || $now >= $this->expiresAt;

        if ($expired) {
            $this->refresh();
        } elseif ($kid !== null && !isset($this->keys[$kid])) {
            $negExp = $this->unknownKids[$kid] ?? 0;
            if ($negExp > $now) {
                throw new RuntimeException("Signing key kid='{$kid}' not found in JWKS.");
            }
            if (($now - $this->lastRefreshAt) >= $this->minRefreshIntervalSeconds) {
                $this->refresh();
            }
        }

        if ($kid !== null && isset($this->keys[$kid])) {
            return $this->keys[$kid];
        }
        if ($kid === null && count($this->keys) > 0) {
            return reset($this->keys);
        }
        if ($kid !== null) {
            $this->recordUnknownKid($kid);
        }
        throw new RuntimeException("Signing key kid='{$kid}' not found in JWKS.");
    }

    private function recordUnknownKid(string $kid): void
    {
        $now = time();
        if (count($this->unknownKids) >= self::MAX_NEGATIVE_CACHE_ENTRIES) {
            $this->unknownKids = array_filter($this->unknownKids, static fn (int $exp): bool => $exp > $now);
            if (count($this->unknownKids) >= self::MAX_NEGATIVE_CACHE_ENTRIES) {
                $this->unknownKids = [];
            }
        }
        $this->unknownKids[$kid] = $now + max(1, $this->minRefreshIntervalSeconds);
    }

    private function refresh(): void
    {
        $ctx = stream_context_create([
            'http' => [
                'method' => 'GET',
                'header' => "Accept: application/json\r\n",
                'timeout' => 5,
                'follow_location' => 0,
                'max_redirects' => 0,
            ],
        ]);
        $raw = @file_get_contents($this->jwksUrl, false, $ctx);
        if ($raw === false) {
            throw new RuntimeException("Failed to fetch JWKS from {$this->jwksUrl}");
        }
        $doc = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
        $next = [];
        foreach ($doc['keys'] ?? [] as $k) {
            if (
                ($k['kty'] ?? null) === 'OKP'
                && ($k['crv'] ?? null) === 'Ed25519'
                && (!isset($k['alg']) || $k['alg'] === 'EdDSA')
                && !empty($k['kid'])
                && !empty($k['x'])
            ) {
                $pub = self::base64UrlDecode((string) $k['x']);
                if (strlen($pub) === SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
                    $next[(string) $k['kid']] = $pub;
                }
            }
        }
        $now = time();
        $this->keys = $next;
        $this->unknownKids = [];
        $this->lastRefreshAt = $now;
        $this->expiresAt = $now + $this->cacheTtlSeconds;
    }

    private static function base64UrlDecode(string $input): string
    {
        $padded = strtr($input, '-_', '+/');
        $rem = strlen($padded) % 4;
        if ($rem > 0) {
            $padded .= str_repeat('=', 4 - $rem);
        }
        $decoded = base64_decode($padded, true);
        if ($decoded === false) {
            throw new RuntimeException('Invalid base64url encoding.');
        }
        return $decoded;
    }
}
