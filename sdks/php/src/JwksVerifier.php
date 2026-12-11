<?php

declare(strict_types=1);

namespace L4s3r\AuthNZ;

use RuntimeException;

/**
 * Zero-dependency EdDSA (Ed25519) JWKS verifier using PHP built-in libsodium (`ext-sodium`).
 */
final class JwksVerifier
{
    private string $jwksUrl;
    private int $cacheTtlSeconds;
    /** @var array<string, string> kid => 32-byte raw Ed25519 public key */
    private array $keys = [];
    private int $expiresAt = 0;

    public function __construct(string $baseUrl, int $cacheTtlSeconds = 300)
    {
        $this->jwksUrl = rtrim($baseUrl, '/') . '/.well-known/jwks.json';
        $this->cacheTtlSeconds = $cacheTtlSeconds;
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
        $exp = (int) ($payload['exp'] ?? 0);
        if (time() >= $exp) {
            throw new RuntimeException('Token expired.');
        }
        $type = (string) ($payload['type'] ?? '');
        if ($type !== 'access') {
            throw new RuntimeException("Invalid token type '{$type}'.");
        }

        $roles = [];
        if (isset($payload['roles']) && is_array($payload['roles'])) {
            $roles = array_map('strval', $payload['roles']);
        }

        return new Claims(
            sub: (string) ($payload['sub'] ?? ''),
            iat: (int) ($payload['iat'] ?? 0),
            exp: $exp,
            jti: (string) ($payload['jti'] ?? ''),
            type: $type,
            familyId: isset($payload['family_id']) ? (string) $payload['family_id'] : null,
            roles: $roles,
            workspaceId: isset($payload['workspace_id']) ? (string) $payload['workspace_id'] : null,
        );
    }

    private function resolveKey(?string $kid): string
    {
        if (time() >= $this->expiresAt || ($kid !== null && !isset($this->keys[$kid]))) {
            $this->refresh();
        }
        if ($kid !== null && isset($this->keys[$kid])) {
            return $this->keys[$kid];
        }
        if ($kid === null && count($this->keys) > 0) {
            return reset($this->keys);
        }
        throw new RuntimeException("Signing key kid='{$kid}' not found in JWKS.");
    }

    private function refresh(): void
    {
        $ctx = stream_context_create([
            'http' => [
                'method' => 'GET',
                'header' => "Accept: application/json\r\n",
                'timeout' => 5,
            ],
        ]);
        $raw = @file_get_contents($this->jwksUrl, false, $ctx);
        if ($raw === false) {
            throw new RuntimeException("Failed to fetch JWKS from {$this->jwksUrl}");
        }
        $doc = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
        $next = [];
        foreach ($doc['keys'] ?? [] as $k) {
            if (($k['kty'] ?? null) === 'OKP' && ($k['crv'] ?? null) === 'Ed25519' && !empty($k['kid']) && !empty($k['x'])) {
                $pub = self::base64UrlDecode((string) $k['x']);
                if (strlen($pub) === SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
                    $next[(string) $k['kid']] = $pub;
                }
            }
        }
        $this->keys = $next;
        $this->expiresAt = time() + $this->cacheTtlSeconds;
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
