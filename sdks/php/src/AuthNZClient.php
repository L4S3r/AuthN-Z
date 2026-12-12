<?php

declare(strict_types=1);

namespace L4s3r\AuthNZ;

use RuntimeException;

/** Zero-dependency PHP client for Auth N&Z RFC 7662 introspection and `/authz/check`. */
final class AuthNZClient
{
    private string $baseUrl;

    public function __construct(
        string $baseUrl,
        private readonly ?string $clientId = null,
        private readonly ?string $clientSecret = null,
        bool $allowInsecureHttp = false,
    ) {
        $this->baseUrl = JwksVerifier::validateBaseUrl($baseUrl, $allowInsecureHttp);
    }

    /** @return array<string, mixed> */
    public function introspect(string $token): array
    {
        $headers = ["Content-Type: application/x-www-form-urlencoded", "Accept: application/json"];
        if ($this->clientId !== null && $this->clientSecret !== null) {
            $headers[] = 'Authorization: Basic ' . base64_encode("{$this->clientId}:{$this->clientSecret}");
        }
        $raw = $this->post("{$this->baseUrl}/oauth/introspect", http_build_query(['token' => $token]), $headers);
        return json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
    }

    /** @param array<string, mixed> $resourceAttributes */
    public function checkPermission(
        string $accessToken,
        string $action,
        string $resourceType,
        string $resourceId = '*',
        array $resourceAttributes = [],
    ): bool {
        $body = json_encode([
            'action' => $action,
            'resource_type' => $resourceType,
            'resource_id' => $resourceId,
            'resource_attributes' => (object) $resourceAttributes,
        ], JSON_THROW_ON_ERROR);

        $raw = $this->post("{$this->baseUrl}/authz/check", $body, [
            'Content-Type: application/json',
            "Authorization: Bearer {$accessToken}",
        ]);
        $data = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
        return (bool) ($data['allowed'] ?? false);
    }

    /** @param string[] $headers */
    private function post(string $url, string $body, array $headers): string
    {
        $ctx = stream_context_create([
            'http' => [
                'method' => 'POST',
                'header' => implode("\r\n", $headers) . "\r\n",
                'content' => $body,
                'timeout' => 5,
                'follow_location' => 0,
                'max_redirects' => 0,
            ],
        ]);
        $res = @file_get_contents($url, false, $ctx);
        if ($res === false) {
            throw new RuntimeException("HTTP POST failed for {$url}");
        }
        return $res;
    }
}
