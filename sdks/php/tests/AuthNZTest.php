<?php

declare(strict_types=1);

require_once __DIR__ . '/../src/Claims.php';
require_once __DIR__ . '/../src/JwksVerifier.php';
require_once __DIR__ . '/../src/AuthNZClient.php';
require_once __DIR__ . '/../src/WebhookVerifier.php';
require_once __DIR__ . '/../src/Middleware.php';

use L4s3r\AuthNZ\AuthNZClient;
use L4s3r\AuthNZ\Claims;
use L4s3r\AuthNZ\JwksVerifier;
use L4s3r\AuthNZ\WebhookVerifier;

function assertTrue(bool $cond, string $label): void
{
    if (!$cond) {
        fwrite(STDERR, "FAILED: {$label}\n");
        exit(1);
    }
}

// 1. Standard Webhooks
$secret = 'whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw';
$msgId = 'msg_php_sdk_test';
$ts = 1700000000;
$body = '{"type":"user.created","data":{"id":"u-1"}}';
$sig = WebhookVerifier::sign($secret, $msgId, $ts, $body);

assertTrue(str_starts_with($sig, 'v1,'), 'signature prefix');
assertTrue(WebhookVerifier::verify($secret, $msgId, $ts, $body, $sig, 300, $ts + 10), 'valid webhook');
assertTrue(!WebhookVerifier::verify($secret, $msgId, $ts, $body, $sig, 300, $ts + 500), 'expired webhook');
assertTrue(!WebhookVerifier::verify($secret, $msgId, $ts, '{"tampered":true}', $sig, 300, $ts), 'tampered webhook');
assertTrue(!WebhookVerifier::verify($secret, $msgId, $ts, $body, $sig, 0, $ts + 999), 'tolerance 0 defaults to 300s');
assertTrue(WebhookVerifier::verify($secret, 'msg_php_replay', $ts, $body, WebhookVerifier::sign($secret, 'msg_php_replay', $ts, $body), 300, $ts + 5, [WebhookVerifier::class, 'recordMessageId']), 'first replay check passes');
assertTrue(!WebhookVerifier::verify($secret, 'msg_php_replay', $ts, $body, WebhookVerifier::sign($secret, 'msg_php_replay', $ts, $body), 300, $ts + 6, [WebhookVerifier::class, 'recordMessageId']), 'duplicate webhook rejected');

$rejectedHttp = false;
try {
    new JwksVerifier('http://auth.remote.example');
} catch (\InvalidArgumentException $e) {
    $rejectedHttp = true;
}
assertTrue($rejectedHttp, 'non-loopback http rejected by default');
new JwksVerifier('http://localhost:8000');
new JwksVerifier('http://auth.remote.example', allowInsecureHttp: true);

// 2. Role hierarchy (fail-closed + workspace isolation)
$claims = new Claims('u-1', 0, 9999999999, 'j1', 'access', null, ['developer'], 'ws-1', 'admin');
assertTrue($claims->hasRole('viewer'), 'developer >= viewer');
assertTrue(!$claims->hasRole('admin'), 'developer < admin');
assertTrue(!$claims->hasRole('admn'), 'unknown required role fails closed');
assertTrue(!(new Claims('u-s', 0, 9999999999, 'j2', 'access', null, ['superadmin'], null))->hasRole('admn'), 'superadmin unknown role denied');
assertTrue(!(new Claims('u-g', 0, 9999999999, 'j3', 'access', null, ['guest'], null))->hasRole('viewer'), 'unknown caller role denied');
assertTrue($claims->hasWorkspaceRole('ws-1', 'admin'), 'workspace admin on ws-1');
assertTrue(!$claims->hasWorkspaceRole('ws-2', 'viewer'), 'workspace role isolated to ws-1');
assertTrue(!$claims->hasWorkspaceRole('ws-1', 'admn'), 'unknown workspace role denied');
assertTrue((new Claims('u-s', 0, 9999999999, 'j2', 'access', null, ['superadmin'], null))->hasWorkspaceRole('ws-2', 'admin'), 'superadmin overrides workspace');

// 3. Optional live Rust server test
$baseUrl = getenv('AUTHNZ_BASE_URL');
if ($baseUrl !== false && $baseUrl !== '') {
    $suffix = bin2hex(random_bytes(4));
    $email = "php_{$suffix}@example.com";
    $pw = 'PhpSdkPassword!2026';

    $postJson = static function (string $url, array $data): array {
        $ctx = stream_context_create([
            'http' => [
                'method' => 'POST',
                'header' => "Content-Type: application/json\r\n",
                'content' => json_encode($data, JSON_THROW_ON_ERROR),
            ],
        ]);
        $raw = file_get_contents($url, false, $ctx);
        assertTrue($raw !== false, "POST {$url}");
        return json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
    };

    $postJson("{$baseUrl}/auth/register", ['username' => "php_{$suffix}", 'email' => $email, 'password' => $pw]);
    $login = $postJson("{$baseUrl}/auth/login", ['identifier' => $email, 'password' => $pw]);

    $verifier = new JwksVerifier($baseUrl);
    $verified = $verifier->verifyAccessToken($login['access_token']);
    assertTrue($verified->sub === $login['user_id'], 'verified sub matches');
    assertTrue($verified->hasRole('viewer'), 'viewer role');

    $client = new AuthNZClient($baseUrl);
    $intro = $client->introspect($login['access_token']);
    assertTrue(($intro['active'] ?? false) === true, 'introspect active');
    assertTrue($client->checkPermission($login['access_token'], 'delete', 'workspaces', 'ws-1') === false, 'delete denied');
    echo "PHP SDK live Rust server integration test PASSED!\n";
}

echo "PHP SDK tests PASSED!\n";
