<?php

declare(strict_types=1);

namespace L4s3r\AuthNZ;

use Closure;
use RuntimeException;

/**
 * Framework-agnostic / Laravel-compatible middleware authenticating incoming HTTP requests
 * against Auth N&Z JWKS (+ optional RFC 7662 introspection & role check).
 */
final class Middleware
{
    public function __construct(
        private readonly JwksVerifier $verifier,
        private readonly ?AuthNZClient $client = null,
        private readonly ?string $requiredRole = null,
    ) {
    }

    /**
     * Authenticate a token extracted from Authorization header or `access_token` cookie.
     *
     * @throws RuntimeException with HTTP status code (401 or 403) on failure.
     */
    public function authenticate(?string $authorizationHeader, ?string $cookieToken = null): Claims
    {
        $token = null;
        if ($authorizationHeader !== null && preg_match('/^Bearer\s+(.+)$/i', trim($authorizationHeader), $m)) {
            $token = trim($m[1]);
        } elseif ($cookieToken !== null && $cookieToken !== '') {
            $token = $cookieToken;
        }

        if ($token === null || $token === '') {
            throw new RuntimeException('Missing access token.', 401);
        }

        try {
            $claims = $this->verifier->verifyAccessToken($token);
        } catch (\Throwable $e) {
            throw new RuntimeException($e->getMessage(), 401, $e);
        }

        if ($this->client !== null) {
            $intro = $this->client->introspect($token);
            if (empty($intro['active'])) {
                throw new RuntimeException('Token has been revoked.', 401);
            }
        }

        if ($this->requiredRole !== null && !$claims->hasRole($this->requiredRole)) {
            throw new RuntimeException("Missing required role '{$this->requiredRole}'.", 403);
        }

        return $claims;
    }

    /**
     * Laravel middleware entrypoint (`handle($request, Closure $next)`).
     *
     * @param object $request Laravel Illuminate\Http\Request
     */
    public function handle(object $request, Closure $next): mixed
    {
        $authHeader = method_exists($request, 'header') ? $request->header('Authorization') : null;
        $cookieToken = method_exists($request, 'cookie') ? $request->cookie('access_token') : null;

        try {
            $claims = $this->authenticate(is_string($authHeader) ? $authHeader : null, is_string($cookieToken) ? $cookieToken : null);
        } catch (RuntimeException $e) {
            $status = $e->getCode() === 403 ? 403 : 401;
            $code = $status === 403 ? 'FORBIDDEN' : 'UNAUTHORIZED';
            $payload = [
                'type' => 'https://errors.authnz.dev/' . strtolower($code),
                'title' => $status === 403 ? 'Forbidden' : 'Unauthorized',
                'status' => $status,
                'detail' => $e->getMessage(),
                'code' => $code,
            ];
            if (function_exists('response')) {
                return response()->json($payload, $status);
            }
            http_response_code($status);
            header('Content-Type: application/json');
            echo json_encode($payload);
            return null;
        }

        if (isset($request->attributes) && method_exists($request->attributes, 'set')) {
            $request->attributes->set('authnz_claims', $claims);
        }
        return $next($request);
    }
}
