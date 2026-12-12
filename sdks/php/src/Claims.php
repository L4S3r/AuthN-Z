<?php

declare(strict_types=1);

namespace L4s3r\AuthNZ;

/** Verified Auth N&Z JWT claims with hierarchical RBAC role checks. */
final class Claims
{
    private const ROLE_LEVELS = [
        'superadmin' => 5,
        'admin' => 4,
        'developer' => 3,
        'editor' => 2,
        'viewer' => 1,
    ];

    private const WORKSPACE_ROLE_LEVELS = [
        'admin' => 3,
        'editor' => 2,
        'viewer' => 1,
    ];

    /**
     * @param string[] $roles
     * @param string[] $aud
     */
    public function __construct(
        public readonly string $sub,
        public readonly int $iat,
        public readonly int $exp,
        public readonly string $jti,
        public readonly string $type,
        public readonly ?string $familyId,
        public readonly array $roles,
        public readonly ?string $workspaceId,
        public readonly ?string $workspaceRole = null,
        public readonly ?string $iss = null,
        public readonly array $aud = [],
    ) {
    }

    public static function isKnownRole(string $role): bool
    {
        return isset(self::ROLE_LEVELS[strtolower(trim($role))]);
    }

    public static function isKnownWorkspaceRole(string $role): bool
    {
        return isset(self::WORKSPACE_ROLE_LEVELS[strtolower(trim($role))]);
    }

    public function hasRole(string $requiredRole): bool
    {
        $reqKey = strtolower(trim($requiredRole));
        if (!isset(self::ROLE_LEVELS[$reqKey])) {
            return false;
        }
        $reqLevel = self::ROLE_LEVELS[$reqKey];
        foreach ($this->roles as $role) {
            $roleKey = strtolower(trim($role));
            if (isset(self::ROLE_LEVELS[$roleKey]) && self::ROLE_LEVELS[$roleKey] >= $reqLevel) {
                return true;
            }
        }
        return false;
    }

    public function hasWorkspaceRole(string $workspaceId, string $requiredRole): bool
    {
        $reqKey = strtolower(trim($requiredRole));
        if (trim($workspaceId) === '' || !isset(self::WORKSPACE_ROLE_LEVELS[$reqKey])) {
            return false;
        }
        if ($this->hasRole('superadmin')) {
            return true;
        }
        if ($this->workspaceId !== $workspaceId || $this->workspaceRole === null) {
            return false;
        }
        $wsKey = strtolower(trim($this->workspaceRole));
        return isset(self::WORKSPACE_ROLE_LEVELS[$wsKey])
            && self::WORKSPACE_ROLE_LEVELS[$wsKey] >= self::WORKSPACE_ROLE_LEVELS[$reqKey];
    }
}
