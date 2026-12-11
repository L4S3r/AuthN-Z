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

    /** @param string[] $roles */
    public function __construct(
        public readonly string $sub,
        public readonly int $iat,
        public readonly int $exp,
        public readonly string $jti,
        public readonly string $type,
        public readonly ?string $familyId,
        public readonly array $roles,
        public readonly ?string $workspaceId,
    ) {
    }

    public function hasRole(string $requiredRole): bool
    {
        $reqLevel = self::ROLE_LEVELS[strtolower($requiredRole)] ?? 0;
        foreach ($this->roles as $role) {
            if ((self::ROLE_LEVELS[strtolower($role)] ?? 0) >= $reqLevel) {
                return true;
            }
        }
        return false;
    }
}
