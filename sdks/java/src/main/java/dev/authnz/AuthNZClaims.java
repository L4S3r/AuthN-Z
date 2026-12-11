package dev.authnz;

import java.util.List;
import java.util.Map;

/** Verified Auth N&Z JWT claims with hierarchical role checks. */
public record AuthNZClaims(
    String sub,
    long iat,
    long exp,
    String jti,
    String type,
    String familyId,
    List<String> roles,
    String workspaceId
) {
    private static final Map<String, Integer> ROLE_LEVELS = Map.of(
        "superadmin", 5,
        "admin", 4,
        "developer", 3,
        "editor", 2,
        "viewer", 1
    );

    public boolean hasRole(String requiredRole) {
        int req = ROLE_LEVELS.getOrDefault(requiredRole.toLowerCase(), 0);
        for (String role : roles) {
            if (ROLE_LEVELS.getOrDefault(role.toLowerCase(), 0) >= req) {
                return true;
            }
        }
        return false;
    }
}
