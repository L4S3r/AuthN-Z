package dev.authnz;

import java.util.List;
import java.util.Map;

/** Verified Auth N&Z JWT claims with fail-closed hierarchical global and workspace role checks. */
public record AuthNZClaims(
    String sub,
    long iat,
    long exp,
    String jti,
    String type,
    String familyId,
    List<String> roles,
    String workspaceId,
    String workspaceRole,
    String iss,
    List<String> aud
) {
    public AuthNZClaims(
        String sub,
        long iat,
        long exp,
        String jti,
        String type,
        String familyId,
        List<String> roles,
        String workspaceId
    ) {
        this(sub, iat, exp, jti, type, familyId, roles, workspaceId, null, null, List.of());
    }

    public AuthNZClaims(
        String sub,
        long iat,
        long exp,
        String jti,
        String type,
        String familyId,
        List<String> roles,
        String workspaceId,
        String workspaceRole
    ) {
        this(sub, iat, exp, jti, type, familyId, roles, workspaceId, workspaceRole, null, List.of());
    }

    private static final Map<String, Integer> ROLE_LEVELS = Map.of(
        "superadmin", 5,
        "admin", 4,
        "developer", 3,
        "editor", 2,
        "viewer", 1
    );

    private static final Map<String, Integer> WORKSPACE_ROLE_LEVELS = Map.of(
        "admin", 3,
        "editor", 2,
        "viewer", 1
    );

    public static boolean isKnownRole(String role) {
        return role != null && ROLE_LEVELS.containsKey(role.trim().toLowerCase());
    }

    public static boolean isKnownWorkspaceRole(String role) {
        return role != null && WORKSPACE_ROLE_LEVELS.containsKey(role.trim().toLowerCase());
    }

    public boolean hasRole(String requiredRole) {
        if (requiredRole == null) {
            return false;
        }
        Integer req = ROLE_LEVELS.get(requiredRole.trim().toLowerCase());
        if (req == null || roles == null) {
            return false;
        }
        for (String role : roles) {
            if (role == null) {
                continue;
            }
            Integer cur = ROLE_LEVELS.get(role.trim().toLowerCase());
            if (cur != null && cur >= req) {
                return true;
            }
        }
        return false;
    }

    public boolean hasWorkspaceRole(String targetWorkspaceId, String requiredRole) {
        if (targetWorkspaceId == null || targetWorkspaceId.trim().isEmpty() || requiredRole == null) {
            return false;
        }
        Integer req = WORKSPACE_ROLE_LEVELS.get(requiredRole.trim().toLowerCase());
        if (req == null) {
            return false;
        }
        if (hasRole("superadmin")) {
            return true;
        }
        if (workspaceId == null || !workspaceId.equals(targetWorkspaceId) || workspaceRole == null) {
            return false;
        }
        Integer cur = WORKSPACE_ROLE_LEVELS.get(workspaceRole.trim().toLowerCase());
        return cur != null && cur >= req;
    }
}
