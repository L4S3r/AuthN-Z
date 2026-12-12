using System.Text.Json.Serialization;

namespace L4s3r.AuthNZ;

/// <summary>Verified Auth N&amp;Z JWT claims.</summary>
public sealed class AuthNZClaims
{
    private static readonly Dictionary<string, int> RoleHierarchy = new(StringComparer.OrdinalIgnoreCase)
    {
        ["superadmin"] = 5,
        ["admin"] = 4,
        ["developer"] = 3,
        ["editor"] = 2,
        ["viewer"] = 1,
    };

    private static readonly Dictionary<string, int> WorkspaceRoleHierarchy = new(StringComparer.OrdinalIgnoreCase)
    {
        ["admin"] = 3,
        ["editor"] = 2,
        ["viewer"] = 1,
    };

    [JsonPropertyName("sub")]
    public string Sub { get; set; } = string.Empty;

    [JsonPropertyName("iat")]
    public long Iat { get; set; }

    [JsonPropertyName("exp")]
    public long Exp { get; set; }

    [JsonPropertyName("jti")]
    public string Jti { get; set; } = string.Empty;

    [JsonPropertyName("type")]
    public string Type { get; set; } = string.Empty;

    [JsonPropertyName("iss")]
    public string? Iss { get; set; }

    [JsonPropertyName("aud")]
    public System.Text.Json.JsonElement? Aud { get; set; }

    [JsonPropertyName("family_id")]
    public string? FamilyId { get; set; }

    public bool MatchesAudience(string expectedAudience)
    {
        if (string.IsNullOrWhiteSpace(expectedAudience) || Aud is null)
            return false;
        var el = Aud.Value;
        if (el.ValueKind == System.Text.Json.JsonValueKind.String)
            return string.Equals(el.GetString(), expectedAudience, StringComparison.Ordinal);
        if (el.ValueKind == System.Text.Json.JsonValueKind.Array)
        {
            foreach (var item in el.EnumerateArray())
            {
                if (item.ValueKind == System.Text.Json.JsonValueKind.String
                    && string.Equals(item.GetString(), expectedAudience, StringComparison.Ordinal))
                {
                    return true;
                }
            }
        }
        return false;
    }

    [JsonPropertyName("roles")]
    public List<string> Roles { get; set; } = [];

    [JsonPropertyName("workspace_id")]
    public string? WorkspaceId { get; set; }

    [JsonPropertyName("workspace_role")]
    public string? WorkspaceRole { get; set; }

    public static bool IsKnownRole(string? role) =>
        !string.IsNullOrWhiteSpace(role) && RoleHierarchy.ContainsKey(role.Trim());

    public static bool IsKnownWorkspaceRole(string? role) =>
        !string.IsNullOrWhiteSpace(role) && WorkspaceRoleHierarchy.ContainsKey(role.Trim());

    public bool HasRole(string requiredRole)
    {
        if (string.IsNullOrWhiteSpace(requiredRole) || !RoleHierarchy.TryGetValue(requiredRole.Trim(), out var reqLevel))
            return false;

        return Roles.Any(r =>
            !string.IsNullOrWhiteSpace(r)
            && RoleHierarchy.TryGetValue(r.Trim(), out var cur)
            && cur >= reqLevel);
    }

    public bool HasWorkspaceRole(string workspaceId, string requiredRole)
    {
        if (string.IsNullOrWhiteSpace(workspaceId)
            || string.IsNullOrWhiteSpace(requiredRole)
            || !WorkspaceRoleHierarchy.TryGetValue(requiredRole.Trim(), out var reqLevel))
        {
            return false;
        }

        if (HasRole("superadmin"))
            return true;

        if (!string.Equals(WorkspaceId, workspaceId, StringComparison.Ordinal) || string.IsNullOrWhiteSpace(WorkspaceRole))
            return false;

        return WorkspaceRoleHierarchy.TryGetValue(WorkspaceRole.Trim(), out var cur) && cur >= reqLevel;
    }
}
