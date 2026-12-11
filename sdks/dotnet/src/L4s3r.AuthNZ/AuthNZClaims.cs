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

    [JsonPropertyName("family_id")]
    public string? FamilyId { get; set; }

    [JsonPropertyName("roles")]
    public List<string> Roles { get; set; } = [];

    [JsonPropertyName("workspace_id")]
    public string? WorkspaceId { get; set; }

    public bool HasRole(string requiredRole)
    {
        var reqLevel = RoleHierarchy.TryGetValue(requiredRole, out var lvl) ? lvl : 0;
        return Roles.Any(r => (RoleHierarchy.TryGetValue(r, out var cur) ? cur : 0) >= reqLevel);
    }
}
