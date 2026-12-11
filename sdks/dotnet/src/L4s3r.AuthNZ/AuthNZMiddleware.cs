using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;

namespace L4s3r.AuthNZ;

public sealed class AuthNZMiddlewareOptions
{
    public required JwksVerifier Verifier { get; init; }
    public AuthNZClient? Client { get; init; }
    public string? RequiredRole { get; init; }
}

/// <summary>ASP.NET Core middleware validating Auth N&amp;Z EdDSA tokens and emitting RFC 7807 errors.</summary>
public sealed class AuthNZMiddleware
{
    public const string ClaimsItemKey = "AuthNZ.Claims";

    private readonly RequestDelegate _next;
    private readonly AuthNZMiddlewareOptions _options;

    public AuthNZMiddleware(RequestDelegate next, AuthNZMiddlewareOptions options)
    {
        _next = next;
        _options = options;
    }

    public async Task InvokeAsync(HttpContext context)
    {
        var token = ExtractBearerOrCookie(context.Request);
        if (string.IsNullOrEmpty(token))
        {
            await WriteProblemAsync(context, StatusCodes.Status401Unauthorized, "UNAUTHORIZED", "Unauthorized", "Missing access token.");
            return;
        }

        AuthNZClaims claims;
        try
        {
            claims = await _options.Verifier.VerifyAccessTokenAsync(token, context.RequestAborted);
        }
        catch (Exception ex)
        {
            await WriteProblemAsync(context, StatusCodes.Status401Unauthorized, "INVALID_TOKEN", "Unauthorized", ex.Message);
            return;
        }

        if (_options.Client is not null)
        {
            var intro = await _options.Client.IntrospectAsync(token, context.RequestAborted);
            if (!intro.Active)
            {
                await WriteProblemAsync(context, StatusCodes.Status401Unauthorized, "TOKEN_REVOKED", "Unauthorized", "Token has been revoked.");
                return;
            }
        }

        if (!string.IsNullOrEmpty(_options.RequiredRole) && !claims.HasRole(_options.RequiredRole))
        {
            await WriteProblemAsync(context, StatusCodes.Status403Forbidden, "FORBIDDEN", "Forbidden", $"Missing required role '{_options.RequiredRole}'.");
            return;
        }

        context.Items[ClaimsItemKey] = claims;
        var identityClaims = new List<Claim> { new(ClaimTypes.NameIdentifier, claims.Sub) };
        identityClaims.AddRange(claims.Roles.Select(r => new Claim(ClaimTypes.Role, r)));
        context.User = new ClaimsPrincipal(new ClaimsIdentity(identityClaims, "AuthNZ"));

        await _next(context);
    }

    private static string? ExtractBearerOrCookie(HttpRequest request)
    {
        if (request.Headers.TryGetValue("Authorization", out var authValues))
        {
            var raw = authValues.FirstOrDefault();
            if (!string.IsNullOrWhiteSpace(raw) && raw.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
                return raw[7..].Trim();
        }
        return request.Cookies.TryGetValue("access_token", out var cookieVal) ? cookieVal : null;
    }

    private static async Task WriteProblemAsync(HttpContext ctx, int status, string code, string title, string detail)
    {
        ctx.Response.StatusCode = status;
        ctx.Response.ContentType = "application/json";
        var payload = JsonSerializer.Serialize(new
        {
            type = $"https://errors.authnz.dev/{code.ToLowerInvariant().Replace('_', '-')}",
            title,
            status,
            detail,
            code,
        });
        await ctx.Response.WriteAsync(payload);
    }
}

public static class AuthNZApplicationBuilderExtensions
{
    public static IApplicationBuilder UseAuthNZ(this IApplicationBuilder app, AuthNZMiddlewareOptions options)
        => app.UseMiddleware<AuthNZMiddleware>(options);

    public static AuthNZClaims? GetAuthNZClaims(this HttpContext context)
        => context.Items.TryGetValue(AuthNZMiddleware.ClaimsItemKey, out var val) ? val as AuthNZClaims : null;
}
