# `L4s3r.AuthNZ` — C# / .NET 8+ / ASP.NET Core SDK

Managed .NET 8+ SDK and ASP.NET Core middleware for **Auth N&Z v2.0**:
- **`JwksVerifier`**: Caches `/.well-known/jwks.json` and verifies Ed25519 (EdDSA) JWTs locally.
- **`AuthNZClient`**: RFC 7662 `IntrospectAsync` and `CheckPermissionAsync` (`POST /authz/check`).
- **`UseAuthNZ(...)` Middleware**: Validates Bearer token or `access_token` cookie, enforces optional role hierarchy, populates `HttpContext.User` + `HttpContext.GetAuthNZClaims()`, and emits RFC 7807 Problem Details on 401/403.
- **`WebhookVerifier`**: Standard Webhooks HMAC-SHA256 signing & constant-time verification.

## Usage (ASP.NET Core)

```csharp
using L4s3r.AuthNZ;

var verifier = new JwksVerifier("http://authnz:8000");
var client = new AuthNZClient("http://authnz:8000");

app.UseAuthNZ(new AuthNZMiddlewareOptions
{
    Verifier = verifier,
    Client = client,
    RequiredRole = "viewer",
});

app.MapGet("/api/me", (HttpContext ctx) => Results.Ok(ctx.GetAuthNZClaims()));
```

## Testing

```bash
dotnet test tests/L4s3r.AuthNZ.Tests/L4s3r.AuthNZ.Tests.csproj

# Live integration test against Rust `authnz serve`
AUTHNZ_BASE_URL=http://127.0.0.1:8000 dotnet test tests/L4s3r.AuthNZ.Tests/L4s3r.AuthNZ.Tests.csproj
```
