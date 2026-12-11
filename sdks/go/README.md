# `github.com/L4S3r/AuthN-Z/sdks/go` — Go SDK

Zero-dependency Go standard-library SDK for **Auth N&Z v2.0**:
- **`NewJWKSVerifier`**: Caches `/.well-known/jwks.json` and verifies EdDSA (`crypto/ed25519`) JWTs locally.
- **`Client`**: RFC 7662 `Introspect` (with optional HTTP Basic `service_clients` auth) and `CheckPermission` (`POST /authz/check`).
- **`RequireAuth` (`net/http` middleware)**: Validates Bearer token or `access_token` cookie, enforces optional minimum role, and attaches `*Claims` via `ClaimsFromContext`.
- **`VerifyStandardWebhook`**: Constant-time HMAC-SHA256 Standard Webhooks verification.

## Usage

```go
verifier := authnz.NewJWKSVerifier("http://127.0.0.1:8000", 5*time.Minute)

mux := http.NewServeMux()
mux.Handle("/api/admin", authnz.RequireAuth(verifier, "admin")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
    claims, _ := authnz.ClaimsFromContext(r.Context())
    fmt.Fprintf(w, "hello %s", claims.Sub)
})))
```

## Testing

```bash
go test -v ./...
```
