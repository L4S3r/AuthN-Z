# `l4s3r-authnz` — Ruby 3.1+ / Rack / Rails SDK

Zero-dependency Ruby 3.1+ gem for **Auth N&Z v2.0** using Ruby stdlib OpenSSL 3 (`Ed25519` SPKI verification):
- **`AuthNZ::JwksVerifier`**: Caches `/.well-known/jwks.json` and verifies EdDSA JWTs locally.
- **`AuthNZ::Client`**: RFC 7662 `introspect` and `check_permission` (`POST /authz/check`).
- **`AuthNZ::RackMiddleware`**: Rack / Rails middleware validating Bearer token or `access_token` cookie and setting `env["authnz.claims"]` with RFC 7807 JSON errors.
- **`AuthNZ::Webhooks`**: Standard Webhooks HMAC-SHA256 signing & constant-time verification.

## Usage (Rails / Rack)

```ruby
verifier = AuthNZ::JwksVerifier.new("http://authnz:8000")
client = AuthNZ::Client.new("http://authnz:8000")

use AuthNZ::RackMiddleware, verifier: verifier, client: client, required_role: "viewer"
```

## Testing

```bash
ruby test/test_authnz.rb

# Live integration test against Rust `authnz serve`
AUTHNZ_BASE_URL=http://127.0.0.1:8000 ruby test/test_authnz.rb
```
