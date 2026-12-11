# `dev.authnz:authnz-sdk` — Java 17+ / Spring Boot 3 SDK

Zero-dependency Java 17+ SDK for **Auth N&Z v2.0** using JDK built-in `Ed25519`, `HttpClient`, and `HmacSHA256`:
- **`JwksVerifier`**: Caches `/.well-known/jwks.json` and verifies EdDSA JWTs locally with zero external crypto dependencies.
- **`AuthNZClient`**: RFC 7662 `introspect(token)` and `checkPermission(...)` (`POST /authz/check`).
- **`AuthNZServletFilter`**: Jakarta Servlet / Spring Boot 3 filter attaching `AuthNZClaims` on `request.getAttribute("authnz.claims")` with RFC 7807 error envelopes.
- **`WebhookVerifier`**: Standard Webhooks HMAC-SHA256 signing and constant-time verification.

## Usage (Spring Boot 3)

```java
@Bean
public FilterRegistrationBean<AuthNZServletFilter> authnzFilter() {
    var verifier = new JwksVerifier("http://authnz:8000");
    var client = new AuthNZClient("http://authnz:8000");
    var reg = new FilterRegistrationBean<>(new AuthNZServletFilter(verifier, client, "viewer"));
    reg.addUrlPatterns("/api/*");
    return reg;
}
```

## Compile & Run Tests (Zero Dependencies Required)

```bash
javac -d out src/main/java/dev/authnz/*.java src/test/java/dev/authnz/AuthNZSelfTest.java
java -cp out dev.authnz.AuthNZSelfTest

# Live integration test against Rust `authnz serve`
AUTHNZ_BASE_URL=http://127.0.0.1:8000 java -cp out dev.authnz.AuthNZSelfTest
```
