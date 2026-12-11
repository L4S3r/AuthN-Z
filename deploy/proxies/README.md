# Reverse-Proxy Forward-Auth Configurations (`deploy/proxies/`)

Drop any of these configurations in front of a backend service in **any programming language** to delegate authentication and route-level authorization (`policies/routes.yaml`) to Auth N&Z `GET /authz/forward`.

- **[`Caddyfile`](Caddyfile)**: Caddy v2 `forward_auth` copying `X-Auth-User-Id`, `X-Auth-Email`, `X-Auth-Roles`, `X-Auth-Workspace-Id`.
- **[`nginx.conf`](nginx.conf)**: Nginx `auth_request` forwarding `X-Forwarded-Method` & `X-Forwarded-Uri`.
- **[`traefik.yml`](traefik.yml)**: Traefik v3 `forwardAuth` middleware configuration.

See [`policies/routes.yaml`](../../policies/routes.yaml) to customize public, role-gated, and permission-gated URL rules, and [`docs/integration/language-agnostic.md`](../../docs/integration/language-agnostic.md) for the full integration walkthrough.
