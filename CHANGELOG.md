# Changelog

All notable changes to `l4s3r-authnz` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.0.0](https://github.com/L4S3r/AuthN-Z/compare/v1.2.2...v2.0.0) (2026-12-11)


### ⚠ BREAKING CHANGES

* **api:** Legacy in-process Python FastAPI auth routers, root server/CLI modules, and Alembic migrations are removed in v2.0.0; run the standalone Rust authnz service or embed authnz-server.
* **api:** The Auth N&Z IAM server and CLI are now implemented in Rust (authnz binary) with SQLx migrations and asymmetric EdDSA JWKS support.

### Features

* **api:** add live signing key hot-reload and redis cluster sync ([4a83642](https://github.com/L4S3r/AuthN-Z/commit/4a836421146e9a3d6a8382f7ec2c390939eeea05))
* **api:** rewrite iam engine in rust with language-agnostic interop surface ([8445d97](https://github.com/L4S3r/AuthN-Z/commit/8445d97a751132b6d30123aceb7d9c4d9ff971e6))
* **tools:** add c ffi bindings plus dotnet, java, php, and ruby sdks ([5a2d7a6](https://github.com/L4S3r/AuthN-Z/commit/5a2d7a6813ce40d04fc3b3df38d04ede7bdeb2a6))
* **tools:** add pyo3, napi-rs, and wasm bindings plus typescript, go, and python v2 sdks ([f2d8873](https://github.com/L4S3r/AuthN-Z/commit/f2d88739de5818ec2584a175365a7f3d4bdb20bf))


### Bug Fixes

* **infra:** yield external url in contract fixture and add greenlet for async sqlalchemy ([c77b586](https://github.com/L4S3r/AuthN-Z/commit/c77b5868fdac657560f14b30a7522a233ce0d903))
* **tools:** assert compiled sqlalchemy bind params in tasktracker wildcard test ([6d5f563](https://github.com/L4S3r/AuthN-Z/commit/6d5f56318e35c0a4a52be63f37f6fc6355ba6c1f))


### Code Refactoring

* **api:** extract and decouple tasktracker domain app onto auth_nz v2 sdk ([9ecebe4](https://github.com/L4S3r/AuthN-Z/commit/9ecebe46e85b8f32b55d30f9ca0070bd17c8657e))
* **api:** retire legacy v1 python server, cli, and alembic migrations ([30b0dcf](https://github.com/L4S3r/AuthN-Z/commit/30b0dcf36c012956344fb47e1311d72735046af5))


### Documentation

* **contracts:** freeze v1 openapi contract, compatibility spec, and golden fixtures ([a037806](https://github.com/L4S3r/AuthN-Z/commit/a03780630f08822b9e11c6d71e245bd2f8e0024a))
* **docs:** synchronize readmes, agent skill, env template, and sdk docs for rust v2.0 ([baeec08](https://github.com/L4S3r/AuthN-Z/commit/baeec083c826fc09e877b9ce71924445e442a907))

## [1.2.0] - 2026-08-31

### Security
- **OAuth Target Origin Validation**: Enforced strict allowlist validation (`ALLOWED_FRONTEND_ORIGINS`) on client-supplied OAuth login and callback target URLs, Origin headers, and Referer headers to prevent unauthorized open redirects and token leakage.

### Added
- **Microsoft Entra ID OAuth Provider**: Added native support for Microsoft Entra ID (Azure AD) OAuth 2.0 / OpenID Connect authentication using Microsoft identity platform v2.0 endpoints (`login.microsoftonline.com`) and Microsoft Graph API (`graph.microsoft.com/v1.0/me`).
- **Environment Configuration**: Introduced `MICROSOFT_CLIENT_ID`, `MICROSOFT_CLIENT_SECRET`, `MICROSOFT_TENANT_ID` (defaulting to `"common"`), `MICROSOFT_REDIRECT_URI`, and `ALLOWED_FRONTEND_ORIGINS`.
