# Changelog

All notable changes to `l4s3r-authnz` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [3.0.1](https://github.com/L4S3r/AuthN-Z/compare/v3.0.0...v3.0.1) (2026-12-12)


### Bug Fixes

* **build:** publish releases to PyPI (manylinux wheel tag and release-please dispatch) ([#5](https://github.com/L4S3r/AuthN-Z/issues/5)) ([8f8458b](https://github.com/L4S3r/AuthN-Z/commit/8f8458b76ffa34c53fd98f1cba68e91a2da78386))

## [3.0.0](https://github.com/L4S3r/AuthN-Z/compare/v2.1.0...v3.0.0) (2026-12-12)


### ⚠ BREAKING CHANGES

* **security:** Run `authnz migrate` before deploying in production; migration 0006_security_hardening.sql adds columns every user query reads.

### Bug Fixes

* **security:** remediate security review findings across server, SDKs, bindings and infra ([#3](https://github.com/L4S3r/AuthN-Z/issues/3)) ([1b0f5ca](https://github.com/L4S3r/AuthN-Z/commit/1b0f5ca670697f75ec68b251ba326cbc85871ab4))

## [2.1.0](https://github.com/L4S3r/AuthN-Z/compare/v2.0.0...v2.1.0) (2026-12-12)


### Features

* **api:** add email verification, magic link otp, and account linking ([60b6002](https://github.com/L4S3r/AuthN-Z/commit/60b6002d37066476403cfe980c6e0db5c5d57c17))
* **api:** add live openapi 3.1, embedded regorus engine, and admin console ui ([4e1b1ea](https://github.com/L4S3r/AuthN-Z/commit/4e1b1eac38599431b712c9e4bd0c4c85c2269bf8))
* **api:** add oauth 2.1 m2m tokens, dynamic oidc, and pure-rust saml 2.0 sso ([a82a032](https://github.com/L4S3r/AuthN-Z/commit/a82a0321d5eabf506807cef28f15b01085ea586e))
* **api:** upgrade webauthn passkeys to level 3 with indexed credentials ([f0e8a20](https://github.com/L4S3r/AuthN-Z/commit/f0e8a20cae10b9e1e26dc81a94304c3e6fd516e7))
* **web:** add zero-dependency browser, react, and vue client sdk ([06ced5f](https://github.com/L4S3r/AuthN-Z/commit/06ced5f4f76d08efec6d1d820fe06d013100e17d))


### Bug Fixes

* **tools:** drop unimported AsyncClient annotation for python 3.12 contract tests ([e4896ef](https://github.com/L4S3r/AuthN-Z/commit/e4896ef6273e2f40d9196b6af6426f95a24827f9))


### Documentation

* **docs:** consolidate roadmap, extract tasktracker roadmap, and remove obsolete v1 doc ([a568051](https://github.com/L4S3r/AuthN-Z/commit/a568051255fc2502424376b88dd658488d0efacd))
* **docs:** move roadmap files into docs/ and record v2.2+ next wave ([5a5e7ad](https://github.com/L4S3r/AuthN-Z/commit/5a5e7ad3d026689cdba55adcbca0c5246f4b7be1))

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
