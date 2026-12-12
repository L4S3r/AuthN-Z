# Security Policy

## Supported Versions

Security fixes are released for the latest minor version of Auth N&Z. Please upgrade to the most
recent release before reporting an issue, and check the [releases](https://github.com/L4S3r/AuthN-Z/releases)
and [security advisories](https://github.com/L4S3r/AuthN-Z/security/advisories) for known issues.

| Version | Supported |
|---------|-----------|
| Latest release | ✅ |
| Older releases | ❌ |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, discussions, or pull requests.**

Report them privately through GitHub's
[private vulnerability reporting](https://github.com/L4S3r/AuthN-Z/security/advisories/new)
(**Security** tab → **Report a vulnerability**).

Please include as much of the following as you can:

- The affected component (server, a specific SDK, a native binding, TaskTracker, deployment files)
- The affected version or commit
- Steps to reproduce, or a proof of concept
- The impact you expect (for example account takeover, privilege escalation, data exposure)

## What to Expect

- We aim to acknowledge reports within **3 business days**.
- We will keep you informed while we investigate and prepare a fix.
- Once a fix is released, we will publish a GitHub Security Advisory and credit you unless you prefer
  to remain anonymous.

Please give us a reasonable amount of time to release a fix before disclosing the issue publicly.

## Upgrade Notes

When upgrading, read the release notes for breaking changes and required migrations. In particular,
production deployments must run `authnz migrate` **before** starting a new server version, because
automatic migrations are disabled when `ENVIRONMENT=production`.
