# Security Policy

## Reporting a Vulnerability

**Please do not open a public GitHub issue for security vulnerabilities.**

Instead:

1. Use GitHub's private vulnerability reporting:
   https://github.com/Asraf1270/go-auth-template/security/advisories/new
2. Or email the maintainer: `security@example.com` *(replace with your contact)*

Include:
- Description of the vulnerability
- Steps to reproduce
- Potential impact
- Suggested fix (if any)
- Your name/handle for credit (optional)

## What to expect

- Acknowledgment within 72 hours.
- Assessment and a fix plan within 7 days.
- A coordinated disclosure timeline.
- Credit in the release notes if you want it.

## Supported versions

| Version | Supported |
|---------|-----------|
| 1.x     | ✅        |
| < 1.0   | ❌        |

## Scope

In scope:
- Authentication flaws (registration, login, refresh, logout)
- Session management flaws (rotation, reuse, revocation)
- Authorization flaws (role checks, ownership checks)
- Password hashing or token cryptography issues
- SQL injection, SSRF, path traversal, or similar
- Misconfiguration in the default deployment (Docker, env defaults)

Out of scope:
- Issues that require a compromised client or device
- Attacks that require physical access
- Self-XSS
- Vulnerabilities in dependencies that are patched in a newer version (report to the dependency upstream first)

## Hardening

For the full security policy — password policy, token handling, rate
limiting, headers, error hygiene, secret hygiene — see
[`docs/security/SecurityPolicy.md`](docs/security/SecurityPolicy.md).