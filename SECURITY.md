# Security Policy — VectraGrid (by CyberAnonymat)

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.x     | Yes       |

## Reporting a Vulnerability

Please **do not** open public GitHub issues for security vulnerabilities.
Report vulnerabilities responsibly to:

- Email: `cyberanaonymat@gmail.com` / `belalingbi@gmail.com`
- GitHub: https://github.com/Belalingbi/
- Subject: `[SECURITY] VectraGrid — <short summary>`

Include:
1. Vulnerability category (e.g., Auth bypass, IDOR, XSS, SQLi, Lab Escape, RCE).
2. Minimal reproduction steps and impact.
3. Suggested remediation if available.

We aim to acknowledge reports within **48 hours** and provide a fix or mitigation plan within **7 days** for critical issues.

## Architectural Security Commitments

- **Server-side-only grading**: Flags and progression thresholds are validated strictly server-side using session-scoped HMAC-SHA256 tokens and constant-time comparison (`hmac.compare_digest`).
- **Defense-in-Depth**: Strict CSP, HSTS, X-Frame-Options DENY, X-Content-Type-Options nosniff, Referrer-Policy, Permissions-Policy, strict CORS allowlists, sliding-window rate limiting, and anomaly/scan detection.
- **Cryptography**: `scrypt` memory-hard password hashing with CSPRNG per-user salts, RFC 6238 TOTP MFA (mandatory for staff/admin), HMAC email hashing for GDPR minimization.
- **Lab Isolation**: Kubernetes `NetworkPolicy` default deny-all (blocking `169.254.169.254` and public egress), `readOnlyRootFilesystem`, dropped Linux capabilities, CPU/RAM/PIDs quotas, and an emergency SecOps **Kill-Switch**.
- **Authorized Educational Use Only**: All labs and simulations are synthetic and strictly intended for authorized defense, learning, and research. Never copy proprietary flags, brands, or unauthorized attack tools.
