# Architecture & Security Design — VectraGrid

## Overview

VectraGrid implements a hardened Control Plane + Isolated Lab Runtime architecture aligned with OWASP ASVS L2 and NIST SP 800-53 principles.

```text
[Client Web (Next.js / React + TS + Tailwind)]
   |-- HTTPS/TLS 1.3 (CSP, HSTS, COOP/CORP) --> [API Gateway / Control Plane]
   |-- Authenticated Lab Console Channel     --> [Sandboxed Lab Proxy]
                                                       |
   [Control Plane API + Grading Engine] <----+---> [Orchestrator: Local Sim / Docker / K8s]
          |                       |                          |
   [SQLite WAL / PostgreSQL 16] [Rate-Limit / Lock]  [Isolated Namespaces: deny-all egress]
          |
   [Standards Ingestion Worker: ATT&CK / CWE / CVE / OWASP / NIST / RFC / 3GPP / ATLAS]
```

## Security Controls Matrix

| Threat / Attack Vector | Control Implemented |
| --- | --- |
| Brute force / Credential stuffing | Sliding-window IP + account rate-limiting, temporary lockout, `scrypt` memory-hard KDF |
| Session hijacking / XSS token theft | `HttpOnly`, `SameSite=Lax`, `Secure` cookies + Bearer option + revocation blocklist |
| Admin / Staff takeover | RFC 6238 TOTP MFA required for `admin` & `creator` accounts |
| Flag sharing / Client cheating | Per-user/per-session HMAC-SHA256 derived flags + `hmac.compare_digest` server-side only |
| SQL Injection | 100% parameterized queries; zero dynamic SQL string interpolation |
| Cross-Site Scripting (XSS) | Strict CSP, React escaping, safe markdown rendering (no raw HTML injection) |
| CSRF | SameSite cookies + explicit origin validation & JSON content-type checks |
| SSRF / Cloud Metadata Escape | K8s `NetworkPolicy` blocking `169.254.169.254` and all public egress |
| DoS / Resource Exhaustion | Request body caps, per-endpoint rate limits, K8s `ResourceQuota` & `LimitRange`, session TTL |
| Lateral movement / Abuse | Per-user namespace isolation, anomaly/scan detector, emergency global **Kill-Switch** |
| GDPR / Privacy Leakage | HMAC-hashed emails (`email_hash`), anonymized audit logs, export & account deletion API |
