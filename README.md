<p align="center">
  <img src="frontend/public/assets/logo-hero.jpeg" alt="VectraGrid — Cybersecurity, Networks & AI (by CyberAnonymat)" width="680" />
</p>

# VectraGrid — by CyberAnonymat

**Universal, Security-Hardened Learning Platform for Cybersecurity, Networks & Telecommunications, and Artificial Intelligence.**

[![CI](https://github.com/Belalingbi/VectraGrid/actions/workflows/ci.yml/badge.svg)](https://github.com/Belalingbi/VectraGrid/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-00E5FF.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg)](https://www.python.org/)
[![Security: OWASP ASVS L2](https://img.shields.io/badge/Security-OWASP%20ASVS%20L2-FFB020.svg)](SECURITY.md)

---

## Vision

**VectraGrid** unifies four proven pedagogical approaches into one open-source, self-hostable platform:
- **Guided step-by-step learning** (theory + structured labs)
- **Isolated target environments** (virtual network IPs, `DENY_ALL` egress, sandboxed terminal)
- **Controlled AppSec & AI security workshops** (OWASP Top 10, Prompt Injection, MITRE ATLAS)
- **Fast technical challenges & packet/protocol analysis** (IETF RFCs, 3GPP 5G/NR, PCAP telemetry)

Built with **zero mandatory external Python or Node dependencies** so anyone—students, universities, bootcamps, CERTs, and SecOps teams—can run it in seconds, while remaining ready for hardened Docker / Kubernetes production deployments.

---

## Domains & 4-Level Automatic Progression

| Domain | Scope | Standards Referenced |
| :--- | :--- | :--- |
| **Cybersecurity** | Recon, AppSec, SQLi, XSS, Auth/MFA, Privilege Escalation, Forensics, Incident Response | MITRE ATT&CK, CWE, CVE/NVD, OWASP Top 10 & ASVS, NIST SP 800 |
| **Networks & Telecoms** | Subnetting, TCP/IP, DNS, BGP, PCAP analysis, SDN, 5G Core / 3GPP SBA | IETF RFCs, 3GPP 5G/NR |
| **Artificial Intelligence** | ML fundamentals, Prompt Injection, Data Poisoning, Model Inversion, LLM Guardrails | MITRE ATLAS, OWASP Top 10 for LLM |

### Automatic `LEVEL_UNLOCKED` Engine
Learners progress through **4 levels**: `Beginner` -> `Intermediate` -> `Advanced` -> `Expert`.
Advancement is **strictly server-side** and transactional:
1. **100%** of mandatory theory modules completed
2. **>= 80%** of mandatory practical labs validated (and **100%** of critical labs)
3. **Capstone lab** passed
-> Triggers `LEVEL_UNLOCKED`, awards XP & a cryptographically signed certificate (`VG-CERT-...`) verifiable via `/api/v1/certificates/verify/{code}`.

---

## Security & Hardening Posture

VectraGrid is engineered with **Defense-in-Depth**:
- **Anti-Cheat Dynamic Flags**: Per-user, per-session `HMAC-SHA256` flags (`VG{...}`) verified in constant time (`hmac.compare_digest`). Flags cannot be shared across users or sessions.
- **Cryptography & Auth**: `scrypt` memory-hard password hashing with CSPRNG salts, HS256 JWT with `jti` revocation blocklist, and **RFC 6238 TOTP MFA** (with one-time recovery codes).
- **HTTP & Browser Hardening**: Strict `Content-Security-Policy` (`default-src 'self'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `COOP`/`CORP`, `HttpOnly` + `SameSite=Lax` cookies, strict CORS allowlists, and `X-CSRF-Check` verification.
- **Abuse & Attack Protection**: Sliding-window rate limiting per IP/endpoint, account lockout (`423 Locked`), payload threat signature detection (`SQLI_PROBE`, `XSS_PROBE`, `PATH_TRAVERSAL`, `SSRF_METADATA`, `CMD_INJECTION`), 404 scan detection, and path traversal blocking.
- **GDPR Privacy Minimization**: Keyed HMAC-SHA256 email fingerprints (`email_hash`), masked emails, anonymized IPs in audit logs, plus self-service JSON export (`/api/v1/users/me/export`) and account deletion (`/api/v1/users/me`).
- **SecOps Kill-Switch**: Admin endpoint (`/api/v1/admin/kill-switch`) to immediately terminate all active lab sessions in case of abuse.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [SECURITY.md](SECURITY.md) for full details.

---

## Quickstart (Zero Dependencies)

```bash
# 1. Clone the repository
git clone https://github.com/Belalingbi/VectraGrid.git
cd VectraGrid

# 2. Run the automated security & functional test suite
python -m unittest discover -s tests -v

# 3. Start the Control Plane & Web UI (http://127.0.0.1:8080)
python -m backend.server
```

Open **http://127.0.0.1:8080** in your browser.
- **API & OpenAPI 3.1.0 Spec**: `http://127.0.0.1:8080/openapi.json`
- **Health Check**: `http://127.0.0.1:8080/api/v1/health`

### Local Development Demo Accounts
*(Seeded only in non-production mode unless `VG_SEED_DEMO=true` is set)*
- **Learner**: `learner_demo` / `Vectra!Learn2026`
- **Creator**: `creator_demo` / `Vectra!Create2026`
- **SecOps Admin**: `admin_secops` / `Vectra!SecOps2026`

---

## Hardened Docker Deployment

```bash
cp .env.example .env
# Edit .env and set strong random 64+ char secrets for VG_JWT_SECRET, VG_FLAG_SECRET, VG_EMAIL_SECRET

docker compose up -d --build
```

The container runs as a **non-root user**, with `read_only: true`, `cap_drop: ALL`, `no-new-privileges:true`, and a built-in `/api/v1/health` healthcheck.

---

## Repository Structure

```text
VectraGrid/
├── backend/
│   ├── config.py        # Hardened runtime & security policy configuration
│   ├── security.py      # scrypt, JWT, TOTP MFA, HMAC flags, rate limiter, threat detector
│   ├── db.py            # SQLite WAL storage + transactional LEVEL_UNLOCKED engine
│   ├── curriculum.py    # 23 modules (Cyber, NetCom, AI) + deterministic sandboxed lab shell
│   ├── ingestion.py     # Idempotent standards ingestion (ATT&CK, CWE, RFC, 3GPP, ATLAS)
│   ├── openapi.py       # OpenAPI 3.1.0 specification
│   ├── server.py        # ThreadingHTTPServer Control Plane + hardened SPA static server
│   └── sql/schema.sql   # Production PostgreSQL 16+ schema
├── frontend/            # Vanilla ES Modules SPA (FR/EN i18n, strict XSS escaping)
├── tests/               # Automated security & platform test suite
├── docs/                # Architecture & brand guidelines
├── Dockerfile           # Hardened non-root container image
├── docker-compose.yml   # Least-privilege compose stack
└── .github/workflows/   # Automated CI pipeline
```

---

## Contributing & License

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).
Licensed under the [MIT License](LICENSE).

**Maintained by Belalingbi Steve — [CyberAnonymat](https://github.com/Belalingbi/)**
