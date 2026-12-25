# Contributing to VectraGrid

Thank you for helping make **VectraGrid** the universal open-source learning platform for Cybersecurity, Networks & Telecommunications, and Artificial Intelligence!

## Legal & Safety Rules
- **Original content only**: Inspire mechanics from industry standards, never copy proprietary flags, challenges, images, or trademarks.
- **Mapped to open standards**: Every module/lab must reference at least one open standard ID (`MITRE ATT&CK`, `CWE`, `CVE`, `OWASP Top 10/ASVS`, `NIST SP 800`, `IETF RFC`, `3GPP`, `MITRE ATLAS`, or `OWASP LLM Top 10`).
- **Deterministic server-side validation**: Labs must validate via HMAC-SHA256 flags, config checks, or reproducible metrics — never client-side secrets.
- **Zero real exploits or secrets**: All labs run on synthetic datasets inside isolated sandboxes.

## Pull Request Checklist
1. Code passes unit, integration, and security tests (`pytest`).
2. Frontend compiles cleanly (`npm run build`).
3. No secrets committed (checked with gitleaks / review).
4. Bilingual copy (`FR` / `EN`) kept in sync.
5. Security headers, RBAC, and input validation preserved.
