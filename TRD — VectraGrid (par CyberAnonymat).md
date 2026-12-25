# TRD — VectraGrid (par CyberAnonymat)

- **Version :** 1.0
- **Cible :** Architecture technique, données, orchestration de labs, sécurité et CI/CD

## 1. Architecture de référence

```text
[Client Web (Next.js)]
   |-- HTTPS/TLS 1.3 --> [API Gateway / Auth]
   |-- WSS (xterm.js/Guacamole/Jupyter) --> [Lab Proxy]
                                                |
   [Control Plane: FastAPI/NestJS + Worker] <---+---> [Orchestrator: K8s / Docker + WireGuard]
          |                       |                               |
   [PostgreSQL]            [Redis / Queue]             [Isolated Lab Namespaces]
          |
   [Ingestion Worker: ATT&CK / CWE / CVE / ATLAS / RFC]