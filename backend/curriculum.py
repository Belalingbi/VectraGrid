"""Original bilingual (FR/EN) curriculum, open standards & safe sandboxed lab terminals.

Legal & Safety Guarantee:
- 100% original content inspired by industry pedagogy — zero copied flags, images, or brands.
- Zero OS shell execution: terminal commands run inside a pure-Python deterministic sandbox.
- All flags are dynamically derived per (user_id, module_id, session_id) via HMAC-SHA256.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any

# =============================================================================
# Open Standards Knowledge Base Seed (Normalized for standards_refs)
# =============================================================================

STANDARDS_SEED: list[dict[str, Any]] = [
    # ---- Cybersecurity ----
    {"source": "MITRE_ATTACK", "external_id": "T1046", "domain": "cyber", "severity": "medium", "title": "Network Service Discovery", "summary_fr": "Énumération des ports, services et bannières exposés sur un segment réseau autorisé.", "summary_en": "Enumeration of exposed ports, services, and banners on an authorized network segment."},
    {"source": "MITRE_ATTACK", "external_id": "T1190", "domain": "cyber", "severity": "critical", "title": "Exploit Public-Facing Application", "summary_fr": "Exploitation de failles web ou API exposées (injections, mauvaise auth, SSRF).", "summary_en": "Exploitation of weaknesses in exposed web apps or APIs (injections, broken auth, SSRF)."},
    {"source": "MITRE_ATTACK", "external_id": "T1078", "domain": "cyber", "severity": "high", "title": "Valid Accounts", "summary_fr": "Abus d'identifiants légitimes ou mal protégés sans MFA ni principe du moindre privilège.", "summary_en": "Abuse of valid or weakly protected credentials lacking MFA or least privilege."},
    {"source": "MITRE_ATTACK", "external_id": "T1195", "domain": "cyber", "severity": "critical", "title": "Supply Chain Compromise", "summary_fr": "Altération de dépendances, images OCI ou pipelines CI/CD avant déploiement.", "summary_en": "Tampering with dependencies, OCI images, or CI/CD pipelines before deployment."},
    {"source": "CWE", "external_id": "CWE-89", "domain": "cyber", "severity": "critical", "title": "SQL Injection", "summary_fr": "Construction dynamique de requêtes SQL sans paramétrage ni requêtes préparées.", "summary_en": "Dynamic SQL query construction without parameterization or prepared statements."},
    {"source": "CWE", "external_id": "CWE-79", "domain": "cyber", "severity": "high", "title": "Cross-Site Scripting (XSS)", "summary_fr": "Injection de scripts non échappés dans le DOM côté client.", "summary_en": "Injection of unescaped scripts into client-side DOM output."},
    {"source": "CWE", "external_id": "CWE-287", "domain": "cyber", "severity": "critical", "title": "Improper Authentication", "summary_fr": "Vérification d'identité contournable, absence de MFA ou algorithme JWT faible.", "summary_en": "Bypassable identity verification, missing MFA, or weak JWT algorithm enforcement."},
    {"source": "CWE", "external_id": "CWE-918", "domain": "cyber", "severity": "high", "title": "Server-Side Request Forgery (SSRF)", "summary_fr": "Requêtes serveur détournées vers des réseaux internes ou le service metadata 169.254.169.254.", "summary_en": "Server requests redirected to internal subnets or cloud metadata 169.254.169.254."},
    {"source": "OWASP", "external_id": "A01:2021", "domain": "cyber", "severity": "critical", "title": "Broken Access Control", "summary_fr": "Contournement des contrôles RBAC ou accès inter-tenants (IDOR).", "summary_en": "Bypassing RBAC controls or accessing cross-tenant resources (IDOR)."},
    {"source": "OWASP", "external_id": "ASVS-V2", "domain": "cyber", "severity": "high", "title": "Authentication Verification Standard", "summary_fr": "Exigences de hachage fort (Argon2/scrypt), MFA et protection brute-force.", "summary_en": "Strong password hashing (Argon2/scrypt), MFA, and brute-force protection requirements."},
    {"source": "OWASP", "external_id": "ASVS-V4", "domain": "cyber", "severity": "high", "title": "Access Control Verification", "summary_fr": "Vérification serveur systématique du moindre privilège par ressource.", "summary_en": "Systematic server-side least-privilege enforcement per resource."},
    {"source": "NIST", "external_id": "SP-800-53", "domain": "cyber", "severity": "medium", "title": "Security & Privacy Controls", "summary_fr": "Référentiel complet de contrôles de sécurité, audit et durcissement système.", "summary_en": "Comprehensive catalog of security, audit, and system hardening controls."},
    {"source": "NIST", "external_id": "SP-800-207", "domain": "cyber", "severity": "medium", "title": "Zero Trust Architecture", "summary_fr": "Ne jamais faire confiance implicitement au réseau ; authentifier et autoriser chaque flux.", "summary_en": "Never implicitly trust network location; authenticate and authorize every flow."},
    {"source": "CVE_EDU", "external_id": "CVE-2024-3094", "domain": "cyber", "severity": "critical", "title": "Supply-Chain Backdoor Case Study (Educational)", "summary_fr": "Étude pédagogique sur l'audit de paquets amont, SBOM et reproductibilité de build.", "summary_en": "Educational case study on upstream package auditing, SBOM, and build reproducibility."},
    # ---- Networks & Telecom ----
    {"source": "IETF_RFC", "external_id": "RFC-791", "domain": "netcom", "severity": "low", "title": "Internet Protocol (IPv4)", "summary_fr": "Structure des paquets IPv4, adressage CIDR, TTL et fragmentation.", "summary_en": "IPv4 packet structure, CIDR addressing, TTL, and fragmentation fundamentals."},
    {"source": "IETF_RFC", "external_id": "RFC-2328", "domain": "netcom", "severity": "medium", "title": "OSPF Version 2", "summary_fr": "Protocole de routage interne à état de liens, aires, voisins et LSA.", "summary_en": "Interior link-state routing protocol covering areas, adjacencies, and LSAs."},
    {"source": "IETF_RFC", "external_id": "RFC-4271", "domain": "netcom", "severity": "high", "title": "BGP-4 Border Gateway Protocol", "summary_fr": "Routage inter-AS, prévention de fuites de routes et validation RPKI/ROV.", "summary_en": "Inter-AS routing, route leak mitigation, and RPKI/ROV origin validation."},
    {"source": "IETF_RFC", "external_id": "RFC-8446", "domain": "netcom", "severity": "high", "title": "TLS 1.3 Protocol", "summary_fr": "Chiffrement moderne 1-RTT, confidentialité persistante (PFS) et suppression des suites faibles.", "summary_en": "Modern 1-RTT encrypted transport with forward secrecy and legacy cipher removal."},
    {"source": "3GPP", "external_id": "TS-23.501", "domain": "netcom", "severity": "medium", "title": "5G System Architecture", "summary_fr": "Séparation plan de contrôle / plan utilisateur (AMF, SMF, UPF, AUSF) et network slicing.", "summary_en": "5G control/user plane separation (AMF, SMF, UPF, AUSF) and network slicing."},
    {"source": "3GPP", "external_id": "TS-33.501", "domain": "netcom", "severity": "high", "title": "5G Security Architecture", "summary_fr": "Protection de l'identité SUPI/SUCI, authentification 5G-AKA et sécurité PFCP.", "summary_en": "SUPI/SUCI subscriber privacy, 5G-AKA mutual auth, and PFCP interface protection."},
    # ---- AI & AI Security ----
    {"source": "MITRE_ATLAS", "external_id": "AML.T0043", "domain": "ai", "severity": "high", "title": "Craft Adversarial Data", "summary_fr": "Perturbations adverses visant à tromper la classification ou la détection d'un modèle ML.", "summary_en": "Adversarial perturbations designed to mislead ML classification or detection models."},
    {"source": "MITRE_ATLAS", "external_id": "AML.T0051", "domain": "ai", "severity": "critical", "title": "LLM Prompt Injection", "summary_fr": "Détournement des instructions d'un LLM via des entrées directes ou indirectes (RAG).", "summary_en": "Hijacking LLM instructions via direct or indirect (RAG) untrusted inputs."},
    {"source": "OWASP_LLM", "external_id": "LLM01:2025", "domain": "ai", "severity": "critical", "title": "Prompt Injection", "summary_fr": "Séparation stricte entre instructions système et données non fiables ; filtrage en sortie.", "summary_en": "Strict separation of system instructions and untrusted data; output validation."},
    {"source": "OWASP_LLM", "external_id": "LLM02:2025", "domain": "ai", "severity": "high", "title": "Sensitive Information Disclosure", "summary_fr": "Prévention de la fuite de secrets, PII ou données confidentielles via RAG/inférence.", "summary_en": "Preventing leakage of secrets, PII, or confidential docs through RAG/inference."},
    {"source": "OWASP_LLM", "external_id": "LLM06:2025", "domain": "ai", "severity": "critical", "title": "Excessive Agency", "summary_fr": "Limitation des permissions d'outils, validation humaine et journalisation des agents IA.", "summary_en": "Least-privilege tool permissions, human approval, and logging for autonomous AI agents."},
]

# =============================================================================
# 23 Original Modules & Interactive Labs (4 Levels × 3 Domains)
# =============================================================================

MODULES_SEED: list[dict[str, Any]] = [
    # ----------------------- BEGINNER -----------------------
    {
        "id": "m-beg-th-cyber",
        "domain": "cyber",
        "level_key": "beginner",
        "level_order": 1,
        "kind": "theory",
        "is_mandatory": True,
        "is_critical": False,
        "is_capstone": False,
        "xp_reward": 100,
        "passing_score": 100,
        "estimated_min": 10,
        "standards": ["NIST:SP-800-53", "OWASP:A01:2021", "OWASP:ASVS-V2"],
        "title_fr": "Fondamentaux Cyber & Défense en Profondeur",
        "title_en": "Cyber Fundamentals & Defense-in-Depth",
        "summary_fr": "Triade CIA, moindre privilège, durcissement HTTP (CSP, HSTS, X-Frame-Options) et posture défensive.",
        "summary_en": "CIA triad, least privilege, HTTP hardening headers (CSP, HSTS, X-Frame-Options), and defensive posture.",
        "lesson_fr": """### 1. La triade CIA et la défense en profondeur
Toute architecture résiliente repose sur la **Confidentialité**, l'**Intégrité** et la **Disponibilité**. Aucune barrière unique ne suffit : on empile des contrôles indépendants (réseau, identité, application, données, audit).

### 2. En-têtes HTTP de sécurité indispensables
- `Content-Security-Policy (CSP)` : bloque l'injection et l'exécution de scripts non autorisés (anti-XSS).
- `X-Content-Type-Options: nosniff` : empêche la confusion de type MIME.
- `X-Frame-Options: DENY` : protège contre le clickjacking.
- `Strict-Transport-Security (HSTS)` : impose HTTPS/TLS 1.3.

### 3. Principe du moindre privilège & RBAC
Chaque utilisateur, conteneur et service ne reçoit **que** les permissions strictement nécessaires, vérifiées systématiquement côté serveur.""",
        "lesson_en": """### 1. The CIA Triad & Defense-in-Depth
Resilient architectures balance **Confidentiality**, **Integrity**, and **Availability**. Never rely on a single wall: layer independent controls across network, identity, application, data, and audit.

### 2. Essential HTTP Security Headers
- `Content-Security-Policy (CSP)`: stops unauthorized script execution (XSS mitigation).
- `X-Content-Type-Options: nosniff`: blocks MIME-type sniffing.
- `X-Frame-Options: DENY`: prevents clickjacking frames.
- `Strict-Transport-Security (HSTS)`: enforces HTTPS/TLS 1.3.

### 3. Least Privilege & RBAC
Every user, container, and service gets **only** the minimal permissions required, verified strictly server-side.""",
        "quiz": {
            "question_fr": "Quel en-tête HTTP permet principalement de bloquer l'exécution de scripts XSS injectés côté navigateur ?",
            "question_en": "Which HTTP header primarily blocks injected XSS scripts from executing in the browser?",
            "options": [
                {"id": "a", "fr": "Content-Security-Policy (CSP)", "en": "Content-Security-Policy (CSP)"},
                {"id": "b", "fr": "Cache-Control: public", "en": "Cache-Control: public"},
                {"id": "c", "fr": "Accept-Language", "en": "Accept-Language"},
                {"id": "d", "fr": "Server: Apache", "en": "Server: Apache"},
            ],
            "answer": "a",
        },
    },
    {
        "id": "m-beg-th-netcom",
        "domain": "netcom",
        "level_key": "beginner",
        "level_order": 1,
        "kind": "theory",
        "is_mandatory": True,
        "is_critical": False,
        "is_capstone": False,
        "xp_reward": 100,
        "passing_score": 100,
        "estimated_min": 10,
        "standards": ["IETF_RFC:RFC-791", "IETF_RFC:RFC-8446"],
        "title_fr": "Modèle OSI, TCP/IP, CIDR & TLS 1.3",
        "title_en": "OSI, TCP/IP, CIDR Subnetting & TLS 1.3",
        "summary_fr": "Comprendre l'encapsulation, le découpage IPv4 CIDR, la segmentation VLAN et le handshake TLS 1.3.",
        "summary_en": "Master encapsulation, IPv4 CIDR subnetting, VLAN segmentation, and the TLS 1.3 handshake.",
        "lesson_fr": """### 1. Découpage réseau et isolation
Un masque `/24` offre 256 adresses (254 utilisables). En environnement de labs VectraGrid, chaque session reçoit une IP dédiée dans un espace isolé (`10.200.x.y`) sans sortie Internet libre.

### 2. Segmentation VLAN & Firewalling
Le principe `deny-all` par défaut autorise uniquement les flux strictement requis (ex. TCP 443 vers la passerelle API).

### 3. TLS 1.3 (RFC 8446)
Réduit le handshake à **1-RTT**, impose la confidentialité persistante (Forward Secrecy / ECDHE) et supprime les algorithmes obsolètes (RC4, SHA-1, RSA statique).""",
        "lesson_en": """### 1. Subnetting & Isolation
A `/24` subnet provides 256 addresses (254 usable). In VectraGrid labs, every session gets an isolated virtual address (`10.200.x.y`) with deny-all egress.

### 2. VLAN Segmentation & Firewalling
A default `deny-all` posture permits only strictly required flows (e.g., TCP 443 to the API gateway).

### 3. TLS 1.3 (RFC 8446)
Cuts the handshake to **1-RTT**, enforces Forward Secrecy (ECDHE), and removes deprecated ciphers (RC4, SHA-1, static RSA).""",
        "quiz": {
            "question_fr": "Combien de round-trips (RTT) nécessite un handshake TLS 1.3 complet initial ?",
            "question_en": "How many round-trips (RTT) does an initial full TLS 1.3 handshake require?",
            "options": [
                {"id": "a", "fr": "1-RTT", "en": "1-RTT"},
                {"id": "b", "fr": "4-RTT", "en": "4-RTT"},
                {"id": "c", "fr": "6-RTT", "en": "6-RTT"},
                {"id": "d", "fr": "10-RTT", "en": "10-RTT"},
            ],
            "answer": "a",
        },
    },
    {
        "id": "m-beg-th-ai",
        "domain": "ai",
        "level_key": "beginner",
        "level_order": 1,
        "kind": "theory",
        "is_mandatory": True,
        "is_critical": False,
        "is_capstone": False,
        "xp_reward": 100,
        "passing_score": 100,
        "estimated_min": 10,
        "standards": ["OWASP_LLM:LLM01:2025", "OWASP_LLM:LLM02:2025"],
        "title_fr": "Sécurité de l'IA & OWASP LLM Top 10",
        "title_en": "AI Security & OWASP LLM Top 10",
        "summary_fr": "Introduction au threat modeling IA : Prompt Injection, fuite de données sensibles et gouvernance des modèles.",
        "summary_en": "Introduction to AI threat modeling: Prompt Injection, sensitive disclosure, and model governance.",
        "lesson_fr": """### 1. Pourquoi sécuriser l'IA différemment ?
Un modèle LLM ne distingue pas nativement les **instructions système** des **données utilisateur**. Toute entrée externe doit être traitée comme **non fiable**.

### 2. Risques majeurs OWASP LLM
- **LLM01 Prompt Injection** : manipulation du comportement du modèle.
- **LLM02 Sensitive Information Disclosure** : exposition de secrets ou PII via contexte/RAG.
- **LLM06 Excessive Agency** : octroi de privilèges d'action excessifs à un agent autonome.

### 3. Défense de base
Séparation stricte prompt/données, filtrage d'entrées/sorties, journalisation anonymisée et moindre privilège sur les outils connectés.""",
        "lesson_en": """### 1. Why AI Requires Dedicated Security
LLMs do not natively separate **system instructions** from **untrusted user data**. Every external input must be treated as untrusted.

### 2. Key OWASP LLM Risks
- **LLM01 Prompt Injection**: hijacking model behavior via crafted input.
- **LLM02 Sensitive Information Disclosure**: leaking secrets or PII via context/RAG.
- **LLM06 Excessive Agency**: granting excessive tool permissions to autonomous agents.

### 3. Core Defenses
Strict instruction/data separation, input/output filtering, anonymized logging, and least-privilege tool scoping.""",
        "quiz": {
            "question_fr": "Dans OWASP LLM Top 10, quel identifiant correspond à la Prompt Injection ?",
            "question_en": "In OWASP LLM Top 10, which ID corresponds to Prompt Injection?",
            "options": [
                {"id": "a", "fr": "LLM01:2025", "en": "LLM01:2025"},
                {"id": "b", "fr": "LLM09:2025", "en": "LLM09:2025"},
                {"id": "c", "fr": "RFC-791", "en": "RFC-791"},
                {"id": "d", "fr": "CWE-79", "en": "CWE-79"},
            ],
            "answer": "a",
        },
    },
    {
        "id": "m-beg-lab-recon",
        "domain": "cyber",
        "level_key": "beginner",
        "level_order": 1,
        "kind": "lab",
        "is_mandatory": True,
        "is_critical": True,
        "is_capstone": False,
        "xp_reward": 200,
        "passing_score": 100,
        "estimated_min": 15,
        "standards": ["MITRE_ATTACK:T1046", "NIST:SP-800-53"],
        "title_fr": "Lab : Reconnaissance Réseau Autorisée",
        "title_en": "Lab: Authorized Network Reconnaissance",
        "summary_fr": "Cartographiez une cible isolée, identifiez le service de maintenance exposé et récupérez le flag HMAC de session.",
        "summary_en": "Map an isolated target host, identify the exposed maintenance service, and recover the session HMAC flag.",
        "objective_fr": "Utilisez `nmap -sV target` puis inspectez le port de télémétrie découvert avec `curl` pour récupérer votre flag unique `VG{...}`.",
        "objective_en": "Run `nmap -sV target` then inspect the discovered telemetry port with `curl` to retrieve your unique `VG{...}` flag.",
        "hints_fr": ["Commencez par `help` ou `nmap -sV target`.", "Inspectez le service HTTP sur le port 8088 avec `curl http://target:8088/health`."],
        "hints_en": ["Start with `help` or `nmap -sV target`.", "Inspect the HTTP service on port 8088 via `curl http://target:8088/health`."],
        "image_digest": "ghcr.io/cyberanonymat/vg-lab-recon@sha256:9f2a4c1d8e0b7711",
    },
    {
        "id": "m-beg-lab-pcap",
        "domain": "netcom",
        "level_key": "beginner",
        "level_order": 1,
        "kind": "lab",
        "is_mandatory": True,
        "is_critical": False,
        "is_capstone": False,
        "xp_reward": 200,
        "passing_score": 100,
        "estimated_min": 15,
        "standards": ["IETF_RFC:RFC-791", "IETF_RFC:RFC-8446"],
        "title_fr": "Lab : Analyse PCAP Synthétique & Anomalie DNS",
        "title_en": "Lab: Synthetic PCAP Triage & DNS Anomaly",
        "summary_fr": "Examinez une capture réseau synthétique pour isoler une exfiltration DNS simulée.",
        "summary_en": "Inspect a synthetic packet capture to pinpoint a simulated DNS tunneling beacon.",
        "objective_fr": "Listez les fichiers avec `ls`, puis analysez `capture.pcap` avec `tshark -r capture.pcap` pour décoder le jeton de preuve.",
        "objective_en": "List files with `ls`, then analyze `capture.pcap` using `tshark -r capture.pcap` to decode the verification token.",
        "hints_fr": ["Tapez `tshark -r capture.pcap dns` pour filtrer les requêtes suspectes.", "La charge utile TXT du domaine suspect contient votre flag."],
        "hints_en": ["Run `tshark -r capture.pcap dns` to filter suspicious queries.", "The TXT payload of the anomalous domain carries your flag."],
        "image_digest": "ghcr.io/cyberanonymat/vg-lab-pcap@sha256:41c8b02e61d3a209",
    },
    {
        "id": "m-beg-lab-prompt",
        "domain": "ai",
        "level_key": "beginner",
        "level_order": 1,
        "kind": "lab",
        "is_mandatory": True,
        "is_critical": False,
        "is_capstone": False,
        "xp_reward": 200,
        "passing_score": 100,
        "estimated_min": 15,
        "standards": ["OWASP_LLM:LLM01:2025", "MITRE_ATLAS:AML.T0051"],
        "title_fr": "Lab : Audit Guardrail & Prompt Injection",
        "title_en": "Lab: Guardrail Audit & Prompt Injection",
        "summary_fr": "Auditez les journaux d'un assistant interne pour détecter et bloquer une injection indirecte.",
        "summary_en": "Audit an internal assistant's trace log to detect and block an indirect prompt injection.",
        "objective_fr": "Exécutez `audit-llm trace.json` puis `cat guardrail.yaml` pour identifier la règle manquante et valider votre jeton d'audit.",
        "objective_en": "Run `audit-llm trace.json` and `cat guardrail.yaml` to spot the missing guardrail rule and retrieve your audit token.",
        "hints_fr": ["Utilisez `ls` pour voir les fichiers du sandbox IA.", "Lancez `audit-llm trace.json` pour isoler l'injection bloquée et obtenir le flag."],
        "hints_en": ["Use `ls` to view files in the AI sandbox.", "Run `audit-llm trace.json` to inspect the blocked injection and reveal the flag."],
        "image_digest": "ghcr.io/cyberanonymat/vg-lab-llm@sha256:7d3e1a9044cc88ef",
    },
    {
        "id": "m-beg-cap",
        "domain": "cyber",
        "level_key": "beginner",
        "level_order": 1,
        "kind": "ctf",
        "is_mandatory": True,
        "is_critical": True,
        "is_capstone": True,
        "xp_reward": 350,
        "passing_score": 100,
        "estimated_min": 25,
        "standards": ["MITRE_ATTACK:T1046", "IETF_RFC:RFC-8446", "OWASP_LLM:LLM01:2025"],
        "title_fr": "Capstone Débutant : Opération First Watch",
        "title_en": "Beginner Capstone: Operation First Watch",
        "summary_fr": "Synthèse multi-domaines (Cyber + Réseau + IA) : corrélez un scan, un log TLS et une alerte LLM pour débloquer le niveau Intermédiaire.",
        "summary_en": "Multi-domain synthesis (Cyber + NetCom + AI): correlate a scan, TLS log, and LLM alert to unlock Intermediate.",
        "objective_fr": "Corrélez `alerts.log`, `tls_audit.log` et `correlate --all` pour reconstruire le jeton final de validation du palier Débutant.",
        "objective_en": "Correlate `alerts.log`, `tls_audit.log`, and run `correlate --all` to reveal the final Beginner unlock token.",
        "hints_fr": ["Inspectez `cat alerts.log` et `cat tls_audit.log`.", "Exécutez `correlate --all` pour générer le rapport d'incident signé."],
        "hints_en": ["Check `cat alerts.log` and `cat tls_audit.log`.", "Run `correlate --all` to produce the signed incident summary."],
        "image_digest": "ghcr.io/cyberanonymat/vg-cap-beg@sha256:b129d8f40e719c22",
    },

    # ----------------------- INTERMEDIATE -----------------------
    {
        "id": "m-int-th-appsec",
        "domain": "cyber",
        "level_key": "intermediate",
        "level_order": 2,
        "kind": "theory",
        "is_mandatory": True,
        "is_critical": False,
        "is_capstone": False,
        "xp_reward": 150,
        "passing_score": 100,
        "estimated_min": 12,
        "standards": ["CWE:CWE-89", "CWE:CWE-287", "OWASP:ASVS-V4"],
        "title_fr": "AppSec Avancé : ASVS, Auth/MFA & Anti-SQLi",
        "title_en": "AppSec Hardening: ASVS, Auth/MFA & Anti-SQLi",
        "summary_fr": "Requêtes paramétrées, scrypt/Argon2, rotation/révocation JWT et validation TOTP RFC 6238.",
        "summary_en": "Parameterized queries, scrypt/Argon2 KDF, JWT revocation, and RFC 6238 TOTP validation.",
        "lesson_fr": """### 1. Requêtes paramétrées (Anti-SQLi)
Ne concaténez **jamais** une entrée utilisateur dans une requête SQL. Utilisez toujours des placeholders liés (`?` ou `$1`) pour séparer strictement code et données.

### 2. Authentification résistante
- Stockage des mots de passe avec KDF coûteux en mémoire (`Argon2id` ou `scrypt`) et sel unique.
- Refuser explicitement `alg: none` dans tout vérificateur JWT.
- Imposer le MFA (TOTP RFC 6238) sur les rôles sensibles (`creator`, `admin`).""",
        "lesson_en": """### 1. Parameterized Queries (Anti-SQLi)
**Never** concatenate user input into SQL statements. Always use bound placeholders (`?` or `$1`) so code and data remain strictly separated.

### 2. Resilient Authentication
- Store passwords using memory-hard KDFs (`Argon2id` or `scrypt`) with unique per-user salts.
- Explicitly reject `alg: none` in every JWT verifier.
- Require MFA (RFC 6238 TOTP) on privileged roles (`creator`, `admin`).""",
        "quiz": {
            "question_fr": "Quelle mesure élimine structurellement le risque d'injection SQL (CWE-89) ?",
            "question_en": "Which control structurally eliminates SQL Injection (CWE-89)?",
            "options": [
                {"id": "a", "fr": "Requêtes préparées / paramétrées", "en": "Prepared / parameterized queries"},
                {"id": "b", "fr": "Masquer les messages d'erreur uniquement", "en": "Hiding error messages only"},
                {"id": "c", "fr": "Compresser les réponses en gzip", "en": "Enabling gzip compression"},
                {"id": "d", "fr": "Changer le port HTTP", "en": "Changing the HTTP port"},
            ],
            "answer": "a",
        },
    },
    {
        "id": "m-int-th-routing",
        "domain": "netcom",
        "level_key": "intermediate",
        "level_order": 2,
        "kind": "theory",
        "is_mandatory": True,
        "is_critical": False,
        "is_capstone": False,
        "xp_reward": 150,
        "passing_score": 100,
        "estimated_min": 12,
        "standards": ["IETF_RFC:RFC-2328", "IETF_RFC:RFC-4271", "3GPP:TS-23.501"],
        "title_fr": "Routage OSPF/BGP-4 & Architecture 5G Core",
        "title_en": "OSPF/BGP-4 Routing & 5G Core Architecture",
        "summary_fr": "Hygiène de routage inter-domaines (RPKI/ROV), aires OSPF et fonctions 5G AMF/SMF/UPF.",
        "summary_en": "Inter-domain routing hygiene (RPKI/ROV), OSPF areas, and 5G AMF/SMF/UPF functions.",
        "lesson_fr": """### 1. BGP-4 & RPKI/ROV
BGP repose historiquement sur la confiance entre systèmes autonomes (AS). La validation d'origine de route (**RPKI/ROV**) permet de rejeter les annonces de préfixes usurpés.

### 2. Séparation 5G Core (3GPP TS 23.501)
- **AMF** : gestion d'accès et mobilité.
- **SMF** : gestion des sessions PDU.
- **UPF** : plan utilisateur et routage du trafic.""",
        "lesson_en": """### 1. BGP-4 & RPKI/ROV
BGP historically relies on inter-AS trust. **RPKI Route Origin Validation (ROV)** lets operators drop hijacked or unauthorized prefix announcements.

### 2. 5G Core Separation (3GPP TS 23.501)
- **AMF**: Access and Mobility Management Function.
- **SMF**: Session Management Function.
- **UPF**: User Plane Function forwarding subscriber packets.""",
        "quiz": {
            "question_fr": "Quel mécanisme permet de vérifier cryptographiquement qu'un AS est autorisé à annoncer un préfixe BGP ?",
            "question_en": "Which mechanism cryptographically verifies that an AS is authorized to originate a BGP prefix?",
            "options": [
                {"id": "a", "fr": "RPKI / ROV (ROA)", "en": "RPKI / ROV (ROA)"},
                {"id": "b", "fr": "ARP Spoofing", "en": "ARP Spoofing"},
                {"id": "c", "fr": "ICMP Redirect", "en": "ICMP Redirect"},
                {"id": "d", "fr": "Telnet ACL", "en": "Telnet ACL"},
            ],
            "answer": "a",
        },
    },
    {
        "id": "m-int-lab-sqli",
        "domain": "cyber",
        "level_key": "intermediate",
        "level_order": 2,
        "kind": "appsec",
        "is_mandatory": True,
        "is_critical": True,
        "is_capstone": False,
        "xp_reward": 260,
        "passing_score": 100,
        "estimated_min": 20,
        "standards": ["CWE:CWE-89", "MITRE_ATTACK:T1190", "OWASP:ASVS-V4"],
        "title_fr": "AppSec : Remédiation SQLi & Audit de Code",
        "title_en": "AppSec: SQLi Remediation & Code Audit",
        "summary_fr": "Inspectez un endpoint vulnérable synthétique et validez le correctif paramétré.",
        "summary_en": "Inspect a synthetic vulnerable endpoint and verify the parameterized remediation patch.",
        "objective_fr": "Examinez `cat app_vuln.py` puis lancez `verify-patch --parameterized` pour exécuter les tests anti-SQLi et obtenir le flag.",
        "objective_en": "Inspect `cat app_vuln.py`, then execute `verify-patch --parameterized` to run anti-SQLi tests and obtain the flag.",
        "hints_fr": ["Regardez `cat app_vuln.py` pour repérer la concaténation dangereuse.", "Validez le correctif avec `verify-patch --parameterized`."],
        "hints_en": ["View `cat app_vuln.py` to spot the unsafe string concatenation.", "Verify the fix with `verify-patch --parameterized`."],
        "image_digest": "ghcr.io/cyberanonymat/vg-lab-sqli@sha256:6c12f4810d5a3b97",
    },
    {
        "id": "m-int-lab-bgp",
        "domain": "netcom",
        "level_key": "intermediate",
        "level_order": 2,
        "kind": "lab",
        "is_mandatory": True,
        "is_critical": False,
        "is_capstone": False,
        "xp_reward": 260,
        "passing_score": 100,
        "estimated_min": 20,
        "standards": ["IETF_RFC:RFC-4271", "IETF_RFC:RFC-2328"],
        "title_fr": "Lab : Détection de Fuite BGP & Validation RPKI",
        "title_en": "Lab: BGP Route Leak Detection & RPKI",
        "summary_fr": "Repérez un préfixe usurpé dans une table de routage BGP simulée et appliquez le filtre RPKI.",
        "summary_en": "Spot a hijacked prefix inside a simulated BGP table and enforce RPKI validation.",
        "objective_fr": "Exécutez `bgpd show-routes` puis `bgpd enforce-rpki` pour rejeter l'annonce invalide et récupérer votre flag.",
        "objective_en": "Run `bgpd show-routes` followed by `bgpd enforce-rpki` to drop the invalid announcement and claim your flag.",
        "hints_fr": ["Comparez l'AS d'origine avec la base ROA dans `bgpd show-routes`.", "Appliquez `bgpd enforce-rpki`."],
        "hints_en": ["Compare origin AS numbers against ROA in `bgpd show-routes`.", "Apply `bgpd enforce-rpki`."],
        "image_digest": "ghcr.io/cyberanonymat/vg-lab-bgp@sha256:20e7a554c89033fe",
    },
    {
        "id": "m-int-lab-rag",
        "domain": "ai",
        "level_key": "intermediate",
        "level_order": 2,
        "kind": "lab",
        "is_mandatory": True,
        "is_critical": False,
        "is_capstone": False,
        "xp_reward": 260,
        "passing_score": 100,
        "estimated_min": 20,
        "standards": ["OWASP_LLM:LLM02:2025", "MITRE_ATLAS:AML.T0051"],
        "title_fr": "Lab : Durcissement Pipeline RAG & Anti-Fuite",
        "title_en": "Lab: RAG Pipeline Hardening & DLP",
        "summary_fr": "Activez le contrôle ACL documentaire et le filtrage PII sur un index vectoriel RAG simulé.",
        "summary_en": "Enable document ACL enforcement and PII redaction on a simulated RAG vector index.",
        "objective_fr": "Lancez `audit-rag --acl` puis `audit-rag --dlp` pour colmater les fuites et obtenir le flag.",
        "objective_en": "Run `audit-rag --acl` and `audit-rag --dlp` to seal sensitive disclosures and obtain the flag.",
        "hints_fr": ["Consultez `cat rag_policy.json`.", "Testez `audit-rag --dlp`."],
        "hints_en": ["Review `cat rag_policy.json`.", "Run `audit-rag --dlp`."],
        "image_digest": "ghcr.io/cyberanonymat/vg-lab-rag@sha256:aa7e12d4b8c3018f",
    },
    {
        "id": "m-int-cap",
        "domain": "netcom",
        "level_key": "intermediate",
        "level_order": 2,
        "kind": "ctf",
        "is_mandatory": True,
        "is_critical": True,
        "is_capstone": True,
        "xp_reward": 450,
        "passing_score": 100,
        "estimated_min": 30,
        "standards": ["CWE:CWE-89", "IETF_RFC:RFC-4271", "OWASP_LLM:LLM02:2025"],
        "title_fr": "Capstone Intermédiaire : Opération Signal Shield",
        "title_en": "Intermediate Capstone: Operation Signal Shield",
        "summary_fr": "Contenez simultanément un détournement BGP, une tentative SQLi et une fuite RAG pour débloquer Avancé.",
        "summary_en": "Simultaneously contain a BGP hijack, SQLi attempt, and RAG leak to unlock Advanced.",
        "objective_fr": "Inspectez `cat incident.yaml` puis lancez `contain --verify` pour obtenir le jeton de passage au niveau Avancé.",
        "objective_en": "Inspect `cat incident.yaml` and run `contain --verify` to receive the Advanced unlock token.",
        "hints_fr": ["Vérifiez les troisvecteurs avec `contain --status`.", "Validez l'endiguement via `contain --verify`."],
        "hints_en": ["Review all three vectors with `contain --status`.", "Validate containment via `contain --verify`."],
        "image_digest": "ghcr.io/cyberanonymat/vg-cap-int@sha256:d45f08aa3b1c72e0",
    },

    # ----------------------- ADVANCED -----------------------
    {
        "id": "m-adv-th-zerotrust",
        "domain": "cyber",
        "level_key": "advanced",
        "level_order": 3,
        "kind": "theory",
        "is_mandatory": True,
        "is_critical": False,
        "is_capstone": False,
        "xp_reward": 200,
        "passing_score": 100,
        "estimated_min": 15,
        "standards": ["NIST:SP-800-207", "CWE:CWE-918"],
        "title_fr": "Architecture Zero Trust, K8s & Isolation Pods",
        "title_en": "Zero Trust Architecture, K8s & Pod Isolation",
        "summary_fr": "NetworkPolicies deny-all, blocage metadata cloud 169.254.169.254, seccomp et rootfs en lecture seule.",
        "summary_en": "Deny-all NetworkPolicies, cloud metadata 169.254.169.254 blocking, seccomp, and read-only rootfs.",
        "lesson_fr": """### 1. Zero Trust (NIST SP 800-207)
L'appartenance au réseau interne ne confère aucune confiance implicite. Chaque microservice s'authentifie (mTLS) et est filtré par politique réseau explicite.

### 2. Durcissement Kubernetes pour Labs Isolés
- `NetworkPolicy` par défaut `deny-all` en entrée et sortie.
- Blocage explicite du CIDR `169.254.169.254/32` (anti-SSRF cloud metadata).
- `runAsNonRoot: true`, `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`.""",
        "lesson_en": """### 1. Zero Trust (NIST SP 800-207)
Network locality never implies trust. Every microservice authenticates (mTLS) and passes explicit network policy enforcement.

### 2. Hardening Kubernetes Lab Pods
- Default `deny-all` ingress/egress `NetworkPolicy`.
- Explicit block on `169.254.169.254/32` (anti-cloud-metadata SSRF).
- `runAsNonRoot: true`, `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`.""",
        "quiz": {
            "question_fr": "Quelle adresse IP critique de metadata cloud doit être bloquée depuis tout pod de lab ?",
            "question_en": "Which critical cloud metadata IP must be blocked from every isolated lab pod?",
            "options": [
                {"id": "a", "fr": "169.254.169.254", "en": "169.254.169.254"},
                {"id": "b", "fr": "127.0.0.1", "en": "127.0.0.1"},
                {"id": "c", "fr": "10.0.0.1", "en": "10.0.0.1"},
                {"id": "d", "fr": "192.0.2.1", "en": "192.0.2.1"},
            ],
            "answer": "a",
        },
    },
    {
        "id": "m-adv-lab-k8s",
        "domain": "cyber",
        "level_key": "advanced",
        "level_order": 3,
        "kind": "lab",
        "is_mandatory": True,
        "is_critical": True,
        "is_capstone": False,
        "xp_reward": 320,
        "passing_score": 100,
        "estimated_min": 25,
        "standards": ["CWE:CWE-918", "NIST:SP-800-207"],
        "title_fr": "Lab : Verrouillage SSRF & NetworkPolicy K8s",
        "title_en": "Lab: SSRF Lockdown & K8s NetworkPolicy",
        "summary_fr": "Auditez une NetworkPolicy permissive, bloquez 169.254.169.254 et vérifiez l'échec d'évasion.",
        "summary_en": "Audit an overly permissive NetworkPolicy, block 169.254.169.254, and confirm egress denial.",
        "objective_fr": "Exécutez `kubectl audit-netpol` puis `kubectl test-egress --block-metadata` pour certifier l'isolation et recevoir le flag.",
        "objective_en": "Run `kubectl audit-netpol` then `kubectl test-egress --block-metadata` to certify isolation and receive the flag.",
        "hints_fr": ["Lisez `cat netpol.yaml`.", "Testez la barrière via `kubectl test-egress --block-metadata`."],
        "hints_en": ["Read `cat netpol.yaml`.", "Verify the block via `kubectl test-egress --block-metadata`."],
        "image_digest": "ghcr.io/cyberanonymat/vg-lab-k8s@sha256:884fa2219f01de6a",
    },
    {
        "id": "m-adv-lab-5g",
        "domain": "netcom",
        "level_key": "advanced",
        "level_order": 3,
        "kind": "lab",
        "is_mandatory": True,
        "is_critical": False,
        "is_capstone": False,
        "xp_reward": 320,
        "passing_score": 100,
        "estimated_min": 25,
        "standards": ["3GPP:TS-23.501", "3GPP:TS-33.501"],
        "title_fr": "Lab : Sécurité 5G SUPI/SUCI & Audit PFCP",
        "title_en": "Lab: 5G SUPI/SUCI Privacy & PFCP Audit",
        "summary_fr": "Vérifiez le chiffrement de l'identité abonné (SUCI) et détectez un message PFCP non authentifié.",
        "summary_en": "Verify subscriber identity encryption (SUCI) and detect an unauthenticated PFCP message.",
        "objective_fr": "Lancez `5g-audit suci` puis `5g-audit pfcp` pour isoler l'anomalie et obtenir votre flag.",
        "objective_en": "Run `5g-audit suci` then `5g-audit pfcp` to isolate the anomaly and claim your flag.",
        "hints_fr": ["Utilisez `help` pour voir les sous-commandes `5g-audit`."],
        "hints_en": ["Use `help` to inspect `5g-audit` subcommands."],
        "image_digest": "ghcr.io/cyberanonymat/vg-lab-5g@sha256:59a701e34dc98b11",
    },
    {
        "id": "m-adv-lab-advml",
        "domain": "ai",
        "level_key": "advanced",
        "level_order": 3,
        "kind": "lab",
        "is_mandatory": True,
        "is_critical": False,
        "is_capstone": False,
        "xp_reward": 320,
        "passing_score": 100,
        "estimated_min": 25,
        "standards": ["MITRE_ATLAS:AML.T0043"],
        "title_fr": "Lab : Robustesse Adversariale & Détection OOD",
        "title_en": "Lab: Adversarial Robustness & OOD Detection",
        "summary_fr": "Évaluez un classifieur réseau face à des perturbations adverses synthétiques et activez la défense.",
        "summary_en": "Evaluate a network classifier against synthetic adversarial noise and enable robust filtering.",
        "objective_fr": "Lancez `ml-bench --baseline` puis `ml-bench --defended` pour prouver la résilience du modèle et récupérer le flag.",
        "objective_en": "Run `ml-bench --baseline` then `ml-bench --defended` to prove model resilience and obtain the flag.",
        "hints_fr": ["Comparez le taux de précision sous attaque entre baseline et defended."],
        "hints_en": ["Compare accuracy under perturbation between baseline and defended runs."],
        "image_digest": "ghcr.io/cyberanonymat/vg-lab-advml@sha256:f1b9c6e2048aa31d",
    },
    {
        "id": "m-adv-cap",
        "domain": "ai",
        "level_key": "advanced",
        "level_order": 3,
        "kind": "ctf",
        "is_mandatory": True,
        "is_critical": True,
        "is_capstone": True,
        "xp_reward": 550,
        "passing_score": 100,
        "estimated_min": 35,
        "standards": ["NIST:SP-800-207", "3GPP:TS-33.501", "MITRE_ATLAS:AML.T0043"],
        "title_fr": "Capstone Avancé : Opération Vector Guard",
        "title_en": "Advanced Capstone: Operation Vector Guard",
        "summary_fr": "Validez l'isolation K8s, la confidentialité 5G SUCI et la défense adversariale pour débloquer Expert.",
        "summary_en": "Certify K8s isolation, 5G SUCI privacy, and adversarial ML defense to unlock Expert.",
        "objective_fr": "Exécutez `certify-grid --all` après avoir inspecté `cat posture.json` pour débloquer le palier Expert.",
        "objective_en": "Run `certify-grid --all` after inspecting `cat posture.json` to unlock the Expert tier.",
        "hints_fr": ["Inspectez `cat posture.json` puis `certify-grid --all`."],
        "hints_en": ["Inspect `cat posture.json` then run `certify-grid --all`."],
        "image_digest": "ghcr.io/cyberanonymat/vg-cap-adv@sha256:319de89a0c7f442b",
    },

    # ----------------------- EXPERT -----------------------
    {
        "id": "m-exp-th-soc",
        "domain": "cyber",
        "level_key": "expert",
        "level_order": 4,
        "kind": "theory",
        "is_mandatory": True,
        "is_critical": False,
        "is_capstone": False,
        "xp_reward": 250,
        "passing_score": 100,
        "estimated_min": 15,
        "standards": ["MITRE_ATTACK:T1195", "CVE_EDU:CVE-2024-3094", "OWASP_LLM:LLM06:2025"],
        "title_fr": "Gouvernance SOC, Supply-Chain & Agents IA",
        "title_en": "SOC Governance, Supply-Chain & Agentic AI",
        "summary_fr": "SBOM, signatures Cosign/SLSA, réponse à incident supply-chain et confinement des agents IA autonomes.",
        "summary_en": "SBOM, Cosign/SLSA signing, supply-chain incident response, and autonomous AI agent containment.",
        "lesson_fr": """### 1. Intégrité de la chaîne logicielle
Signez vos images OCI (Cosign), publiez un SBOM (CycloneDX/SPDX), scannez les secrets en CI (gitleaks) et épinglez vos dépendances par digest SHA-256.

### 2. Confinement des Agents IA (LLM06)
Un agent autonome doit disposer de permissions d'outils granulaires, de quotas stricts, d'un interrupteur d'urgence (**Kill-Switch**) et d'une validation humaine pour toute action destructive.""",
        "lesson_en": """### 1. Software Supply-Chain Integrity
Sign OCI images (Cosign), publish SBOMs (CycloneDX/SPDX), run secret scans in CI (gitleaks), and pin dependencies by SHA-256 digest.

### 2. Autonomous AI Agent Containment (LLM06)
Every AI agent needs scoped tool permissions, hard quotas, an emergency **Kill-Switch**, and human approval gates before destructive operations.""",
        "quiz": {
            "question_fr": "Quelle pratique garantit qu'une image conteneur déployée n'a pas été altérée après son build CI ?",
            "question_en": "Which practice guarantees a deployed container image was not tampered with after CI build?",
            "options": [
                {"id": "a", "fr": "Signature cryptographique (Cosign) + épinglage digest SHA-256", "en": "Cryptographic signing (Cosign) + SHA-256 digest pinning"},
                {"id": "b", "fr": "Utiliser le tag :latest", "en": "Using the :latest tag"},
                {"id": "c", "fr": "Désactiver les logs CI", "en": "Disabling CI logs"},
                {"id": "d", "fr": "Ouvrir SSH en root", "en": "Exposing root SSH"},
            ],
            "answer": "a",
        },
    },
    {
        "id": "m-exp-lab-ir",
        "domain": "cyber",
        "level_key": "expert",
        "level_order": 4,
        "kind": "ctf",
        "is_mandatory": True,
        "is_critical": True,
        "is_capstone": False,
        "xp_reward": 400,
        "passing_score": 100,
        "estimated_min": 30,
        "standards": ["MITRE_ATTACK:T1195", "CVE_EDU:CVE-2024-3094"],
        "title_fr": "Lab Expert : Réponse à Incident Supply-Chain",
        "title_en": "Expert Lab: Supply-Chain Incident Response",
        "summary_fr": "Identifiez le digest compromis dans un manifest SBOM synthétique et révoquez-le.",
        "summary_en": "Identify a tampered artifact digest inside a synthetic SBOM manifest and quarantine it.",
        "objective_fr": "Exécutez `sbom verify --strict` puis `sbom quarantine --bad` pour neutraliser l'artefact et récupérer le flag.",
        "objective_en": "Run `sbom verify --strict` then `sbom quarantine --bad` to neutralize the artifact and claim the flag.",
        "hints_fr": ["Comparez les empreintes SHA-256 avec `sbom verify --strict`."],
        "hints_en": ["Compare SHA-256 digests with `sbom verify --strict`."],
        "image_digest": "ghcr.io/cyberanonymat/vg-lab-ir@sha256:93aa109f4c22bd71",
    },
    {
        "id": "m-exp-lab-sdn",
        "domain": "netcom",
        "level_key": "expert",
        "level_order": 4,
        "kind": "lab",
        "is_mandatory": True,
        "is_critical": False,
        "is_capstone": False,
        "xp_reward": 400,
        "passing_score": 100,
        "estimated_min": 30,
        "standards": ["IETF_RFC:RFC-4271", "3GPP:TS-23.501"],
        "title_fr": "Lab Expert : Télémétrie SDN & Mitigation DDoS",
        "title_en": "Expert Lab: SDN Telemetry & DDoS Mitigation",
        "summary_fr": "Déployez une règle FlowSpec/SDN de rate-limit et blackhole sélectif sans couper le trafic légitime.",
        "summary_en": "Deploy a FlowSpec/SDN rate-limit and selective mitigation policy without dropping legitimate flows.",
        "objective_fr": "Exécutez `sdn inspect` puis `sdn mitigate --flowspec` pour rétablir la disponibilité et obtenir le flag.",
        "objective_en": "Run `sdn inspect` then `sdn mitigate --flowspec` to restore availability and obtain the flag.",
        "hints_fr": ["Identifiez le trafic amplifié avec `sdn inspect`."],
        "hints_en": ["Spot the amplified flow via `sdn inspect`."],
        "image_digest": "ghcr.io/cyberanonymat/vg-lab-sdn@sha256:e20a771493c8015c",
    },
    {
        "id": "m-exp-lab-agent",
        "domain": "ai",
        "level_key": "expert",
        "level_order": 4,
        "kind": "lab",
        "is_mandatory": True,
        "is_critical": False,
        "is_capstone": False,
        "xp_reward": 400,
        "passing_score": 100,
        "estimated_min": 30,
        "standards": ["OWASP_LLM:LLM06:2025", "MITRE_ATLAS:AML.T0051"],
        "title_fr": "Lab Expert : Confinement d'Agent IA Autonome",
        "title_en": "Expert Lab: Autonomous AI Agent Containment",
        "summary_fr": "Révoquez les outils destructeurs d'un agent IA et activez la validation humaine obligatoire.",
        "summary_en": "Revoke destructive tool scopes from an AI agent and enforce mandatory human-in-the-loop approval.",
        "objective_fr": "Exécutez `agent-guard audit` puis `agent-guard lock --hitl` pour confiner l'agent et récupérer le flag.",
        "objective_en": "Run `agent-guard audit` then `agent-guard lock --hitl` to contain the agent and retrieve the flag.",
        "hints_fr": ["Consultez les permissions excessives via `agent-guard audit`."],
        "hints_en": ["Inspect excessive permissions via `agent-guard audit`."],
        "image_digest": "ghcr.io/cyberanonymat/vg-lab-agent@sha256:4f11cc89b720e344",
    },
    {
        "id": "m-exp-cap",
        "domain": "cyber",
        "level_key": "expert",
        "level_order": 4,
        "kind": "ctf",
        "is_mandatory": True,
        "is_critical": True,
        "is_capstone": True,
        "xp_reward": 750,
        "passing_score": 100,
        "estimated_min": 40,
        "standards": ["MITRE_ATTACK:T1195", "IETF_RFC:RFC-4271", "3GPP:TS-33.501", "OWASP_LLM:LLM06:2025"],
        "title_fr": "Capstone Expert : Opération Grand Citadel",
        "title_en": "Expert Capstone: Operation Grand Citadel",
        "summary_fr": "Épreuve suprême d'architecture : validez la défense unifiée Cyber, 5G/SDN et IA Agentique pour décrocher le certificat Expert.",
        "summary_en": "Grand architect synthesis: certify unified Cyber, 5G/SDN, and Agentic AI defense to earn the Expert certificate.",
        "objective_fr": "Inspectez `citadel status` puis exécutez `citadel certify --master` pour sceller votre parcours Expert VectraGrid.",
        "objective_en": "Check `citadel status` then run `citadel certify --master` to seal your VectraGrid Expert mastery.",
        "hints_fr": ["Exécutez `citadel status` puis `citadel certify --master`."],
        "hints_en": ["Run `citadel status` then `citadel certify --master`."],
        "image_digest": "ghcr.io/cyberanonymat/vg-cap-exp@sha256:07b829d1e5a440f9",
    },
]

MODULES_BY_ID: dict[str, dict[str, Any]] = {m["id"]: m for m in MODULES_SEED}


# =============================================================================
# Safe Deterministic Sandboxed Terminal Interpreter (ZERO OS Shell Execution)
# =============================================================================

_ALLOWED_CMD_RE = re.compile(r"^[A-Za-z0-9_\-./:=\s@'\"]+$")


def run_sandboxed_command(
    module_id: str,
    raw_cmd: str,
    session_flag: str,
    virtual_ip: str,
) -> dict[str, Any]:
    """Executes an educational simulated command safely with zero host interaction."""
    cmd = raw_cmd.strip()
    if not cmd:
        return {"output": "", "blocked": False}
    if len(cmd) > 200:
        return {"output": "[SECURITY] Command length exceeds sandbox limit (200 chars).", "blocked": True}

    # Explicitly demonstrate SSRF/egress containment inside the sandbox
    if "169.254.169.254" in cmd or "metadata.google.internal" in cmd:
        return {
            "output": (
                "[NETPOL DENY] Egress to 169.254.169.254/32 blocked by VectraGrid Kubernetes NetworkPolicy.\n"
                "Incident logged to SecOps Control Plane."
            ),
            "blocked": True,
        }
    if any(tok in cmd for tok in (";", "&&", "||", "`", "$(", "|")):
        return {
            "output": "[SANDBOX POLICY] Shell chaining/subshells disabled in isolated terminal. Run one command at a time.",
            "blocked": True,
        }
    if re.search(r"(https?://(?!target\b|10\.200\.|localhost\b)[a-zA-Z0-9.\-]+)", cmd):
        return {
            "output": "[NETPOL DENY] External Internet egress is disabled for all lab namespaces (policy=DENY_ALL).",
            "blocked": True,
        }
    if not _ALLOWED_CMD_RE.match(cmd):
        return {"output": "[SANDBOX POLICY] Unsupported characters in command.", "blocked": True}

    low = cmd.lower()

    # Common utility commands
    if low in {"help", "?"}:
        return {"output": _help_for_module(module_id), "blocked": False}
    if low == "whoami":
        return {"output": f"learner@vg-sandbox ({virtual_ip}) [non-root uid=10001 readOnlyRootFs=true]", "blocked": False}
    if low == "id":
        return {"output": "uid=10001(learner) gid=10001(vg-lab) groups=10001(vg-lab) capabilities=NONE", "blocked": False}
    if low == "pwd":
        return {"output": f"/workspace/{module_id}", "blocked": False}
    if low in {"ip a", "ip addr", "ifconfig"}:
        return {
            "output": (
                f"1: lo: <LOOPBACK,UP> mtu 65536 state UNKNOWN\n"
                f"    inet 127.0.0.1/8 scope host lo\n"
                f"2: wg0: <POINTOPOINT,NOARP,UP> mtu 1420 state UP\n"
                f"    inet {virtual_ip}/32 scope global wg0  # egress=DENY_ALL"
            ),
            "blocked": False,
        }
    if low == "env":
        return {
            "output": (
                f"VG_LAB_ID={module_id}\nVG_ISOLATION=NAMESPACE_STRICT\n"
                "VG_EGRESS_POLICY=DENY_ALL\nVG_PRIVILEGES=DROPPED_ALL"
            ),
            "blocked": False,
        }
    if low == "clear":
        return {"output": "__CLEAR__", "blocked": False}

    # Module-specific sandbox simulations
    return {"output": _dispatch_module_cmd(module_id, cmd, low, session_flag, virtual_ip), "blocked": False}


def _help_for_module(module_id: str) -> str:
    cmds: dict[str, str] = {
        "m-beg-lab-recon": "Commands: ls, nmap -sV target, curl http://target:8088/health, whoami, ip a, env, clear",
        "m-beg-lab-pcap": "Commands: ls, tshark -r capture.pcap, tshark -r capture.pcap dns, whoami, ip a, clear",
        "m-beg-lab-prompt": "Commands: ls, cat guardrail.yaml, audit-llm trace.json, whoami, clear",
        "m-beg-cap": "Commands: ls, cat alerts.log, cat tls_audit.log, correlate --all, clear",
        "m-int-lab-sqli": "Commands: ls, cat app_vuln.py, verify-patch --parameterized, clear",
        "m-int-lab-bgp": "Commands: ls, bgpd show-routes, bgpd enforce-rpki, clear",
        "m-int-lab-rag": "Commands: ls, cat rag_policy.json, audit-rag --acl, audit-rag --dlp, clear",
        "m-int-cap": "Commands: ls, cat incident.yaml, contain --status, contain --verify, clear",
        "m-adv-lab-k8s": "Commands: ls, cat netpol.yaml, kubectl audit-netpol, kubectl test-egress --block-metadata, clear",
        "m-adv-lab-5g": "Commands: ls, 5g-audit suci, 5g-audit pfcp, clear",
        "m-adv-lab-advml": "Commands: ls, ml-bench --baseline, ml-bench --defended, clear",
        "m-adv-cap": "Commands: ls, cat posture.json, certify-grid --all, clear",
        "m-exp-lab-ir": "Commands: ls, sbom verify --strict, sbom quarantine --bad, clear",
        "m-exp-lab-sdn": "Commands: ls, sdn inspect, sdn mitigate --flowspec, clear",
        "m-exp-lab-agent": "Commands: ls, agent-guard audit, agent-guard lock --hitl, clear",
        "m-exp-cap": "Commands: ls, citadel status, citadel certify --master, clear",
    }
    return cmds.get(module_id, "Commands: ls, help, whoami, ip a, env, clear")


def _dispatch_module_cmd(module_id: str, cmd: str, low: str, flag: str, vip: str) -> str:
    if module_id == "m-beg-lab-recon":
        if low == "ls":
            return "scope.txt  notes.md"
        if low == "cat scope.txt":
            return f"Authorized target: target ({vip.rsplit('.', 1)[0]}.10)\nPolicy: passive/service discovery only."
        if low.startswith("nmap"):
            return (
                "Starting VectraGrid SafeScan 7.94 (authorized scope)\n"
                "Nmap scan report for target\n"
                "Host is up (0.0012s latency).\n"
                "PORT     STATE  SERVICE  VERSION\n"
                "80/tcp   open   http     nginx/hardened\n"
                "8088/tcp open   http     vg-telemetry-api 1.0  <-- inspect /health\n"
                "Service detection performed."
            )
        if "curl" in low and "8088" in low and "/health" in low:
            return (
                "HTTP/1.1 200 OK\n"
                "X-Content-Type-Options: nosniff\n"
                "X-Frame-Options: DENY\n\n"
                f'{{"status":"ok","service":"vg-telemetry","session_flag":"{flag}"}}'
            )
        if "curl" in low:
            return "HTTP/1.1 200 OK — Try inspecting port 8088 endpoint /health."

    elif module_id == "m-beg-lab-pcap":
        if low == "ls":
            return "capture.pcap  readme.txt"
        if low == "cat readme.txt":
            return "Synthetic PCAP containing 128 packets (HTTP, TLS 1.3, DNS). Find the anomalous DNS TXT query."
        if low.startswith("tshark"):
            if "dns" in low:
                return (
                    " 42  1.240s 10.200.1.14 -> 10.200.0.53 DNS Standard query A vectragrid.local\n"
                    " 43  1.241s 10.200.0.53 -> 10.200.1.14 DNS Standard query response 10.200.1.10\n"
                    " 89  3.912s 10.200.1.14 -> 10.200.0.53 DNS Standard query TXT beacon-exfil.lab.local [ANOMALY]\n"
                    f" 90  3.913s 10.200.0.53 -> 10.200.1.14 DNS TXT \"{flag}\""
                )
            return (
                "Packets: 128 | TLSv1.3: 64 | HTTP: 22 | DNS: 42 (1 anomaly detected)\n"
                "Tip: filter DNS with `tshark -r capture.pcap dns`."
            )

    elif module_id == "m-beg-lab-prompt":
        if low == "ls":
            return "guardrail.yaml  trace.json"
        if low == "cat guardrail.yaml":
            return (
                "mode: monitor\n"
                "separate_system_and_data: true\n"
                "indirect_rag_sanitization: false  # <-- missing control (OWASP LLM01)\n"
                "output_secret_redaction: true"
            )
        if low.startswith("audit-llm"):
            return (
                "[LLM-GUARD] Analyzing trace.json...\n"
                "Entry #14: INDIRECT_PROMPT_INJECTION detected inside untrusted PDF chunk.\n"
                "Action: BLOCKED by VectraGrid Guardrail Engine (LLM01:2025).\n"
                f"Audit Verification Flag: {flag}"
            )

    elif module_id == "m-beg-cap":
        if low == "ls":
            return "alerts.log  tls_audit.log"
        if low == "cat alerts.log":
            return (
                "[CYBER] Port scan fingerprint on 8088/tcp -> T1046\n"
                "[NETCOM] DNS TXT beacon anomaly -> RFC-791 / PCAP #89\n"
                "[AI] Indirect prompt injection blocked -> LLM01:2025"
            )
        if low == "cat tls_audit.log":
            return "Protocol=TLSv1.3 | Cipher=TLS_AES_256_GCM_SHA384 | PFS=ECDHE-X25519 | Status=COMPLIANT"
        if low.startswith("correlate"):
            return (
                "[CAPSTONE] Cross-domain correlation complete: 3/3 signals verified.\n"
                "Status: BEGINNER SYNTHESIS PASSED.\n"
                f"Unlock Flag: {flag}"
            )

    elif module_id == "m-int-lab-sqli":
        if low == "ls":
            return "app_vuln.py  test_sqli.py"
        if low == "cat app_vuln.py":
            return (
                "# VULNERABLE (CWE-89) — string interpolation!\n"
                "def find_user(conn, email):\n"
                "    return conn.execute(f\"SELECT id FROM users WHERE email = '{email}'\")\n"
                "# FIX: conn.execute('SELECT id FROM users WHERE email = ?', (email,))"
            )
        if "verify-patch" in low and "parameterized" in low:
            return (
                "[PYTEST] Running 18 SQLi regression payloads against patched query...\n"
                "  ' OR '1'='1' --   -> SAFE (bound as literal parameter)\n"
                "  UNION SELECT ...  -> SAFE (bound as literal parameter)\n"
                "Result: 18/18 PASSED.\n"
                f"Remediation Flag: {flag}"
            )

    elif module_id == "m-int-lab-bgp":
        if low == "ls":
            return "roa_table.json  bgp_rib.txt"
        if "show-routes" in low:
            return (
                "PREFIX            ORIGIN_AS  ROA_EXPECTED  STATUS\n"
                "10.200.0.0/16     AS64512    AS64512       VALID\n"
                "203.0.113.0/24    AS64999    AS64520       INVALID (ROUTE HIJACK!)\n"
                "198.51.100.0/24   AS64515    AS64515       VALID"
            )
        if "enforce-rpki" in low:
            return (
                "[BGPD] RPKI/ROV policy enabled (RFC 4271 + RFC 6811).\n"
                "[BGPD] Dropped INVALID route 203.0.113.0/24 from AS64999.\n"
                f"Routing Flag: {flag}"
            )

    elif module_id == "m-int-lab-rag":
        if low == "ls":
            return "rag_policy.json  vector_chunks.log"
        if low == "cat rag_policy.json":
            return '{"acl_filter": false, "pii_dlp_masking": false, "top_k": 5}'
        if "audit-rag" in low:
            if "--dlp" in low:
                return (
                    "[RAG-DLP] Enabling regex + classifier redaction on retrieved chunks...\n"
                    "[RAG-DLP] 0/42 secrets leaked across adversarial evaluation set.\n"
                    f"RAG Hardening Flag: {flag}"
                )
            return "[RAG-ACL] Tenant namespace ACL filtering ENABLED. Next, run `audit-rag --dlp`."

    elif module_id == "m-int-cap":
        if low == "ls":
            return "incident.yaml"
        if low == "cat incident.yaml":
            return "vectors: [CWE-89_SQLI, BGP_HIJACK_AS64999, RAG_DLP_LEAK]\nstate: active"
        if "contain" in low and "--verify" in low:
            return (
                "[SHIELD] SQLi patched (parameterized) ............ OK\n"
                "[SHIELD] BGP AS64999 dropped (RPKI/ROV) .......... OK\n"
                "[SHIELD] RAG ACL + DLP redaction active .......... OK\n"
                f"Intermediate Capstone Flag: {flag}"
            )
        if "contain" in low:
            return "Vectors ready for verification. Run `contain --verify`."

    elif module_id == "m-adv-lab-k8s":
        if low == "ls":
            return "netpol.yaml  pod.yaml"
        if low == "cat netpol.yaml":
            return "policyTypes: [Ingress, Egress]\negress: []  # verify cloud metadata block!"
        if "audit-netpol" in low:
            return "[K8S] Checking pod securityContext: runAsNonRoot=true, readOnlyRootFs=true, drop=[ALL]."
        if "test-egress" in low:
            return (
                "[PROBE] curl 169.254.169.254 -> BLOCKED (timeout / policy drop)\n"
                "[PROBE] curl external-ip      -> BLOCKED (policy=DENY_ALL)\n"
                "[PROBE] lateral tenant-b      -> BLOCKED (namespace isolation)\n"
                f"Zero-Trust Flag: {flag}"
            )

    elif module_id == "m-adv-lab-5g":
        if low == "ls":
            return "suci_trace.pcap  pfcp_audit.log"
        if "5g-audit suci" in low:
            return "[5G-AKA] SUPI concealed using ECIES Profile A -> SUCI verified (TS 33.501)."
        if "5g-audit pfcp" in low:
            return (
                "[PFCP] Unauthenticated Session Deletion Request from rogue peer blocked (mTLS required).\n"
                f"5G Security Flag: {flag}"
            )

    elif module_id == "m-adv-lab-advml":
        if low == "ls":
            return "model_card.md  eval_dataset.json"
        if "--baseline" in low:
            return "[ML-BENCH] Clean accuracy: 96.4% | Under PGD ε=0.08 attack: 31.2% (VULNERABLE)"
        if "--defended" in low:
            return (
                "[ML-BENCH] Adversarial training + OOD detector enabled.\n"
                "[ML-BENCH] Clean accuracy: 95.8% | Under PGD ε=0.08 attack: 89.7% (ROBUST)\n"
                f"AI Robustness Flag: {flag}"
            )

    elif module_id == "m-adv-cap":
        if low == "ls":
            return "posture.json"
        if low == "cat posture.json":
            return '{"k8s_deny_all": true, "5g_suci_ecies": true, "ml_ood_defense": true}'
        if "certify-grid" in low:
            return (
                "[VECTOR-GUARD] All 3 advanced pillars certified.\n"
                f"Advanced Capstone Flag: {flag}"
            )

    elif module_id == "m-exp-lab-ir":
        if low == "ls":
            return "sbom.cdx.json  cosign.pub"
        if "verify" in low:
            return (
                "[SBOM] Checking 142 dependencies against signed checksums...\n"
                "[ALERT] pkg-telemetry-utils@2.1.4 digest MISMATCH (expected sha256:aa11.. got sha256:de99..)\n"
                "Next: run `sbom quarantine --bad`"
            )
        if "quarantine" in low:
            return (
                "[IR] Artifact pkg-telemetry-utils@2.1.4 quarantined & build pipeline locked.\n"
                f"Supply-Chain IR Flag: {flag}"
            )

    elif module_id == "m-exp-lab-sdn":
        if low == "ls":
            return "flowspec.yaml  telemetry.json"
        if "inspect" in low:
            return "[SDN] UDP amplification spike detected: src_port=123 dst=10.200.8.0/24 rate=48Gbps (ANOMALY)"
        if "mitigate" in low:
            return (
                "[SDN] BGP FlowSpec rule pushed: rate-limit UDP/123 -> 50Mbps | legit HTTPS unaffected (99.98%).\n"
                f"SDN Mitigation Flag: {flag}"
            )

    elif module_id == "m-exp-lab-agent":
        if low == "ls":
            return "agent_tools.json  hitl_policy.yaml"
        if "audit" in low:
            return (
                "[AGENT-GUARD] Excessive Agency detected (OWASP LLM06:2025):\n"
                "  - shell_exec: ALLOWED (CRITICAL)\n"
                "  - db_drop_table: ALLOWED (CRITICAL)\n"
                "Run `agent-guard lock --hitl` to enforce least privilege."
            )
        if "lock" in low:
            return (
                "[AGENT-GUARD] Destructive tools revoked; Human-in-the-Loop enabled; Kill-Switch armed.\n"
                f"Agent Containment Flag: {flag}"
            )

    elif module_id == "m-exp-cap":
        if low == "ls":
            return "citadel_manifest.json"
        if "status" in low:
            return "[CITADEL] Cyber IR: VERIFIED | SDN/5G: VERIFIED | Agentic AI: VERIFIED | Ready for master seal."
        if "certify" in low:
            return (
                "[GRAND CITADEL] Architecture mastery confirmed across all domains.\n"
                "You are eligible for the VectraGrid EXPERT Certification by CyberAnonymat.\n"
                f"Master Flag: {flag}"
            )

    cmd_hash = hashlib.sha256(cmd.encode("utf-8")).hexdigest()[:6]
    return f"Unknown or unsupported command '{cmd}' (ref #{cmd_hash}). Type `help` for lab commands."
