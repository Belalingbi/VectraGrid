# PRD — VectraGrid (par CyberAnonymat)

- **Version :** 1.0 (MVP -> V1)
- **Statut :** Brouillon de cadrage
- **Domaine :** Plateforme d'apprentissage pratique (Cybersécurité, Réseaux & Télécoms, Intelligence Artificielle)
- **Niveaux :** Débutant, Intermédiaire, Avancé, Expert (passage automatique après validation)

## 1. Vision et proposition de valeur

**VectraGrid** réunit dans un environnement unifié :
- la pédagogie guidée par étapes (inspiration TryHackMe),
- les cibles isolées et scénarios réalistes (inspiration HackTheBox),
- les ateliers applicatifs vulnérables contrôlés (inspiration OWASP Juice Shop),
- les défis techniques et analyses rapides (inspiration Root Me),
avec une extension native vers les **réseaux/télécoms** (routage, protocoles, captures, 5G/SDN) et l'**IA / sécurité de l'IA** (notebooks, évaluation, robustesse).

## 2. Identité et marque

- **Nom retenu :** VectraGrid
- **Entité / signature :** CyberAnonymat
- **Concept logo :** hexagone réseau ouvert intégrant un œil/iris en fibre optique ou grille convergente ; palette sombre (`#0D1117`), cyan (`#00E5FF`), ambre (`#FFB020`), blanc cassé (`#E6EDF3`).
- **Déclinaisons requises :** icône SVG carrée, logo horizontal, version monochrome (certificats), charte d'usage.

## 3. Personas

1. **Apprenant (Débutant -> Expert) :** suit des modules théoriques courts, lance des labs isolés, soumet des preuves/flags, débloque automatiquement le niveau suivant.
2. **Créateur de contenu / Formateur :** publie des modules, templates de labs, validateurs et métadonnées de standards.
3. **Administrateur / SecOps :** surveille les quotas, bloque les abus, gère les secrets et l'isolation réseau.

## 4. Parcours et règle de passage de niveau automatique

Les 4 paliers sont : `beginner` (Débutant), `intermediate` (Intermédiaire), `advanced` (Avancé), `expert` (Expert).

- **Conditions de validation d'un palier :**
  - Compléter 100 % des modules théoriques obligatoires du palier.
  - Valider au moins `80 %` des labs pratiques obligatoires (ou `100 %` des labs critiques).
  - Réussir le lab de synthèse / capstone du palier.
- **Automatisation :** dès que la soumission finale est validée côté serveur, l'événement `LEVEL_UNLOCKED` met à jour le profil, attribue un badge et ouvre immédiatement le niveau suivant.
- **Anti-fraude :** validation serveur uniquement, flags/preuves non partagés entre sessions, journalisation des tentatives.

## 5. Connexion aux bases de connaissances internationales

Synchronisation planifiée (sans dépendance temps réel à des plateformes fermées) vers un référentiel interne normalisé :
- **Cybersécurité :** MITRE ATT&CK, CWE, CVE / NVD, OWASP Top 10 & ASVS, NIST SP 800.
- **Réseaux & Télécoms :** RFC / IETF, résumés pédagogiques 3GPP, jeux de données PCAP/télémétrie synthétiques.
- **IA :** MITRE ATLAS, OWASP Top 10 for LLM Applications, benchmarks publics reproductibles.

## 6. Périmètre fonctionnel (MVP)

- Authentification + MFA (obligatoire pour staff), RBAC, profil apprenant.
- Catalogue filtrable par domaine (`cyber`, `netcom`, `ai`), type (`theory`, `lab`, `ctf`, `appsec`) et niveau.
- Vue lab : consignes, bouton Démarrer/Arrêter/Réinitialiser, timer, accès isolé (console/VPN/notebook).
- Moteur de soumission et correction automatique.
- Tableau de bord de progression et historique de validation de niveau.

## 7. Exigences non fonctionnelles (Sécurité & Protection)

- Isolation stricte par utilisateur/équipe (aucun accès latéral ni sortie Internet libre depuis les labs).
- Chiffrement TLS 1.3 en transit, chiffrement au repos pour les données sensibles.
- Minimisation des données (RGPD), anonymisation des logs d'apprentissage.
- Rate-limiting, détection de scans sur le plan de contrôle, kill-switch d'urgence.

## 8. Critères de succès (KPIs)

- Taux de démarrage de lab réussi : `>= 98 %`.
- Temps moyen de provisionnement d'un lab : `< 15 s` (conteneur) / `< 60 s` (VM/environnement lourd).
- Précision du moteur de passage automatique : `0` faux déblocage en audit.
- Taux de complétion inter-niveaux (Débutant -> Intermédiaire) : suivi cohorte.