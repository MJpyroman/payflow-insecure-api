# Rapport de priorisation P0 à P4 — payflow-insecure-api

Score = Contexte Actif (1 à 3) × Sévérité CVSS (1 à 3) × Exploitabilité Réelle (0 à 3)

## 1. Synthèse comparative

| Priorité | SLA | Mock enrichi (`vuln_export.json`) | Trivy réel (`trivy_initial_report.json`) |
| :---: | :--- | ---: | ---: |
| P0 | < 24h | 2 | 0 |
| P1 | 7j | 2 | 0 |
| P2 | 30j | 2 | 12 |
| P3 | 90j | 3 | 0 |
| P4 | Clôturé / Unreachable | 3 | 0 |
| **Total** | | **12** | **12** |

## 2. Métadonnées absentes d'un scanner brut

| Métadonnée | Mock enrichi | Trivy brut | Conséquence |
| :--- | :--- | :--- | :--- |
| Contexte d'actif | Renseigné par asset (INTERNET_FACING_CRITICAL, INTERNAL_SENSITIVE, INTERNAL_BATCH) | Absent : valeur par défaut INTERNET_FACING_CRITICAL | Toutes les CVE sont traitées comme exposées sur Internet |
| CISA KEV | Renseigné (CISA_KEV_EXPLOITED) | Absent | Score plafonné à 3×3×1 = 9 : aucune CVE ne dépasse P2 |
| Reachability | Renseigné (UNREACHABLE) | Absent | Aucune CVE ne descend en P4, même non atteignable |
| Exploit public (PoC) | Renseigné (PUBLIC_POC) | Absent : NO_KNOWN_EXPLOIT par défaut | Exploitabilité sous-estimée |
| CVSS / Sévérité | Renseigné | Renseigné | Seule donnée commune : le CVSS brut ne suffit pas à prioriser |

## 3. Classement détaillé — Mock enrichi (`vuln_export.json`)

| Rang | CVE | Package | Version | Asset | Contexte | Sévérité | CVSS | Exploitabilité | Score | Priorité | SLA |
| ---: | :--- | :--- | :--- | :--- | :--- | :--- | ---: | :--- | ---: | :---: | :--- |
| 1 | CVE-2024-24762 | python-multipart | 0.0.6 | payflow-auth-gateway | INTERNET_FACING_CRITICAL | CRITICAL | 9.1 | CISA_KEV_EXPLOITED | 3×3×3 = **27** | **P0** | < 24h |
| 2 | CVE-2024-47874 | starlette | 0.35.1 | payflow-insecure-api | INTERNET_FACING_CRITICAL | HIGH | 8.7 | CISA_KEV_EXPLOITED | 3×2×3 = **18** | **P0** | < 24h |
| 3 | CVE-2024-37891 | urllib3 | 1.26.16 | payflow-backoffice-intranet | INTERNAL_SENSITIVE | CRITICAL | 9.0 | PUBLIC_POC | 2×3×2 = **12** | **P1** | 7j |
| 4 | CVE-2024-34064 | jinja2 | 3.1.2 | payflow-insecure-api | INTERNET_FACING_CRITICAL | HIGH | 7.5 | PUBLIC_POC | 3×2×2 = **12** | **P1** | 7j |
| 5 | CVE-2023-45803 | urllib3 | 1.26.16 | payflow-backoffice-intranet | INTERNAL_SENSITIVE | HIGH | 7.1 | PUBLIC_POC | 2×2×2 = **8** | **P2** | 30j |
| 6 | CVE-2024-35195 | requests | 2.31.0 | payflow-insecure-api | INTERNET_FACING_CRITICAL | HIGH | 7.4 | NO_KNOWN_EXPLOIT | 3×2×1 = **6** | **P2** | 30j |
| 7 | CVE-2024-22195 | jinja2 | 3.1.2 | payflow-billing-batch | INTERNAL_BATCH | HIGH | 7.2 | PUBLIC_POC | 1×2×2 = **4** | **P3** | 90j |
| 8 | CVE-2024-53981 | python-multipart | 0.0.6 | payflow-backoffice-intranet | INTERNAL_SENSITIVE | MEDIUM | 5.3 | PUBLIC_POC | 2×1×2 = **4** | **P3** | 90j |
| 9 | CVE-2023-43804 | urllib3 | 1.26.16 | payflow-billing-batch | INTERNAL_BATCH | HIGH | 7.5 | NO_KNOWN_EXPLOIT | 1×2×1 = **2** | **P3** | 90j |
| 10 | CVE-2024-47081 | requests | 2.31.0 | payflow-billing-batch | INTERNAL_BATCH | LOW | 3.7 | NO_KNOWN_EXPLOIT | 1×1×1 = **1** | **P4** | Clôturé / Unreachable |
| 11 | CVE-2024-3094 | xz-utils | 5.6.0 | payflow-insecure-api | INTERNET_FACING_CRITICAL | CRITICAL | 10.0 | UNREACHABLE | 3×3×0 = **0** | **P4** | Clôturé / Unreachable |
| 12 | CVE-2023-35116 | jackson-databind | 2.14.0 | payflow-backoffice-intranet | INTERNAL_SENSITIVE | CRITICAL | 9.8 | UNREACHABLE | 2×3×0 = **0** | **P4** | Clôturé / Unreachable |

## 4. Classement détaillé — Trivy SCA réel (`payflow-insecure-api`)

| Rang | CVE | Package | Version | Asset | Contexte | Sévérité | CVSS | Exploitabilité | Score | Priorité | SLA |
| ---: | :--- | :--- | :--- | :--- | :--- | :--- | ---: | :--- | ---: | :---: | :--- |
| 1 | CVE-2023-43804 | urllib3 | 1.26.16 | payflow-insecure-api | INTERNET_FACING_CRITICAL | HIGH | 8.1 | NO_KNOWN_EXPLOIT | 3×2×1 = **6** | **P2** | 30j |
| 2 | CVE-2026-97687 | urllib3 | 1.26.16 | payflow-insecure-api | INTERNET_FACING_CRITICAL | HIGH | 8.1 | NO_KNOWN_EXPLOIT | 3×2×1 = **6** | **P2** | 30j |
| 3 | CVE-2024-24762 | python-multipart | 0.0.6 | payflow-insecure-api | INTERNET_FACING_CRITICAL | HIGH | 7.5 | NO_KNOWN_EXPLOIT | 3×2×1 = **6** | **P2** | 30j |
| 4 | CVE-2024-53981 | python-multipart | 0.0.6 | payflow-insecure-api | INTERNET_FACING_CRITICAL | HIGH | 7.5 | NO_KNOWN_EXPLOIT | 3×2×1 = **6** | **P2** | 30j |
| 5 | CVE-2026-24486 | python-multipart | 0.0.6 | payflow-insecure-api | INTERNET_FACING_CRITICAL | HIGH | 7.5 | NO_KNOWN_EXPLOIT | 3×2×1 = **6** | **P2** | 30j |
| 6 | CVE-2026-42561 | python-multipart | 0.0.6 | payflow-insecure-api | INTERNET_FACING_CRITICAL | HIGH | 7.5 | NO_KNOWN_EXPLOIT | 3×2×1 = **6** | **P2** | 30j |
| 7 | CVE-2026-53539 | python-multipart | 0.0.6 | payflow-insecure-api | INTERNET_FACING_CRITICAL | HIGH | 7.5 | NO_KNOWN_EXPLOIT | 3×2×1 = **6** | **P2** | 30j |
| 8 | CVE-2025-66418 | urllib3 | 1.26.16 | payflow-insecure-api | INTERNET_FACING_CRITICAL | HIGH | 7.5 | NO_KNOWN_EXPLOIT | 3×2×1 = **6** | **P2** | 30j |
| 9 | CVE-2025-66471 | urllib3 | 1.26.16 | payflow-insecure-api | INTERNET_FACING_CRITICAL | HIGH | 7.5 | NO_KNOWN_EXPLOIT | 3×2×1 = **6** | **P2** | 30j |
| 10 | CVE-2026-21441 | urllib3 | 1.26.16 | payflow-insecure-api | INTERNET_FACING_CRITICAL | HIGH | 7.5 | NO_KNOWN_EXPLOIT | 3×2×1 = **6** | **P2** | 30j |
| 11 | CVE-2026-97689 | urllib3 | 1.26.16 | payflow-insecure-api | INTERNET_FACING_CRITICAL | HIGH | 7.5 | NO_KNOWN_EXPLOIT | 3×2×1 = **6** | **P2** | 30j |
| 12 | CVE-2026-44431 | urllib3 | 1.26.16 | payflow-insecure-api | INTERNET_FACING_CRITICAL | HIGH | 5.3 | NO_KNOWN_EXPLOIT | 3×2×1 = **6** | **P2** | 30j |
