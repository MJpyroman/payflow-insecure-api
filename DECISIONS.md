# 📑 Security Architecture Decisions & Triage Log (`payflow-insecure-api`)

**Author(s):** *Alexis FOURNIER / Louis BERTIN*

---

## 1. Secret Management — Gitleaks, TruffleHog & Revocation

**Secrets purged via `git-filter-repo`**

| Fichier | Secrets | Traitement |
| :--- | :--- | :--- |
| `.env` (commit `2a17b1d`) | AWS, Stripe, Anthropic, Postgres | retiré de tout l'historique (`--invert-paths`) |
| `app/config.py` | `JWT_SIGNING_KEY`, `STRIPE_WEBHOOK_SECRET` | `REDACTED` dans chaque commit (`--replace-text`), puis `os.getenv` |

Un `git rm` ne suffit pas : le fichier reste lisible dans les anciens commits.
Gitleaks : 5 fuites avant, 0 après. TruffleHog : 2 avant, 0 après.

**TruffleHog active verification proof**

| Étape (15/12/2026) | Heure UTC | Résultat |
| :--- | :--- | :--- |
| Création d'un PAT GitHub sans aucun scope | 18:34:28 | |
| `trufflehog git file://. --only-verified` | | `verified_secrets: 1` |
| Révocation du PAT | 18:36:59 | |
| Nouveau scan | | `verified_secrets: 0` |

On révoque toujours en premier : un secret poussé a déjà pu être copié (clones, forks, logs CI), et réécrire l'historique n'efface pas ces copies.

Dans `trufflehog.yml`, `--fail` n'apparaît pas car l'action l'ajoute déjà. Le mettre deux fois fait planter le job.

**`.gitleaks.toml` allowlist rationale**

- Règles par défaut conservées (`useDefault = true`).
- Exception seulement si le fichier est `tests/test_api.py` **et** si la valeur est la clé factice (`condition = "AND"`).
- Une vraie clé dans ce fichier, ou la clé factice ailleurs, reste détectée.

---

## 2. SAST — False Positive Requalification (`app/main.py`)

**Endpoint & Semgrep Rule ID**

`GET /invoices/{invoice_id}/etag`, règle `python.lang.security.insecure-hash-algorithms-md5.insecure-hash-algorithm-md5`

**Source → Sink Analysis & Business Rationale**

- Source `invoice_id`, requête SQL paramétrée, puis sink `hashlib.md5("invoice_id:amount:currency")`.
- Le hash sert juste d'ETag de cache HTTP. Pas de mot de passe, pas de signature, données publiques. Une collision donnerait au pire un cache invalide.
- `test_invoice_cache_etag_format` exige un MD5 de 32 caractères (contrat avec le CDN). Passer à SHA-256 casserait le test.
- `# nosemgrep` limité à cette règle et à la ligne 74. Alerte classée « false positive » dans GitHub Security.

---

## 3. SCA — Direct vs. Transitive Dependencies & Reachability

**Concrete example from this repository**

| Paquet | Tiré par | Version | CVE | Corrigé en |
| :--- | :--- | :--- | :--- | :--- |
| `urllib3` | `requests` | 1.26.16 | 7 HIGH, dont CVE-2023-43804 (cookie envoyé lors d'une redirection) | 2.8.1 |
| `starlette` | `fastapi` | 0.35.1 | CVE-2024-47874 (DoS via formulaire multipart) | 1.10.0 |

`starlette` n'était pas dans `requirements.txt`, donc `trivy fs` ne la voyait pas. On l'a épinglée.
Après mise à jour : 0 HIGH/CRITICAL, pas besoin de `.trivyignore`, pytest vert.

**Reachability assessment methodology**

1. D'où vient le paquet ? `pipdeptree -r -p urllib3`
2. Notre code l'utilise-t-il ? `grep -rn "requests\|urllib3" app/`
3. Un endpoint exposé peut-il atteindre la fonction vulnérable ?

- `urllib3` : aucun import dans `app/`, donc non atteignable.
- `starlette` : la faille passe par `request.form()`, or l'API ne reçoit que du JSON. Peu atteignable, mais corrigée quand même puisque c'est le framework exposé à Internet.

---

## 4. Container Hardening — Before vs. After

| Metric | Initial `Dockerfile` (Vulnerable) | Hardened `Dockerfile` (Multi-Stage / Non-Root) |
| :--- | :---: | :---: |
| **Image Size (MB)** | 1801 | 147 |
| **Runtime User (`UID`)** | `root (0)` | `nonroot (65532)` |
| **Shell / `curl` / `nc` Present** | Yes | No (`exec: "sh": executable file not found`) |
| **Trivy `HIGH` / `CRITICAL` CVEs** | 182 / 1 | 0 / 0 |

- Build : `python:3.13-slim-trixie` installe les dépendances, seule l'image finale est livrée.
- Image finale : `gcr.io/distroless/python3-debian13:nonroot`, sans shell, sans apt, sans outils réseau.
- Pourquoi pas `debian12` : 49 CVE HIGH encore présentes dans l'image, `trivy-image.yml` restait rouge.
- `.dockerignore` : `.git/`, `.github/`, `infra/`, `tests/`, `triage/`, `.env`.

---

## 5. Automated Risk Triage — Real Trivy Export vs. Enriched Mock Dataset

**Raw Trivy output vs. P0–P4 Risk Matrix**

| | P0 | P1 | P2 | P3 | P4 |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Mock enrichi | 2 | 2 | 2 | 3 | 3 |
| Trivy réel | 0 | 0 | 12 | 0 | 0 |

Trivy ne donne que la sévérité et le CVSS. Il lui manque :

- l'exposition de l'actif (on suppose donc le pire) ;
- le statut CISA KEV ;
- l'atteignabilité du code.

L'exploitabilité vaut 1 par défaut, le score plafonne à 3 × 3 × 1 = 9 : tout reste en P2.

Dans le mock, ces informations changent tout :

- `CVE-2024-24762` : P2 chez Trivy, P0 (27) dans le mock, car exploitée (KEV) sur un actif exposé.
- `CVE-2024-3094` (CVSS 10.0) et `CVE-2023-35116` (CVSS 9.8) : P4, car inatteignables (score 0).

Le CVSS dit à quel point une faille est grave, pas à quel point elle nous menace.
