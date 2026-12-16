# 📑 Security Architecture Decisions & Triage Log (`payflow-insecure-api`)

**Author(s):** *Alexis FOURNIER / Louis BERTIN*  
**Target Length:** 1 page maximum — concise, factual, and technical.

---

## 1. Secret Management — Gitleaks, TruffleHog & Revocation
* **Secrets purged via `git-filter-repo`:** scan initial = 5 leaks Gitleaks, 2 unverified TruffleHog (Postgres, Anthropic). `.env` (commit `2a17b1d` : AWS, Stripe `sk_test_...`, Anthropic `sk-ant-api03-...`, `DATABASE_URL` Postgres) supprimé de tout l'historique (`--invert-paths --path .env`). `JWT_SIGNING_KEY` et `STRIPE_WEBHOOK_SECRET` de `app/config.py` remplacés par `REDACTED` dans tous les commits (`--replace-text`), puis externalisés via `os.getenv`. Un `git rm` ne retire le fichier que du dernier commit : le blob reste lisible dans les commits précédents. Résultat : Gitleaks `no leaks found`, TruffleHog `verified_secrets: 0, unverified_secrets: 0`.
* **TruffleHog active verification proof (temporary live secret + revocation):** secret temporaire sans privilège : `GitHub PAT classique sans aucun scope` créé le `2026-12-15 18:34:28`, testé avec `trufflehog git file://. --only-verified` → `verified_secrets: 1` (`Detector Type: Github | "verified_secrets": 1`). Révoqué le `2026-12-15 18:36:59`, nouveau scan → `verified_secrets: 0`. La révocation passe avant la réécriture d'historique : un secret poussé est déjà copié (clones, forks, caches, logs CI) ; seule la révocation le rend inutilisable. Dans le workflow, `extra_args` vaut `--only-verified` : l'action `trufflehog@main` passe déjà `--fail`, et le répéter provoque l'erreur `flag 'fail' cannot be repeated`.
* **`.gitleaks.toml` allowlist rationale:** règles par défaut conservées (`useDefault = true`). L'allowlist utilise `condition = "AND"` : chemin `tests/test_api.py` **et** valeur exacte `sk_test_51PayFlowUnitTestMockKey0{26}`. Toute autre clé, même dans ce fichier, et cette clé dans tout autre fichier restent détectées.

---

## 2. SAST — False Positive Requalification (`app/main.py`)
* **Endpoint & Semgrep Rule ID:** `GET /invoices/{invoice_id}/etag` — `python.lang.security.insecure-hash-algorithms-md5.insecure-hash-algorithm-md5` (ruleset `p/python`).
* **Source → Sink Analysis & Business Rationale:** source `invoice_id` → sanitizer : requête SQL paramétrée (`?`) → sink `hashlib.md5` appliqué à des données publiques (`invoice_id:amount:currency`). Le résultat est un ETag de cache HTTP, pas un mot de passe, une signature ni un contrôle d'intégrité : une collision MD5 provoque au pire un cache invalide, sans impact de sécurité. Le test contractuel `test_invoice_cache_etag_format` impose un MD5 hexadécimal de 32 caractères attendu par le CDN : passer en SHA-256 casserait le contrat. La directive `# nosemgrep: <rule-id>` est limitée à cette ligne et à cette seule règle. Les 3 vraies failles sont corrigées : injection SQL → requête paramétrée ; injection de commande → validation `^[A-Za-z0-9.-]{1,253}$` + `subprocess` en liste sans `shell=True` ; désérialisation YAML → `yaml.safe_load`. Le workflow analyse `app/` ; IaC et Docker sont couverts par Checkov et Trivy.

---

## 3. SCA — Direct vs. Transitive Dependencies & Reachability
* **Concrete example from this repository:** `urllib3` n'est pas utilisé par le code : c'est une dépendance transitive de `requests`, figée en `1.26.16` dans `requirements.txt` → 7 CVE HIGH (ex. `CVE-2023-43804`, fuite du header `Cookie` sur redirection cross-origin). `starlette` est transitive de `fastapi==0.109.0` (→ `0.35.1`, `CVE-2024-47874` DoS multipart) mais n'apparaît pas dans `requirements.txt` : `trivy fs` ne la voit pas. Correctif : `fastapi 0.168.1`, `starlette 1.10.0` et `urllib3 2.8.1` épinglés explicitement, `python-multipart 0.0.34`. Rescan : 0 HIGH/CRITICAL, aucun `.trivyignore` nécessaire, `pytest` vert. Export initial conservé dans `triage/trivy_initial_report.json`.
* **Reachability assessment methodology:** (1) tracer la chaîne de dépendances (`pipdeptree -r -p urllib3`) ; (2) chercher les imports et appels vers la fonction vulnérable (`grep -rn "requests\|urllib3" app/`) : aucun import dans `app/`, donc les CVE `urllib3` sont installées mais non atteignables à l'exécution ; (3) vérifier l'exposition du point d'entrée : `starlette` traite chaque requête, mais `CVE-2024-47874` ne se déclenche que via `request.form()`, appelé uniquement pour les paramètres `Form`/`UploadFile`. L'API n'accepte que du JSON, donc atteignabilité faible. Mise à jour faite quand même : c'est le framework exposé sur Internet, et le prochain endpoint `Form` rendrait la CVE atteignable.

---

## 4. Container Hardening — Before vs. After
| Metric | Initial `Dockerfile` (Vulnerable) | Hardened `Dockerfile` (Multi-Stage / Non-Root) |
| :--- | :---: | :---: |
| **Image Size (MB)** | 1801 | 147 |
| **Runtime User (`UID`)** | `root (0)` | `nonroot (65532)` |
| **Shell / `curl` / `nc` Present** | Yes | No (`exec: "sh": executable file not found in $PATH`) |
| **Trivy `HIGH` / `CRITICAL` CVEs** | 182 / 1 (corrigeables) | 0 / 0 |

Build multi-stage : `python:3.13-slim-trixie` installe les dépendances dans `/app/deps`, seule l'image finale `gcr.io/distroless/python3-debian13:nonroot` est livrée (pas de shell, pas de gestionnaire de paquets, pas d'outils). `gcr.io/distroless/python3-debian12:nonroot` a été testée : 49 CVE HIGH corrigeables dans Debian mais non reconstruites dans l'image (Debian 12 en LTS), ce qui bloquait `trivy-image.yml`. La variante `debian13` de la même famille distroless passe à 0. `.dockerignore` exclut `.git/`, `.github/`, `infra/`, `tests/`, `triage/`, `.env`.

---

## 5. Automated Risk Triage — Real Trivy Export vs. Enriched Mock Dataset
* **Raw Trivy output vs. P0–P4 Risk Matrix:** mock enrichi : 2 P0, 2 P1, 2 P2, 3 P3, 3 P4. Trivy réel : 12 CVE, toutes en P2 (score 6). Le scanner brut ne fournit que la sévérité et le CVSS : pas de contexte d'actif (valeur par défaut `INTERNET_FACING_CRITICAL`), pas de statut CISA KEV, pas de reachability. Avec une exploitabilité par défaut `NO_KNOWN_EXPLOIT`, le score est plafonné à 3×3×1 = 9 : aucune CVE ne dépasse P2 et aucune ne descend en P4. Exemple : `CVE-2024-24762` (`python-multipart`) est P2 dans Trivy mais P0 (3×3×3 = 27) dans le mock, car exploitée (KEV) sur un actif exposé. À l'inverse, `CVE-2024-3094` (CVSS 10.0) et `CVE-2023-35116` (CVSS 9.8) tombent en P4 : exploitabilité `UNREACHABLE` = 0, donc score nul quel que soit le CVSS. Le CVSS brut mesure la gravité théorique, pas le risque réel.

