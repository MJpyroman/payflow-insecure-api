#!/usr/bin/env python3
"""
PayFlow DevSecOps — Automated SCA Risk Triage Engine (P0 to P4)
Comparison: Enriched Mock Dataset vs. Real Trivy SCA Output

Objectives (Track 6):
1. Load the 12 enriched mock vulnerabilities from `triage/vuln_export.json`.
2. Parse your real Trivy SCA output (`triage/trivy_initial_report.json` generated via
   `trivy fs --format json --output triage/trivy_initial_report.json .`,
   or the SARIF file `triage/trivy_initial_report.sarif`).
3. Compute the risk score for every finding from both sources:
   Score = Asset_Context (1..3) * CVSS_Severity (1..3) * Real_Exploitability (0..3)
4. Classify each finding from P0 to P4 with its target SLA:
   - P0 (Score >= 18)  -> SLA < 24 Hours
   - P1 (Score 12..17) -> SLA 7 Days
   - P2 (Score 6..11)  -> SLA 30 Days
   - P3 (Score 2..5)   -> SLA 90 Days
   - P4 (Score 0..1)   -> Closed (False Positive / Unreachable)
5. Generate the comparative Markdown report `triage/report_p0_p4.md` containing:
   - Priority distribution comparison (Enriched Mock vs. Real Trivy SCA);
   - Ranked table for the Mock dataset (`vuln_export.json`);
   - Ranked table for your real Trivy SCA export.
"""

import json
from pathlib import Path
from typing import Any, Dict, List

ASSET_CONTEXT_SCORES = {
    "INTERNET_FACING_CRITICAL": 3,
    "INTERNAL_SENSITIVE": 2,
    "INTERNAL_BATCH": 1,
}

SEVERITY_SCORES = {
    "CRITICAL": 3,
    "HIGH": 2,
    "MEDIUM": 1,
    "LOW": 1,
}

EXPLOITABILITY_SCORES = {
    "CISA_KEV_EXPLOITED": 3,
    "PUBLIC_POC": 2,
    "NO_KNOWN_EXPLOIT": 1,
    "UNREACHABLE": 0,
}

BASE_DIR = Path(__file__).parent
MOCK_INPUT_FILE = BASE_DIR / "vuln_export.json"
TRIVY_JSON_FILE = BASE_DIR / "trivy_initial_report.json"
TRIVY_SARIF_FILE = BASE_DIR / "trivy_initial_report.sarif"
OUTPUT_REPORT = BASE_DIR / "report_p0_p4.md"


def load_mock_vulnerabilities(path: Path) -> List[Dict[str, Any]]:
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def parse_trivy_report(
    trivy_json_path: Path,
    trivy_sarif_path: Path,
    default_asset: str = "payflow-insecure-api",
    default_context: str = "INTERNET_FACING_CRITICAL",
) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []

    if trivy_json_path.exists():
        with trivy_json_path.open("r", encoding="utf-8") as f:
            report = json.load(f)
        for result in report.get("Results", []):
            for vuln in result.get("Vulnerabilities") or []:
                cvss = vuln.get("CVSS", {})
                source = cvss.get("nvd") or cvss.get("ghsa") or next(iter(cvss.values()), {})
                findings.append(
                    {
                        "cve_id": vuln["VulnerabilityID"],
                        "package": vuln["PkgName"],
                        "installed_version": vuln["InstalledVersion"],
                        "asset_name": default_asset,
                        "asset_context": default_context,
                        "severity": vuln.get("Severity", "UNKNOWN"),
                        "cvss_score": source.get("V3Score", 0.0),
                        "exploitability": "NO_KNOWN_EXPLOIT",
                        "notes": f"Fixed in {vuln.get('FixedVersion', 'n/a')}",
                    }
                )
        return findings

    if trivy_sarif_path.exists():
        with trivy_sarif_path.open("r", encoding="utf-8") as f:
            report = json.load(f)
        for run in report.get("runs", []):
            rules = {rule["id"]: rule for rule in run.get("tool", {}).get("driver", {}).get("rules", [])}
            for result in run.get("results", []):
                rule = rules.get(result["ruleId"], {})
                properties = rule.get("properties", {})
                tags = properties.get("tags", [])
                severity = next((t for t in tags if t in SEVERITY_SCORES), "UNKNOWN")
                text = result.get("message", {}).get("text", "")
                fields = dict(
                    line.split(": ", 1) for line in text.split("\n") if ": " in line
                )
                findings.append(
                    {
                        "cve_id": result["ruleId"],
                        "package": fields.get("Package", "n/a"),
                        "installed_version": fields.get("Installed Version", "n/a"),
                        "asset_name": default_asset,
                        "asset_context": default_context,
                        "severity": severity,
                        "cvss_score": float(properties.get("security-severity", 0.0)),
                        "exploitability": "NO_KNOWN_EXPLOIT",
                        "notes": f"Fixed in {fields.get('Fixed Version', 'n/a')}",
                    }
                )
        return findings

    raise FileNotFoundError(f"No Trivy report found: {trivy_json_path} or {trivy_sarif_path}")


def evaluate_vulnerability(vuln: Dict[str, Any]) -> Dict[str, Any]:
    ctx_score = ASSET_CONTEXT_SCORES.get(vuln.get("asset_context"), 1)
    sev_score = SEVERITY_SCORES.get(vuln.get("severity"), 1)
    exp_score = EXPLOITABILITY_SCORES.get(vuln.get("exploitability"), 1)
    total_score = ctx_score * sev_score * exp_score

    if total_score >= 18:
        priority, sla, action = "P0", "< 24h", "Hotfix immédiat et mise à jour en urgence"
    elif total_score >= 12:
        priority, sla, action = "P1", "7j", "Correctif dans le sprint en cours"
    elif total_score >= 6:
        priority, sla, action = "P2", "30j", "Correctif planifié au backlog"
    elif total_score >= 2:
        priority, sla, action = "P3", "90j", "Correctif lors de la maintenance"
    else:
        priority, sla, action = "P4", "Clôturé / Unreachable", "Clôture documentée (faux positif ou non atteignable)"

    return {
        **vuln,
        "ctx_score": ctx_score,
        "sev_score": sev_score,
        "exp_score": exp_score,
        "score": total_score,
        "priority": priority,
        "sla": sla,
        "action": action,
    }


def _ranking_table(results: List[Dict[str, Any]]) -> List[str]:
    rows = [
        "| Rang | CVE | Package | Version | Asset | Contexte | Sévérité | CVSS | Exploitabilité | Score | Priorité | SLA |",
        "| ---: | :--- | :--- | :--- | :--- | :--- | :--- | ---: | :--- | ---: | :---: | :--- |",
    ]
    for rank, r in enumerate(results, start=1):
        rows.append(
            f"| {rank} | {r['cve_id']} | {r['package']} | {r['installed_version']} | {r['asset_name']} "
            f"| {r['asset_context']} | {r['severity']} | {r.get('cvss_score', 0)} | {r['exploitability']} "
            f"| {r['ctx_score']}×{r['sev_score']}×{r['exp_score']} = **{r['score']}** | **{r['priority']}** | {r['sla']} |"
        )
    return rows


def generate_markdown_report(
    mock_results: List[Dict[str, Any]],
    trivy_results: List[Dict[str, Any]],
    output_path: Path,
) -> None:
    priorities = ["P0", "P1", "P2", "P3", "P4"]
    slas = {"P0": "< 24h", "P1": "7j", "P2": "30j", "P3": "90j", "P4": "Clôturé / Unreachable"}
    mock_counts = {p: sum(1 for r in mock_results if r["priority"] == p) for p in priorities}
    trivy_counts = {p: sum(1 for r in trivy_results if r["priority"] == p) for p in priorities}

    lines = [
        "# Rapport de priorisation P0 à P4 — payflow-insecure-api",
        "",
        "Score = Contexte Actif (1 à 3) × Sévérité CVSS (1 à 3) × Exploitabilité Réelle (0 à 3)",
        "",
        "## 1. Synthèse comparative",
        "",
        "| Priorité | SLA | Mock enrichi (`vuln_export.json`) | Trivy réel (`trivy_initial_report.json`) |",
        "| :---: | :--- | ---: | ---: |",
    ]
    for p in priorities:
        lines.append(f"| {p} | {slas[p]} | {mock_counts[p]} | {trivy_counts[p]} |")
    lines.append(f"| **Total** | | **{len(mock_results)}** | **{len(trivy_results)}** |")

    lines += [
        "",
        "## 2. Métadonnées absentes d'un scanner brut",
        "",
        "| Métadonnée | Mock enrichi | Trivy brut | Conséquence |",
        "| :--- | :--- | :--- | :--- |",
        "| Contexte d'actif | Renseigné par asset (INTERNET_FACING_CRITICAL, INTERNAL_SENSITIVE, INTERNAL_BATCH) "
        "| Absent : valeur par défaut INTERNET_FACING_CRITICAL | Toutes les CVE sont traitées comme exposées sur Internet |",
        "| CISA KEV | Renseigné (CISA_KEV_EXPLOITED) | Absent | Score plafonné à 3×3×1 = 9 : aucune CVE ne dépasse P2 |",
        "| Reachability | Renseigné (UNREACHABLE) | Absent | Aucune CVE ne descend en P4, même non atteignable |",
        "| Exploit public (PoC) | Renseigné (PUBLIC_POC) | Absent : NO_KNOWN_EXPLOIT par défaut | Exploitabilité sous-estimée |",
        "| CVSS / Sévérité | Renseigné | Renseigné | Seule donnée commune : le CVSS brut ne suffit pas à prioriser |",
        "",
        "## 3. Classement détaillé — Mock enrichi (`vuln_export.json`)",
        "",
    ]
    lines += _ranking_table(mock_results)
    lines += [
        "",
        "## 4. Classement détaillé — Trivy SCA réel (`payflow-insecure-api`)",
        "",
    ]
    lines += _ranking_table(trivy_results)
    lines.append("")

    output_path.write_text("\n".join(lines), encoding="utf-8")


def main() -> None:
    mock_raw = load_mock_vulnerabilities(MOCK_INPUT_FILE)
    mock_results = [evaluate_vulnerability(v) for v in mock_raw]
    mock_results.sort(key=lambda r: (r["score"], r.get("cvss_score", 0)), reverse=True)

    trivy_raw = parse_trivy_report(TRIVY_JSON_FILE, TRIVY_SARIF_FILE)
    trivy_results = [evaluate_vulnerability(v) for v in trivy_raw]
    trivy_results.sort(key=lambda r: (r["score"], r.get("cvss_score", 0)), reverse=True)

    print(f"\n[Mock]  {len(mock_results)} vulnerabilities triaged.")
    print(f"[Trivy] {len(trivy_results)} real SCA vulnerabilities triaged.")

    generate_markdown_report(mock_results, trivy_results, OUTPUT_REPORT)
    print(f"\nComparative report generated successfully: {OUTPUT_REPORT}")


if __name__ == "__main__":
    main()
