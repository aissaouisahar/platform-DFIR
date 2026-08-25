

from __future__ import annotations
import sys
import json
from pathlib import Path
from typing import Any

PID_KEYS = ("ProcessId", "PID", "pid", "parent_pid", "ParentProcessId")


def load_json(path: Path) -> tuple[Any, str | None]:
    if not path.exists():
        return None, f"MANQUANT : {path.name}"
    try:
        return json.loads(path.read_text(encoding="utf-8")), None
    except json.JSONDecodeError as e:
        return None, f"JSON INVALIDE dans {path.name} : {e}"


def collect_pids(obj: Any) -> set[str]:
    pids: set[str] = set()

    def _walk(o: Any) -> None:
        if isinstance(o, dict):
            for k, v in o.items():
                if k in PID_KEYS and v not in (None, ""):
                    pids.add(str(v))
                _walk(v)
        elif isinstance(o, list):
            for item in o:
                _walk(item)

    _walk(obj)
    return pids


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: python verify_consistency.py <case_dir>")
        return 2

    case_dir = Path(sys.argv[1])
    if not case_dir.is_dir():
        print(f"ERREUR : {case_dir} n'est pas un dossier")
        return 2

    print("=" * 70)
    print(f" CONTROLE DE COHERENCE - {case_dir.name}")
    print("=" * 70)

    errors: list[str] = []
    warnings: list[str] = []

    # -------------------------------------------------------------------
    # 1. Chargement
    # -------------------------------------------------------------------
    findings_raw, err = load_json(case_dir / "findings_raw.json")
    if err:
        warnings.append(f"findings_raw.json indisponible ({err}) -> repli sur findings.json")
        findings_flat, err2 = load_json(case_dir / "findings.json")
        if err2:
            errors.append(err2)
        findings_list = [r for r in (findings_flat or []) if r.get("hits", 0) > 0] \
            if isinstance(findings_flat, list) else []
        findings_source = "findings.json (format audit, filtre sur hits>0)"
    else:
        findings_list = findings_raw.get("findings", []) if isinstance(findings_raw, dict) else []
        findings_source = "findings_raw.json"

    correlations, err = load_json(case_dir / "correlations.json")
    if err:
        errors.append(err)

    iocs, err = load_json(case_dir / "iocs.json")
    if err:
        errors.append(err)
    if iocs is not None and not isinstance(iocs, list):
        errors.append("iocs.json : structure inattendue (liste attendue)")
        iocs = []

    # -------------------------------------------------------------------
    # 2. Resumes
    # -------------------------------------------------------------------
    print(f"\n[Brique 3] Source utilisee : {findings_source}")
    print(f"  Findings avec hits : {len(findings_list)}")
    if isinstance(findings_raw, dict):
        meta = findings_raw.get("metadata", {})
        print(f"  Regles evaluees (total) : {meta.get('total_rules_evaluated', '?')}")
        print(f"  Repartition severite    : {meta.get('severity_breakdown', {})}")

    print("\n[Correlation] correlations.json")
    if correlations:
        csum = correlations.get("correlation_summary", {})
        print(f"  Findings correles       : {csum.get('total_findings', '?')}")
        print(f"  Noeuds processus        : {csum.get('process_tree_nodes', '?')}")
        print(f"  Chaines kill-chain      : {csum.get('killchain_attacks', '?')}")
        print(f"  Rafales detectees       : {csum.get('bursts_detected', '?')}")
        print(f"  Cibles reseau externes  : {csum.get('external_targets_shared', '?')}")

    print("\n[Brique 4] iocs.json")
    if iocs is not None:
        by_type: dict[str, int] = {}
        by_score: dict[str, int] = {}
        for i in iocs:
            by_type[i.get("type", "?")] = by_type.get(i.get("type", "?"), 0) + 1
            by_score[i.get("score", "?")] = by_score.get(i.get("score", "?"), 0) + 1
        print(f"  Total IOC   : {len(iocs)}")
        print(f"  Par type    : {by_type}")
        print(f"  Par score   : {by_score}")

    # -------------------------------------------------------------------
    # 3. Controles de coherence croisee
    # -------------------------------------------------------------------
    print(f"\n{'-' * 70}\n CONTROLES DE COHERENCE\n{'-' * 70}")

    if correlations and findings_list is not None:
        expected = correlations.get("correlation_summary", {}).get("total_findings")
        actual = len(findings_list)
        if expected is not None and expected != actual:
            errors.append(
                f"correlations.json annonce total_findings={expected} mais "
                f"{findings_source} contient {actual} findings avec hits "
                f"(correlations.json a peut-etre ete genere sur un autre findings)"
            )
        else:
            print(f"  [OK] Nombre de findings coherent entre {findings_source} "
                 f"et correlations.json ({actual})")

    if correlations and findings_list:
        findings_pids = collect_pids(findings_list)
        corr_pids = collect_pids(correlations)
        corr_pids_numeric = {p for p in corr_pids if p.isdigit()}
        orphan_pids = corr_pids_numeric - findings_pids
        if orphan_pids:
            errors.append(
                f"{len(orphan_pids)} PID dans correlations.json absents de "
                f"{findings_source} (desynchronisation) : {sorted(orphan_pids)[:10]}"
            )
        else:
            print(f"  [OK] Tous les PID de correlations.json proviennent de "
                 f"{findings_source} ({len(corr_pids_numeric)} PID verifies)")

    if iocs and findings_list:
        risky_hashes = {i["value"].lower() for i in iocs
                        if i.get("type") == "hash" and i.get("score") in ("critical", "high")}
        findings_blob = json.dumps(findings_list).lower()
        missing = sorted(h for h in risky_hashes if h not in findings_blob)
        if missing:
            warnings.append(
                f"{len(missing)} hash(es) critical/high dans iocs.json introuvable(s) "
                f"dans {findings_source} : {[m[:16] + '...' for m in missing]}"
            )
        else:
            print(f"  [OK] Tous les hash critical/high de iocs.json sont traces "
                 f"dans {findings_source} ({len(risky_hashes)} verifies)")

    if iocs and findings_list:
        ioc_csvs: set[str] = set()
        for i in iocs:
            ioc_csvs.update(i.get("source_csvs", []))
        findings_csvs = {f.get("file") or f.get("source_csv") for f in findings_list}
        findings_csvs.discard(None)
        orphan_csvs = sorted(ioc_csvs - findings_csvs)
        if orphan_csvs:
            print(f"  [INFO] CSV lus par la Brique 4 sans regle a hit correspondante "
                 f"en Brique 3 (normal si ce CSV n'a pas de regle dediee) : {orphan_csvs}")

    # -------------------------------------------------------------------
    # 4. Verdict
    # -------------------------------------------------------------------
    print(f"\n{'=' * 70}")
    if errors:
        print(f" {len(errors)} INCOHERENCE(S) BLOQUANTE(S) :")
        for e in errors:
            print(f"  [X] {e}")
    if warnings:
        print(f" {len(warnings)} avertissement(s) :")
        for w in warnings:
            print(f"  [!] {w}")
    if not errors and not warnings:
        print(" Les 3 fichiers sont coherents et prets a etre combines pour le LLM.")
    elif not errors:
        print(" Aucune incoherence bloquante - avertissements a examiner mais non critiques.")
    print("=" * 70)

    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
