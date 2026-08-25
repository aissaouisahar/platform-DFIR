"""
DFIR Detection Rules Runner

This module runs the rule catalog (rules.py) against the forensic CSV evidence
collected on a host. For each rule it loads the target CSV, applies the rule's
detection logic, and records the hits with their evidence, MITRE ATT&CK
technique and Cyber Kill Chain phase.

"""

from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path
from typing import Any
from collections import defaultdict, Counter
import pandas as pd
 
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
 
try:
    from rules import RULES
except Exception as e:
    print(f"ERROR: cannot import RULES from {HERE / 'rules.py'}: {e}", file=sys.stderr)
    sys.exit(2)
 
 
# ---------------------------------------------------------------------------
# Colors
# ---------------------------------------------------------------------------
class Color:
    RESET   = "\033[0m"
    BOLD    = "\033[1m"
    DIM     = "\033[2m"
    RED     = "\033[31m"
    GREEN   = "\033[32m"
    YELLOW  = "\033[33m"
    BLUE    = "\033[34m"
    MAGENTA = "\033[35m"
    CYAN    = "\033[36m"
 
 
def colorize(s: str, color: str) -> str:
    if not sys.stdout.isatty():
        return s
    return f"{color}{s}{Color.RESET}"
 
 
SEV_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "": 4}
SEV_COLOR = {
    "Critical": Color.MAGENTA,
    "High":     Color.RED,
    "Medium":   Color.YELLOW,
    "Low":      Color.BLUE,
}
 
 
# ---------------------------------------------------------------------------
# CSV loading
# ---------------------------------------------------------------------------
def load_csv(evidence_dir: Path, csv_name: str) -> pd.DataFrame | None:
    path = evidence_dir / csv_name
    if not path.exists():
        return None
    try:
        return pd.read_csv(path, dtype=str, keep_default_na=False, low_memory=False)
    except pd.errors.EmptyDataError:
        return pd.DataFrame()
    except Exception as e:
        print(colorize(f"  ! read error on {csv_name}: {e}", Color.RED))
        return None
 
 
EVIDENCE_COLUMNS_PRIORITY = [
    "CreationDate", "TimeCreated",
    "Name", "ProcessName", "Image",
    "CommandLine",
    "ExecutablePath", "Path",
    "ParentName", "ParentImage",
    "ParentProcessId", "ProcessId", "PID",
    "RemoteAddress", "RemotePort",
    "LocalPort", "LocalAddress",
    "ValueName", "ValueData", "RegistryKey",
    "SHA256",
    "Owner", "User",
]
 
 
def extract_evidence(matched_df: pd.DataFrame, max_samples: int | None = None) -> dict[str, Any]:
    if matched_df is None or len(matched_df) == 0:
        return {"sample_rows": [], "total_matches": 0}

    present_cols = [c for c in EVIDENCE_COLUMNS_PRIORITY if c in matched_df.columns]

    if not present_cols:
        present_cols = list(matched_df.columns[:4])

    sample = matched_df[present_cols] if max_samples is None else matched_df[present_cols].head(max_samples)
 
    sample_rows = []
    for _, row in sample.iterrows():
        clean_row = {}
        for col in present_cols:
            val = str(row[col])
            if len(val) > 300:
                val = val[:300] + "...[truncated]"
            clean_row[col] = val
        sample_rows.append(clean_row)
 
    evidence = {
        "sample_rows": sample_rows,
        "total_matches": len(matched_df),
        "columns_available": present_cols,
    }
 
    for time_col in ("CreationDate", "TimeCreated"):
        if time_col in matched_df.columns:
            times = matched_df[time_col].dropna()
            times = times[times.astype(str).str.strip() != ""]
            if len(times) > 0:
                evidence["earliest"] = str(times.min())
                evidence["latest"] = str(times.max())
            break
 
    return evidence
 
 
# ---------------------------------------------------------------------------
# Rule evaluation
# ---------------------------------------------------------------------------
def evaluate_rules(
    evidence_dir: Path,
    csv_filter: str | None = None,
    name_filter: str | None = None,
    max_evidence_rows: int | None = None,
) -> list[dict[str, Any]]:
 
    results: list[dict[str, Any]] = []
    csv_cache: dict[str, pd.DataFrame | None] = {}
 
    for rule in RULES:
        csv_name = rule.get("file")
        if not csv_name:
            continue
        if csv_filter and csv_filter.lower() not in csv_name.lower():
            continue
        if name_filter and name_filter.lower() not in rule.get("name", "").lower():
            continue
 
        if csv_name not in csv_cache:
            csv_cache[csv_name] = load_csv(evidence_dir, csv_name)
        df = csv_cache[csv_name]
 
        result: dict[str, Any] = {
            "name":     rule.get("name", "<unnamed>"),
            "file":     csv_name,
            "csv_found": df is not None,
            "csv_rows": 0 if df is None else len(df),
            "hits":     0,
            "severity": rule.get("severity", ""),
            "mitre":    rule.get("mitre", ""),
            "killchain": rule.get("killchain", ""),
            "sigma_source": rule.get("sigma_source", ""),
            "error":    None,
            "matched_rows": None,
        }
 
        if df is None:
            result["error"] = "CSV not found"
        elif len(df) == 0:
            result["error"] = "CSV empty"
        else:
            try:
                matched = rule["logic"](df)
                result["hits"] = len(matched)
                result["matched_rows"] = matched
                result["evidence_sample"] = extract_evidence(matched, max_evidence_rows)
            except Exception as e:
                result["error"] = f"{type(e).__name__}: {e}"
 
        results.append(result)
 
    return results
 
 
# ---------------------------------------------------------------------------
# Terminal report
# ---------------------------------------------------------------------------
def print_terminal_report(results: list[dict[str, Any]], only_hits: bool) -> None:
    if not results:
        print(colorize("No rules matched the filter.", Color.YELLOW))
        return
 
    total = len(results)
    hits  = sum(1 for r in results if r["hits"] > 0)
    errs  = sum(1 for r in results if r["error"])
    print()
    print(colorize("=" * 72, Color.CYAN))
    print(colorize(f" RESULTS  —  {hits} hit  /  {total} evaluated  /  {errs} error/skipped",
                   Color.BOLD + Color.CYAN))
    print(colorize("=" * 72, Color.CYAN))
 
    by_csv: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in results:
        by_csv[r["file"]].append(r)
 
    for csv_name in sorted(by_csv.keys()):
        rows = by_csv[csv_name]
        rows.sort(key=lambda x: (-x["hits"], SEV_ORDER.get(x["severity"], 9), x["name"]))
        csv_hits = sum(1 for r in rows if r["hits"] > 0)
        header = f"\n [{csv_name}]  {csv_hits} hit  /  {len(rows)} rules"
        if rows[0]["csv_found"]:
            header += f"  ({rows[0]['csv_rows']} rows in CSV)"
        else:
            header += "  (CSV missing)"
        print(colorize(header, Color.BOLD))
        for r in rows:
            if only_hits and r["hits"] == 0:
                continue
            if r["error"]:
                marker = colorize("  ---", Color.DIM)
                line = f"{marker}  {r['severity']:<9}  {r['mitre']:<24}  {r['name']}  [{r['error']}]"
                print(colorize(line, Color.DIM))
                continue
            if r["hits"] > 0:
                sev_color = SEV_COLOR.get(r["severity"], "")
                marker = colorize(f"  ✓ {r['hits']:>3}", Color.GREEN)
                sev = colorize(f"{r['severity']:<9}", sev_color) if sev_color else f"{r['severity']:<9}"
                print(f"{marker}  {sev}  {r['mitre']:<24}  {r['name']}")
            else:
                marker = colorize("  · ---", Color.DIM)
                print(colorize(f"{marker}  {r['severity']:<9}  {r['mitre']:<24}  {r['name']}",
                               Color.DIM))
    print()
 
 
# ---------------------------------------------------------------------------
# Markdown export
# ---------------------------------------------------------------------------
def export_markdown(results: list[dict[str, Any]], out_path: Path) -> None:
    by_csv: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in results:
        by_csv[r["file"]].append(r)
 
    lines = []
    lines.append("# DFIR rules — validation report")
    lines.append("")
    total = len(results)
    hits  = sum(1 for r in results if r["hits"] > 0)
    lines.append(f"- **Rules evaluated**: {total}")
    lines.append(f"- **Rules with hits**: {hits}")
    lines.append("")
    for csv_name in sorted(by_csv.keys()):
        rows = by_csv[csv_name]
        rows.sort(key=lambda x: (-x["hits"], SEV_ORDER.get(x["severity"], 9), x["name"]))
        csv_hits = sum(1 for r in rows if r["hits"] > 0)
        lines.append(f"## {csv_name} — {csv_hits}/{len(rows)} rules hit")
        lines.append("")
        lines.append("| Hits | Severity | MITRE | Rule |")
        lines.append("| --- | --- | --- | --- |")
 
        for r in rows:
            hits_cell = str(r["hits"]) if r["hits"] > 0 else ("—" if r["error"] else "0")
            lines.append(f"| {hits_cell} | {r['severity']} | {r['mitre']} | {r['name']} |")
        lines.append("")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(lines), encoding="utf-8")
 
 
def export_json(results: list[dict[str, Any]], out_path: Path) -> None:
    dumpable = []
    for r in results:
        d = {k: v for k, v in r.items() if k != "matched_rows"}
        dumpable.append(d)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(dumpable, ensure_ascii=False, indent=2), encoding="utf-8")
 
 
# ---------------------------------------------------------------------------
# Findings JSON export (raw + aggregated)
# ---------------------------------------------------------------------------
def export_findings_json(
    results: list[dict[str, Any]],
    evidence_dir: Path,
    out_path: Path,
    aggregate: bool = False,
) -> None:
 
    hits = [r for r in results if r["hits"] > 0]
 
    severity_counts = Counter(r["severity"] for r in hits)
    all_mitre = []
    for r in hits:
        for tid in str(r["mitre"]).replace(" ", "").split(","):
            if tid:
                all_mitre.append(tid)
    mitre_counts = Counter(all_mitre)
 
    blind_spots = []
    seen_csvs = set()
    for r in results:
        if r["error"] in ("CSV empty", "CSV not found") and r["file"] not in seen_csvs:
            blind_spots.append({
                "csv": r["file"],
                "reason": r["error"],
                "rules_blocked": sum(1 for x in results if x["file"] == r["file"]),
            })
            seen_csvs.add(r["file"])
 
    raw_findings = []
    for r in hits:
        raw_findings.append({
            "name":       r["name"],
            "severity":   r["severity"],
            "mitre":      r["mitre"],
            "killchain":  r.get("killchain", ""),
            "sigma_source": r.get("sigma_source", ""),
            "hits":       r["hits"],
            "source_csv": r["file"],
            "evidence":   r.get("evidence_sample", {"sample_rows": []}),
        })
 
    if aggregate:
        findings_out = aggregate_findings_for_llm(raw_findings)
        aggregation_note = "aggregated_by_killchain"
    else:
        raw_findings.sort(key=lambda x: (SEV_ORDER.get(x["severity"], 9), -x["hits"]))
        findings_out = raw_findings
        aggregation_note = "raw_per_rule"
 
    output = {
        "metadata": {
            "evidence_directory": str(evidence_dir),
            "total_rules_evaluated": len(results),
            "rules_with_hits": len(hits),
            "aggregation_mode": aggregation_note,
            "clusters_produced": len(findings_out) if aggregate else None,
            "severity_breakdown": dict(severity_counts),
            "top_mitre_techniques": dict(mitre_counts.most_common(10)),
        },
        "blind_spots": blind_spots,
        "findings": findings_out,
    }
 
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps(output, ensure_ascii=False, indent=2), encoding="utf-8"
    )
 
 
def aggregate_findings_for_llm(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
 
    groups: dict[str, list[dict]] = defaultdict(list)
    for f in findings:
        raw_key = f.get("killchain", "") or ""
        key = raw_key.strip()
        if not key or key.lower() in ("unknown", "n/a", ""):
            key = "Non classé"
        if key.lower() == "exploitation":
            key = "Execution"
        groups[key].append(f)
 
    clustered: list[dict[str, Any]] = []
    for killchain, group in groups.items():
        mitre_ids: set[str] = set()
        for f in group:
            for tid in str(f.get("mitre", "")).replace(" ", "").split(","):
                if tid:
                    mitre_ids.add(tid)
 
        merged_rows: list[dict] = []
        rows_per_rule = max(1, 5 // len(group)) if group else 1
        for f in group:
            ev = f.get("evidence_sample", {}) or f.get("evidence", {})
            for row in ev.get("sample_rows", [])[:rows_per_rule]:
                if len(merged_rows) < 5:
                    merged_rows.append(row)
 
        top_sev = min(
            (f["severity"] for f in group),
            key=lambda s: SEV_ORDER.get(s, 9),
        )
 
        all_earliest = []
        all_latest = []
        for f in group:
            ev = f.get("evidence_sample", {}) or f.get("evidence", {})
            if ev.get("earliest"):
                all_earliest.append(ev["earliest"])
            if ev.get("latest"):
                all_latest.append(ev["latest"])
 
        cluster = {
            "name": f"Cluster {killchain}",
            "severity": top_sev,
            "mitre": ", ".join(sorted(mitre_ids)) if mitre_ids else "N/A",
            "killchain": killchain,
            "hits": sum(f.get("hits", 0) for f in group),
            "finding_count": len(group),
            "member_rules": [f.get("name", "?") for f in group],
            "evidence": {
                "sample_rows": merged_rows,
                "total_matches": sum(f.get("hits", 0) for f in group),
            },
        }
        if all_earliest:
            cluster["evidence"]["earliest"] = min(all_earliest)
        if all_latest:
            cluster["evidence"]["latest"] = max(all_latest)
 
        clustered.append(cluster)
 
    clustered.sort(key=lambda x: (SEV_ORDER.get(x["severity"], 9), -x["hits"]))
    return clustered
 
 
# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main() -> int:
    p = argparse.ArgumentParser(description="DFIR rule validation runner")
    p.add_argument("evidence_dir",
                   help="Path to the DFIR_Triage_<timestamp> folder")
    p.add_argument("--filter",
                   help="Only rules whose name contains this substring")
    p.add_argument("--csv",
                   help="Only rules bound to this CSV filename")
    p.add_argument("--only-hits", action="store_true",
                   help="Print only rules that produced findings")
    p.add_argument("--max-evidence-rows", type=int, default=None,
                   help="Max sample rows kept per rule in evidence_sample. "
                        "Default: unlimited (all matched rows) — needed for "
                        "correlation.py / LLM causality (PID/ParentProcessId).")
 
    p.add_argument("--output-dir", metavar="DIR", default=None,
                   help="Directory to write ALL outputs (findings, markdown, "
                        "LLM analyses). Defaults to 'output/<evidence_dir_name>/' "
                        "so each batch has its own isolated results.")
 
    p.add_argument("--markdown", metavar="OUT_MD",
                   help="Explicit markdown output path (overrides --output-dir)")
    p.add_argument("--json", metavar="OUT_JSON",
                   help="Explicit json output path (overrides --output-dir)")
 
    p.add_argument("--export", choices=["raw", "aggregated", "both", "none"],
                   default="both",
                   help="Which findings JSON to produce. Default: both.")
 
    p.add_argument("--aggregate", action="store_true",
                   help="Cluster findings by kill chain before LLM analysis "
                        "(feeds aggregated JSON to the LLM)")
 
    p.add_argument("--llm-compare", metavar="OUT_DIR", default=None,
                   help="Directory for LLM analyses. If omitted but "
                        "--output-dir is set, uses <output-dir>/llm/")
 
    p.add_argument("--llm-mode", choices=["off", "raw", "aggregated"],
                   default="off",
                   help="Feed which JSON to the LLM. 'off' = skip LLM entirely.")
 
    args = p.parse_args()
 
    evidence = Path(args.evidence_dir)
    if not evidence.is_dir():
        print(colorize(f"ERROR: {evidence} is not a directory", Color.RED),
              file=sys.stderr)
        return 2
 
    if args.output_dir:
        output_dir = Path(args.output_dir)
    else:
        parent_name = evidence.parent.name or evidence.name
        output_dir = HERE / "output" / parent_name
 
    output_dir.mkdir(parents=True, exist_ok=True)
 
    print(colorize(f"Evaluating {len(RULES)} rules against evidence in: {evidence}",
                   Color.CYAN))
    print(colorize(f"Output directory: {output_dir}", Color.CYAN))
    if args.csv:    print(colorize(f"  Filter (CSV):  {args.csv}", Color.DIM))
    if args.filter: print(colorize(f"  Filter (name): {args.filter}", Color.DIM))
 
    results = evaluate_rules(evidence, csv_filter=args.csv,
                             name_filter=args.filter,
                             max_evidence_rows=args.max_evidence_rows)
    print_terminal_report(results, only_hits=args.only_hits)
 
    md_path = Path(args.markdown) if args.markdown else output_dir / "report.md"
    export_markdown(results, md_path)
    print(colorize(f"Markdown report written: {md_path}", Color.GREEN))
 
    if args.json:
        json_path = Path(args.json)
    else:
        json_path = output_dir / "results.json"
    export_json(results, json_path)
    print(colorize(f"JSON report written: {json_path}", Color.GREEN))
 
    raw_json_path = output_dir / "findings_raw.json"
    agg_json_path = output_dir / "findings_aggregated.json"
 
    if args.export in ("raw", "both"):
        export_findings_json(results, evidence, raw_json_path, aggregate=False)
        print(colorize(f"Raw findings written: {raw_json_path}", Color.GREEN))
 
    if args.export in ("aggregated", "both"):
        export_findings_json(results, evidence, agg_json_path, aggregate=True)
        print(colorize(f"Aggregated findings written: {agg_json_path}", Color.GREEN))
 
    if args.llm_mode != "off" or args.llm_compare:
        llm_out_dir = (Path(args.llm_compare)
                       if args.llm_compare
                       else output_dir / "llm")
        llm_out_dir.mkdir(parents=True, exist_ok=True)
 
        if args.llm_mode == "aggregated" or (args.llm_mode == "off" and args.aggregate):
            findings_json_path = agg_json_path
            mode = "AGGREGATED"
        else:
            findings_json_path = raw_json_path
            mode = "RAW"
 
        if not findings_json_path.exists():
            print(colorize(
                f"[!] Cannot run LLM: {findings_json_path} was not produced "
                f"(check --export flag)", Color.YELLOW))
        else:
            try:
                from LLM import analyze_findings_file
            except ImportError as e:
                print(colorize(f"ERROR: cannot import LLM module: {e}",
                               Color.RED), file=sys.stderr)
            else:
                findings_with_hits = [r for r in results if r["hits"] > 0]
                if not findings_with_hits:
                    print(colorize("[i] No hits found, skipping LLM analysis",
                                   Color.YELLOW))
                else:
                    print(colorize(
                        f"\n[+] Sending {mode} findings to LLMs "
                        f"(Qwen 2.5 7B vs Llama 3.1 8B)...", Color.CYAN))
 
                    llm_results = analyze_findings_file(findings_json_path)
 
                    for model, res in llm_results.items():
                        safe_name = model.replace(":", "_").replace("/", "_")
                        path = llm_out_dir / f"analysis_{safe_name}.md"
                        content = (
                            f"# LLM Analysis — {model}\n\n"
                            f"- Mode: {mode}\n"
                            f"- Elapsed: {res['elapsed_seconds']}s\n"
                            f"- Status: {res['status']}\n\n"
                            f"---\n\n{res['analysis']}\n"
                        )
                        path.write_text(content, encoding="utf-8")
                        print(colorize(f"    -> {path}", Color.GREEN))
 
    hits = sum(1 for r in results if r["hits"] > 0)
    return 0 if hits > 0 else 1
 
 
if __name__ == "__main__":
    sys.exit(main())