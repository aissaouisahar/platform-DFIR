

from __future__ import annotations
import os
import re
import json
import shutil
import argparse
from datetime import datetime
from pathlib import Path
from typing import Any

import markdown
from jinja2 import Environment, FileSystemLoader

HERE = Path(__file__).resolve().parent
TEMPLATE_NAME = "report_template.html"
OUTPUT_DIR = HERE / "output"

GTK3_CANDIDATE_DIRS = (r"C:\GTK3-Runtime\bin",)
if hasattr(os, "add_dll_directory"):
    for _d in GTK3_CANDIDATE_DIRS:
        if os.path.isdir(_d):
            os.add_dll_directory(_d)

SECTION_KEYWORDS: dict[str, list[str]] = {
    "resume":          ["resume executif", "resume", "verdict global", "synthese"],
    "findings":        ["findings", "cluster", "clusters de findings"],
    "correlation":     ["correlation", "timeline", "chronologie"],
    "ioc":             ["ioc", "indicateur de compromission", "indicateurs de compromission"],
    "recommandations": ["recommandation", "action prioritaire", "actions prioritaires"],
    "annexes":         ["annexe", "angle mort", "limite"],
}

HEADING_RE = re.compile(r"^(#{1,3})\s*(?:\d+[.)]?\s*)?(.+?)\s*$", re.MULTILINE)


def _strip_accents(s: str) -> str:
    repl = str.maketrans("éèêëàâäîïôöùûüç", "eeeeaaaiioouuuc")
    return s.lower().translate(repl)


def parse_llm_sections(md_text: str) -> dict[str, str]:
    if not md_text or not md_text.strip():
        return {}

    matches = list(HEADING_RE.finditer(md_text))
    if not matches:
        return {"resume": markdown.markdown(md_text.strip(), extensions=["extra"])}

    blocks: list[tuple[str, str]] = []
    for idx, m in enumerate(matches):
        title = m.group(2)
        start = m.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(md_text)
        body = md_text[start:end].strip()
        blocks.append((title, body))

    sections: dict[str, str] = {}
    leftover: list[str] = []
    for title, body in blocks:
        if not body:
            continue
        norm_title = _strip_accents(title)
        matched_key = None
        for key, keywords in SECTION_KEYWORDS.items():
            if any(_strip_accents(kw) in norm_title for kw in keywords):
                matched_key = key
                break
        if matched_key and matched_key not in sections:
            sections[matched_key] = markdown.markdown(body, extensions=["extra"])
        elif matched_key:
            sections[matched_key] += markdown.markdown(body, extensions=["extra"])
        else:
            leftover.append(f"### {title}\n\n{body}")

    if leftover and "resume" not in sections:
        sections["resume"] = markdown.markdown("\n\n".join(leftover), extensions=["extra"])

    return sections


def load_json_or_none(path: Path) -> Any | None:
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return None


def load_case_findings(case_dir: Path) -> tuple[list[dict], dict]:
    """Meme logique de repli que verify_consistency.py / LLM.py:
    findings_raw.json (prefere) -> findings.json (filtre hits>0)."""
    raw = load_json_or_none(case_dir / "findings_raw.json")
    if isinstance(raw, dict):
        return raw.get("findings", []), raw.get("metadata", {})

    flat = load_json_or_none(case_dir / "findings.json")
    if isinstance(flat, list):
        hits = [r for r in flat if r.get("hits", 0) > 0]
        meta = {"total_rules_evaluated": len(flat)}
        return hits, meta

    return [], {}


def load_ioc_context(case_dir: Path) -> dict[str, Any]:
    iocs = load_json_or_none(case_dir / "iocs.json")
    if not isinstance(iocs, list):
        return {"iocs_total": 0, "iocs_by_score": {}, "iocs_risky": [], "iocs_not_checked": []}

    by_score: dict[str, int] = {}
    for i in iocs:
        by_score[i.get("score", "unknown")] = by_score.get(i.get("score", "unknown"), 0) + 1

    order = {"critical": 0, "high": 1, "suspicious": 2}
    risky = sorted(
        [i for i in iocs if i.get("score") in ("critical", "high", "suspicious")],
        key=lambda x: order.get(x.get("score"), 9),
    )
    not_checked = [i for i in iocs if i.get("score") in ("not_checked", "unknown")]

    return {
        "iocs_total": len(iocs),
        "iocs_by_score": by_score,
        "iocs_risky": risky,
        "iocs_not_checked": not_checked,
    }


def find_llm_markdown(case_dir: Path, explicit: str | None) -> tuple[str, str | None, Path | None]:
    if explicit:
        p = Path(explicit)
        text = p.read_text(encoding="utf-8") if p.exists() else ""
        return text, p.stem.replace("analysis_", "").replace("_", ":"), (p if p.exists() else None)

    llm_dir = case_dir / "llm"
    if not llm_dir.is_dir():
        return "", None, None
    candidates = sorted(llm_dir.glob("analysis_*.md"))
    if not candidates:
        return "", None, None
    p = candidates[0]
    text = p.read_text(encoding="utf-8")
    body = text.split("---\n\n", 1)[-1] if "---\n\n" in text else text
    model_name = p.stem.replace("analysis_", "", 1).replace("_", ":", 1)
    return body, model_name, p


def _conf_css_class(confidence: str) -> str:
    norm = _strip_accents(confidence or "").upper().replace(" ", "_")
    return f"conf-{norm}"


_SEV_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "": 4}


def build_factual_summary(findings: list[dict],
                          correlation: dict[str, Any] | None,
                          iocs_risky: list[dict]) -> str:
    if not findings:
        return ""

    top = min(findings, key=lambda f: (_SEV_ORDER.get(f.get("severity", ""), 9),
                                       -(f.get("hits", 0) or 0)))
    top_pid = None
    ev = top.get("evidence", {})
    if isinstance(ev, dict):
        for row in ev.get("sample_rows", []):
            if isinstance(row, dict) and row.get("ProcessId"):
                top_pid = row["ProcessId"]
                break

    sev_counts: dict[str, int] = {}
    for f in findings:
        sev_counts[f.get("severity", "?")] = sev_counts.get(f.get("severity", "?"), 0) + 1
    sev_line = ", ".join(f"{c} {s}" for s, c in sorted(
        sev_counts.items(), key=lambda x: _SEV_ORDER.get(x[0], 9)))

    parts = [
        f"<p><strong>Finding le plus grave détecté : {top.get('name')}</strong> "
        f"(sévérité {top.get('severity')}, technique MITRE {top.get('mitre') or 'N/A'})"
        + (f", exécuté par le processus PID {top_pid}" if top_pid else "")
        + ".</p>"
    ]

    if correlation:
        kc = correlation.get("killchain_attacks") or []
        top_kc = next((k for k in kc if k.get("parent_pid") == top_pid), kc[0] if kc else None)
        if top_kc:
            phases = " -> ".join(top_kc.get("phases_covered", []))
            same_process = " (le meme processus est identifie comme le plus a risque ci-dessous)" \
                if top_kc.get("parent_pid") == top_pid else ""
            parts.append(
                f"<p>Corrélation déterministe : le processus parent PID {top_kc.get('parent_pid')} "
                f"couvre {top_kc.get('phase_count')} phase(s) de la kill chain ({phases}), "
                f"confiance {top_kc.get('confidence')}{same_process}.</p>"
            )
        scores = correlation.get("process_risk_scores") or []
        if scores:
            s = scores[0]
            parts.append(
                f"<p>Processus le plus à risque (score déterministe) : PID {s.get('pid')} "
                f"({s.get('name')}), score {s.get('score')}, impliqué dans {s.get('finding_count')} "
                f"finding(s) ({s.get('severities')}).</p>"
            )

    parts.append(
        f"<p>Sur {len(findings)} finding(s) avec détection ({sev_line})"
        + (f", {len(iocs_risky)} IOC à risque confirmé(s) par VirusTotal/hashlookup" if iocs_risky else "")
        + ".</p>"
    )

    return "\n".join(parts)


def render(case_dir: Path, llm_md_path: str | None = None) -> tuple[Path, Path | None]:
    findings, meta = load_case_findings(case_dir)
    correlation = load_json_or_none(case_dir / "correlations.json")
    if isinstance(correlation, dict):
        for k in correlation.get("killchain_attacks", []):
            k["conf_class"] = _conf_css_class(k.get("confidence", ""))
    ioc_ctx = load_ioc_context(case_dir)
    llm_text, llm_model, llm_source_path = find_llm_markdown(case_dir, llm_md_path)
    sections = parse_llm_sections(llm_text)

    hostname = case_dir.name.rsplit("_", 2)[0] if "_" in case_dir.name else case_dir.name

    factual_summary = build_factual_summary(findings, correlation, ioc_ctx.get("iocs_risky", []))

    context = {
        "case_id": case_dir.name,
        "hostname": hostname,
        "generated_at": datetime.now().strftime("%d/%m/%Y %H:%M:%S"),
        "llm_model": llm_model,
        "meta": meta,
        "sections": sections,
        "factual_summary": factual_summary,
        "findings": findings,
        "correlation": correlation,
        "blind_spots": (correlation or {}).get("blind_spots", []) or [],
        **ioc_ctx,
    }
    raw = load_json_or_none(case_dir / "findings_raw.json")
    if isinstance(raw, dict):
        context["blind_spots"] = raw.get("blind_spots", [])

    env = Environment(loader=FileSystemLoader(str(HERE)), autoescape=True)
    template = env.get_template(TEMPLATE_NAME)
    html_out = template.render(**context)

    out_dir = OUTPUT_DIR / case_dir.name
    out_dir.mkdir(parents=True, exist_ok=True)

    html_path = out_dir / "report.html"
    html_path.write_text(html_out, encoding="utf-8")

    if llm_source_path is not None:
        try:
            shutil.copy2(llm_source_path, out_dir / llm_source_path.name)
        except OSError as e:
            print(f"[!] Copie du .md LLM impossible : {e}")

    pdf_path = out_dir / "report.pdf"
    try:
        from weasyprint import HTML
        HTML(string=html_out, base_url=str(case_dir)).write_pdf(str(pdf_path))
    except ImportError:
        print("[!] weasyprint n'est pas installe -- report.pdf non genere "
              "(pip install weasyprint). report.html reste disponible.")
        pdf_path = None
    except OSError as e:
        print(f"[!] weasyprint installe mais le runtime GTK3 (Pango/GObject/Cairo) "
              f"est absent -- report.pdf non genere. report.html reste disponible.\n"
              f"    Detail : {e}\n"
              f"    Installer le runtime GTK3 pour Windows puis relancer :\n"
              f"    https://github.com/tschoonj/GTK-for-Windows-Runtime-Environment-Installer/releases")
        pdf_path = None

    return html_path, pdf_path


def main() -> int:
    ap = argparse.ArgumentParser(description="Brique 5 -- rendu du rapport final (HTML + PDF)")
    ap.add_argument("--case-dir", required=True, metavar="DIR",
                    help="Dossier de cas (findings[_raw].json, correlations.json, "
                         "iocs.json, llm/analysis_*.md)")
    ap.add_argument("--llm-md", metavar="PATH",
                    help="Chemin explicite vers le .md d'analyse LLM (sinon "
                         "auto-detecte dans <case_dir>/llm/)")
    args = ap.parse_args()

    case_dir = Path(args.case_dir)
    if not case_dir.is_dir():
        print(f"ERREUR : {case_dir} n'est pas un dossier")
        return 2

    html_path, pdf_path = render(case_dir, args.llm_md)
    print(f"[+] Rapport HTML : {html_path}")
    if pdf_path:
        print(f"[+] Rapport PDF  : {pdf_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
