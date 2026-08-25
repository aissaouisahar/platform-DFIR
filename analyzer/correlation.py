"""
correlation.py — Corrélation DÉTERMINISTE des findings DFIR (version complète).
 
INSPIRATION
    Ré-implémentation en Python de la LOGIQUE de corrélation du projet
    r3nzsec/irflow-timeline.
    seuls les PRINCIPES de corrélation ont été adaptés au contexte de ce
    pipeline (CSV Windows, findings taggés MITRE).
 
    Les 5 principes d'IRFlow réimplémentés :
      1. Process Inspector    -> arbre de processus multi-niveaux
      2. Burst detection      -> rafales temporelles d'activité
      3. Persistence Analyzer -> risk scoring par processus
      4. Cross-technique corr -> kill-chain complète par processus
      5. Lateral / Network    -> corrélation par infrastructure réseau
                                 
 

"""
 
from __future__ import annotations
import sys
import json
import re
from datetime import datetime
from collections import defaultdict
from pathlib import Path
from typing import Any
 
 
# =============================================================================
# Configuration
# =============================================================================
 
TIME_WINDOW_SECONDS = 120
 
DATE_FORMATS = [
    "%d/%m/%Y %H:%M:%S",
    "%Y-%m-%d %H:%M:%S",
    "%m/%d/%Y %H:%M:%S",
]
 
PRIVATE_IP_PREFIXES = ("127.", "10.", "192.168.", "169.254.", "0.0.0.0", "::1")
 
SEVERITY_WEIGHT = {"Critical": 10, "High": 5, "Medium": 2, "Low": 1, "": 0}
SEV_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "": 4}
 
KILLCHAIN_ORDER = [
    "Reconnaissance", "Delivery", "Initial Access", "Execution",
    "Defense Evasion", "Persistence", "Credential Access", "Discovery",
    "Lateral Movement", "Command & Control", "Actions on Objectives",
    "Exfiltration", "Impact",
]
 
KILLCHAIN_NORMALIZE = {
    "exploitation": "Execution",
    "": "Non classé",
    "unknown": "Non classé",
    "n/a": "Non classé",
}
 
 
# =============================================================================
# Helpers robustes aux variations de colonnes
# =============================================================================
 
def _get_rows(finding: dict) -> list[dict]:
    ev = finding.get("evidence", {})
    return ev.get("sample_rows", []) if isinstance(ev, dict) else []
 
 
def _get(row: dict, *candidates: str) -> str | None:
    for c in candidates:
        v = row.get(c)
        if v is not None and str(v).strip() != "":
            return str(v).strip()
    return None


def _image_basename(path: str | None) -> str | None:
    if not path:
        return None
    return re.split(r"[\\/]", path.strip())[-1] or None
 
 
def _parse_date(value: str | None) -> datetime | None:
    if not value:
        return None
    value = str(value).strip()
    for fmt in DATE_FORMATS:
        try:
            return datetime.strptime(value, fmt)
        except ValueError:
            continue
    return None
 
 
def _normalize_killchain(phase: str) -> str:
    p = (phase or "").strip()
    return KILLCHAIN_NORMALIZE.get(p.lower(), p or "Non classé")
 
 
def _extract_network_targets(text: str) -> tuple[set[str], set[str]]:
    external, local = set(), set()
    if not text:
        return external, local
    for url in re.findall(r'https?://[^\s"\'<>\\]+', text):
        if "127.0.0.1" in url or "localhost" in url.lower():
            local.add(url)
        else:
            external.add(url)
    for ip in re.findall(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?::\d+)?\b', text):
        ip_only = ip.split(":")[0]
        if ip_only.startswith(PRIVATE_IP_PREFIXES):
            local.add(ip)
        else:
            external.add(ip)
    return external, local
 
 
# =============================================================================
# PRINCIPE 1 (IRFlow Process Inspector) — Arbre de processus multi-niveaux
# =============================================================================
 
def build_process_tree(findings: list[dict]) -> dict:
    nodes: dict[str, dict] = {}
    parent_of: dict[str, str] = {}
 
    for f in findings:
        for row in _get_rows(f):
            pid = _get(row, "ProcessId", "PID")
            if not pid:
                continue
            # Cle de regroupement = PID UNIQUEMENT (jamais un chemin d'image) :
            # plusieurs processus distincts partagent le meme Image
            # (powershell.exe, cmd.exe...), donc grouper par chemin creerait
            # un noeud "parent" ambigu qui peut agreger des processus
            # differents sous une seule case -- double comptage silencieux.
            # Si ParentProcessId est absent de la ligne, le lien parent n'est
            # simplement pas etabli pour cette ligne (le noeud reste racine).
            parent = _get(row, "ParentProcessId")
            name = _get(row, "Name", "ProcessName") or _image_basename(row.get("Image")) or "?"
            if pid not in nodes:
                nodes[pid] = {"pid": pid, "name": name,
                              "children_pids": [], "findings": set()}
            nodes[pid]["findings"].add(f.get("name", "?"))
            if parent:
                parent_of[pid] = parent
                if parent not in nodes:
                    parent_name = (_get(row, "ParentName")
                                   or _image_basename(row.get("ParentImage")) or "?")
                    nodes[parent] = {"pid": parent,
                                     "name": parent_name,
                                     "children_pids": [], "findings": set()}
 
    for child, parent in parent_of.items():
        if parent in nodes and child not in nodes[parent]["children_pids"]:
            nodes[parent]["children_pids"].append(child)
 
    all_children = set(parent_of.keys())
    roots = sorted(pid for pid in nodes if pid not in all_children)
    for n in nodes.values():
        n["findings"] = sorted(n["findings"])
    return {"roots": roots, "node_count": len(nodes), "nodes": nodes}
 
 
def render_tree_ascii(tree: dict, pid: str = None, depth: int = 0,
                      lines: list = None) -> str:
    if lines is None:
        lines = []
    nodes = tree["nodes"]
    if pid is None:
        for root in tree["roots"]:
            render_tree_ascii(tree, root, 0, lines)
        return "\n".join(lines)
    node = nodes.get(pid)
    if not node:
        return "\n".join(lines)
    prefix = "  " * depth + ("└─" if depth > 0 else "")
    n = len(node["findings"])
    flag = "  ⚠ ORCHESTRATEUR" if depth == 0 and len(node["children_pids"]) > 3 else ""
    lines.append(f"{prefix}{node['name']}:{node['pid']}  ({n} findings){flag}")
    for child_pid in node["children_pids"]:
        render_tree_ascii(tree, child_pid, depth + 1, lines)
    return "\n".join(lines)
 
 
# =============================================================================
# PRINCIPE 2 (IRFlow Burst detection) — Rafales temporelles
# =============================================================================
 
def correlate_by_time(findings: list[dict],
                      window_seconds: int = TIME_WINDOW_SECONDS) -> list[dict]:
    events = []
    for idx, f in enumerate(findings):
        for row in _get_rows(f):
            dt = _parse_date(_get(row, "CreationDate", "TimeCreated"))
            if dt:
                events.append((dt, idx, f.get("name", "?")))
    if not events:
        return []
    events.sort(key=lambda e: e[0])
 
    windows = []
    cur = {"start": events[0][0], "end": events[0][0],
           "idx": {events[0][1]}, "names": {events[0][2]}}
    for dt, idx, name in events[1:]:
        if (dt - cur["end"]).total_seconds() <= window_seconds:
            cur["end"] = dt
            cur["idx"].add(idx)
            cur["names"].add(name)
        else:
            windows.append(cur)
            cur = {"start": dt, "end": dt, "idx": {idx}, "names": {name}}
    windows.append(cur)
 
    result = []
    for w in windows:
        if len(w["idx"]) < 2:
            continue
        dur = int((w["end"] - w["start"]).total_seconds())
        result.append({
            "start": w["start"].strftime("%d/%m/%Y %H:%M:%S"),
            "end": w["end"].strftime("%d/%m/%Y %H:%M:%S"),
            "duration_seconds": dur,
            "finding_count": len(w["idx"]),
            "finding_names": sorted(w["names"]),
            "is_burst": dur < 60 and len(w["idx"]) >= 5,
        })
    return result
 
 
# =============================================================================
# PRINCIPE 3 (IRFlow Persistence Analyzer) — Risk scoring par processus
# =============================================================================
 
def score_processes(findings: list[dict]) -> list[dict]:
    scores: dict[str, dict] = defaultdict(lambda: {
        "pid": None, "name": "?", "score": 0,
        "finding_count": 0, "severities": defaultdict(int),
    })
    for f in findings:
        sev = f.get("severity", "")
        weight = SEVERITY_WEIGHT.get(sev, 0)
        seen = set()
        for row in _get_rows(f):
            pid = _get(row, "ProcessId", "PID")
            if not pid or pid in seen:
                continue
            seen.add(pid)
            e = scores[pid]
            e["pid"] = pid
            e["name"] = _get(row, "Name", "ProcessName") or _image_basename(row.get("Image")) or "?"
            e["score"] += weight
            e["finding_count"] += 1
            e["severities"][sev] += 1
    result = []
    for e in scores.values():
        if e["pid"] is None:
            continue
        e["severities"] = dict(e["severities"])
        result.append(e)
    result.sort(key=lambda x: -x["score"])
    return result
 
 
# =============================================================================
# PRINCIPE 4 (IRFlow cross-technique) — Kill-chain 
# =============================================================================
 
def correlate_killchain(findings: list[dict]) -> list[dict]:
    by_parent: dict[str, dict] = defaultdict(lambda: {
        "phases": set(), "findings": set(), "mitre": set(),
    })
    for f in findings:
        phase = _normalize_killchain(f.get("killchain", ""))
        # PID uniquement -- cf. commentaire dans build_process_tree.
        parents = {_get(r, "ParentProcessId") for r in _get_rows(f)}
        parents.discard(None)
        for p in parents:
            if phase != "Non classé":
                by_parent[p]["phases"].add(phase)
            by_parent[p]["findings"].add(f.get("name", "?"))
            for tid in str(f.get("mitre", "")).replace(" ", "").split(","):
                if tid:
                    by_parent[p]["mitre"].add(tid)
 
    chains = []
    for parent_pid, d in by_parent.items():
        pc = len(d["phases"])
        if pc < 2:
            continue
        confidence = ("TRÈS ÉLEVÉE" if pc >= 4 else
                      "ÉLEVÉE" if pc == 3 else "MOYENNE")
        ordered = [p for p in KILLCHAIN_ORDER if p in d["phases"]]
        ordered += [p for p in d["phases"] if p not in KILLCHAIN_ORDER]
        chains.append({
            "parent_pid": parent_pid,
            "phase_count": pc,
            "phases_covered": ordered,
            "mitre_techniques": sorted(d["mitre"]),
            "finding_count": len(d["findings"]),
            "confidence": confidence,
        })
    chains.sort(key=lambda c: -c["phase_count"])
    return chains
 
 
# =============================================================================
# PRINCIPE 5 (IRFlow Lateral Movement) — Corrélation réseau 
# =============================================================================
 
def correlate_by_network(findings: list[dict]) -> dict:
    ext_targets: dict[str, dict] = defaultdict(lambda: {"idx": set(), "names": set()})
    localhost_hits = 0
    localhost_targets = set()
 
    for idx, f in enumerate(findings):
        for row in _get_rows(f):
            cmd = _get(row, "CommandLine") or ""
            ext, loc = _extract_network_targets(cmd)
            for t in ext:
                ext_targets[t]["idx"].add(idx)
                ext_targets[t]["names"].add(f.get("name", "?"))
            if loc:
                localhost_hits += len(loc)
                localhost_targets.update(loc)
 
    shared = []
    for target, d in ext_targets.items():
        if len(d["idx"]) < 2:
            continue
        shared.append({
            "target": target,
            "finding_count": len(d["idx"]),
            "finding_names": sorted(d["names"]),
        })
    shared.sort(key=lambda x: -x["finding_count"])
 
    return {
        "external_targets_shared": shared,
        "localhost_references": localhost_hits,
        "localhost_targets": sorted(localhost_targets)[:10],
    }
 
 
# =============================================================================
# Synthèse — assemble les 5 principes
# =============================================================================
 
def correlate(data: dict) -> dict:
    findings = data.get("findings", [])
 
    tree = build_process_tree(findings)
    time_windows = correlate_by_time(findings)
    scores = score_processes(findings)
    killchain = correlate_killchain(findings)
    network = correlate_by_network(findings)
 
    interpretation = []
 
    if killchain:
        top = killchain[0]
        interpretation.append(
            f"ATTAQUE STRUCTURÉE (confiance {top['confidence']}) : le processus "
            f"parent PID {top['parent_pid']} couvre {top['phase_count']} phases "
            f"de la kill chain ({' -> '.join(top['phases_covered'])}), "
            f"{len(top['mitre_techniques'])} techniques MITRE."
        )
 
    if tree["roots"]:
        orchestrator = max(tree["roots"],
                           key=lambda p: len(tree["nodes"][p]["children_pids"]))
        n_children = len(tree["nodes"][orchestrator]["children_pids"])
        if n_children > 3:
            interpretation.append(
                f"Processus orchestrateur PID {orchestrator} : a lancé "
                f"{n_children} processus enfants — pilote central de l'activité."
            )
 
    bursts = [w for w in time_windows if w.get("is_burst")]
    if bursts:
        b = max(bursts, key=lambda w: w["finding_count"])
        interpretation.append(
            f"Rafale automatisée : {b['finding_count']} findings en "
            f"{b['duration_seconds']}s ({b['start']} -> {b['end']}) — "
            f"exécution scriptée probable."
        )
 
    if network["external_targets_shared"]:
        interpretation.append(
            f"{len(network['external_targets_shared'])} infrastructure(s) réseau "
            f"externe(s) partagée(s) entre findings."
        )
    elif network["localhost_references"] > 0:
        interpretation.append(
            f"Aucune cible réseau EXTERNE : {network['localhost_references']} "
            f"référence(s) localhost (127.0.0.1) — cohérent avec une SIMULATION."
        )
 
    if scores:
        tp = scores[0]
        interpretation.append(
            f"Processus le plus risqué : PID {tp['pid']} ({tp['name']}) "
            f"score {tp['score']} ({tp['finding_count']} findings)."
        )
 
    return {
        "correlation_summary": {
            "total_findings": len(findings),
            "process_tree_nodes": tree["node_count"],
            "process_tree_roots": tree["roots"],
            "time_windows": len(time_windows),
            "bursts_detected": len(bursts),
            "killchain_attacks": len(killchain),
            "external_targets_shared": len(network["external_targets_shared"]),
            "localhost_references": network["localhost_references"],
        },
        "interpretation": interpretation,
        "killchain_attacks": killchain,
        "process_risk_scores": scores[:10],
        "process_tree": tree,
        "time_windows": time_windows,
        "network_correlation": network,
    }
 
 
 
def render_text(c: dict) -> str:
    lines = ["=" * 70,
             " CORRÉLATION DÉTERMINISTE DES FINDINGS (5 principes IRFlow)",
             "=" * 70]
    s = c["correlation_summary"]
    lines.append(f"\nFindings           : {s['total_findings']}")
    lines.append(f"Noeuds processus   : {s['process_tree_nodes']}")
    lines.append(f"Rafales détectées  : {s['bursts_detected']}")
    lines.append(f"Attaques kill-chain: {s['killchain_attacks']}")
    lines.append(f"Cibles externes    : {s['external_targets_shared']}")
    lines.append(f"Refs localhost     : {s['localhost_references']}")
 
    lines.append("\n--- VERDICT (interprétation déterministe) ---")
    for i in c["interpretation"]:
        lines.append(f"• {i}")
 
    lines.append("\n--- PRINCIPE 4 : KILL-CHAIN PAR PROCESSUS ---")
    for k in c["killchain_attacks"]:
        lines.append(f"\n  Parent PID {k['parent_pid']} — {k['confidence']}")
        lines.append(f"    {k['phase_count']} phases : {' -> '.join(k['phases_covered'])}")
        lines.append(f"    {k['finding_count']} findings, "
                     f"{len(k['mitre_techniques'])} techniques")
 
    lines.append("\n--- PRINCIPE 3 : RISK SCORING (top 5) ---")
    for p in c["process_risk_scores"][:5]:
        lines.append(f"  PID {p['pid']:>6} ({p['name']:<20}) "
                     f"score={p['score']:>3}  {p['severities']}")
 
    lines.append("\n--- PRINCIPE 1 : ARBRE DE PROCESSUS ---")
    lines.append(render_tree_ascii(c["process_tree"]))
 
    lines.append("\n--- PRINCIPE 2 : RAFALES TEMPORELLES ---")
    for w in c["time_windows"]:
        tag = "  [BURST AUTO]" if w.get("is_burst") else ""
        lines.append(f"  {w['start']} -> {w['end']} ({w['duration_seconds']}s) : "
                     f"{w['finding_count']} findings{tag}")
 
    lines.append("\n--- PRINCIPE 5 : CORRÉLATION RÉSEAU ---")
    net = c["network_correlation"]
    if net["external_targets_shared"]:
        for t in net["external_targets_shared"]:
            lines.append(f"  {t['target']} : {t['finding_count']} findings")
    else:
        lines.append(f"  Aucune cible externe partagée. "
                     f"{net['localhost_references']} refs localhost (simulation).")
 
    lines.append("\n" + "=" * 70)
    return "\n".join(lines)
 
 
# =============================================================================
# CLI
# =============================================================================
 
def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: python correlation.py <findings.json> [--json out.json]")
        return 2
    path = Path(sys.argv[1])
    if not path.exists():
        print(f"ERREUR : {path} introuvable")
        return 2
 
    data = json.loads(path.read_text(encoding="utf-8"))
    result = correlate(data)
    print(render_text(result))
 
    if "--json" in sys.argv:
        i = sys.argv.index("--json") + 1
        out = (Path(sys.argv[i]) if i < len(sys.argv)
               else Path("output/correlations.json"))
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(result, ensure_ascii=False, indent=2),
                       encoding="utf-8")
        print(f"\nCorrélations écrites : {out}")
    return 0
 
 
if __name__ == "__main__":
    sys.exit(main())