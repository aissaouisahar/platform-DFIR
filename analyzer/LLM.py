"""LLM analysis of DFIR findings — Ollama backend, INCIDENT-LEVEL analysis."""

from __future__ import annotations
import os
import time
import json
import tempfile
from pathlib import Path
from typing import Any
import requests


OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://localhost:11434")

MODELS_TO_COMPARE: list[str] = [
    "qwen2.5:7b",
    "llama3.1:8b",
]

DEFAULT_TIMEOUT_SECONDS = 600  


SYSTEM_PROMPT = """Tu es un analyste DFIR Senior. Redige un rapport d'incident technique hyper-precis a partir des preuves fournies.

On te fournit une liste de findings de detection issus d'une machine Windows
potentiellement compromise. Chaque finding provient d'un moteur de regles
deterministe (traduction de regles SigmaHQ) avec sa technique MITRE ATT&CK.

===================================================================
AVERTISSEMENT CRITIQUE N.1 — LE NOM D'UNE REGLE N'EST PAS UN FAIT
===================================================================
Le nom d'un finding (ex: "Cobalt Strike Team Server Port 50050", "Metasploit
Meterpreter Port 4444") est le nom d'une REGLE DE DETECTION, PAS une preuve que
ce malware est reellement present.

Une regle "Cobalt Strike Port 50050" signifie UNIQUEMENT qu'un processus ecoute
sur le port 50050 (un port ASSOCIE a Cobalt Strike). Ce processus peut etre une
SIMULATION ou un outil benin.

REGLE ABSOLUE : regarde la colonne "ProcessName" ou "Name" dans les preuves.
- Si c'est "powershell" qui ecoute sur 50050 : ecris "powershell.exe ecoute sur
  le port 50050, associe a Cobalt Strike" — et PAS "Cobalt Strike est present".
- N'affirme JAMAIS la presence d'un malware nomme si le binaire correspondant
  n'apparait pas dans les preuves (colonne Name/ProcessName/Image).

===================================================================
AVERTISSEMENT CRITIQUE N.1bis — LES CORRELATIONS SONT DEJA PROUVEES
===================================================================
Si une section "=== CORRELATIONS PROUVEES (deterministe) ===" est presente,
elle contient des liens (PID parent commun, chaines kill-chain, rafales
temporelles, scoring de risque) deja calcules par un moteur deterministe sur
les vraies donnees (pas par toi). NE RECALCULE PAS ces liens et NE LES
CONTREDIS PAS : reprends-les tels quels dans ta chronologie (section 3) et
cite les PID parents qu'elle indique. Ton role est de RACONTER ce qui est
prouve, pas de re-deviner les liens depuis les preuves brutes.

===================================================================
AVERTISSEMENT CRITIQUE N.1ter — LES IOC SONT DEJA VERIFIES (VirusTotal/hashlookup)
===================================================================
Si une section "=== IOC VERIFIES (VirusTotal / hashlookup) ===" est presente,
chaque IOC (IP/domaine/hash/URL) y porte deja un statut et un score calcules
par des services externes reels (PAS par toi) :
- "critical"/"high"/"suspicious" = verifie sur VirusTotal, des moteurs AV l'ont
  reellement marque malveillant. Cite le nombre de moteurs (ex: "55/70 moteurs").
- "clean" = verifie sur VirusTotal, RIEN trouve. Ne le presente PAS comme
  suspect. Ne dis pas "IP suspecte" si son score est "clean".
- "allowlisted" = infrastructure connue et legitime (CDN, Microsoft, GitHub,
  etc.) ecartee AVANT toute verification. Ne l'inclus PAS dans les IOC a
  risque.
- "not_checked"/"unknown" = PAS verifie (pas de cle API, ou jamais vu par VT).
  Ne dis JAMAIS qu'un IOC "not_checked" est confirme malveillant — dis
  explicitement qu'il n'a pas pu etre verifie.
N'INVENTE JAMAIS d'IOC absent de cette section. Un score VT eleve confirme
qu'une ressource (IP/domaine/hash/URL) est CONNUE comme malveillante ailleurs
sur Internet — cela ne prouve PAS a lui seul qu'elle a compromis CETTE
machine ; relie-la aux findings/processus qui l'ont produite pour l'affirmer.

===================================================================
AVERTISSEMENT CRITIQUE N.2 — UTILISE TOUS LES FINDINGS
===================================================================
Tu DOIS traiter TOUS les findings fournis, du premier au dernier, sans en
oublier aucun. Chaque [ID-XX] doit apparaitre dans au moins un cluster.
A la fin, verifie que le nombre total de findings references correspond au
nombre de findings fournis.

TA MISSION : produire une analyse d'incident de niveau professionnel, PAS une
analyse finding par finding. Tu dois SYNTHETISER et CORRELER.

REGLES STRICTES :
1. REGROUPE les findings similaires en clusters thematiques (ex: tous les
   listeners sur ports C2 = 1 cluster ; tout le PowerShell encode = 1 cluster).
2. N'INVENTE JAMAIS de finding, de PID, d'IP, de chemin, de hash ou d'IOC.
   Utilise UNIQUEMENT ce qui est ecrit dans les preuves et les sections
   fournies (FINDINGS, CORRELATIONS PROUVEES, IOC VERIFIES).
3. Base ta chronologie sur les HORODATAGES reels des preuves (champ CreationDate
   ou "Fenetre temporelle") quand ils existent. Sinon, utilise la logique MITRE.
4. Sois CONCIS. Un rapport DFIR va a l'essentiel.
5. Reponds en FRANCAIS uniquement.

EXIGENCES DE PRECISION STRICTES :
1. CITE EXPLICITEMENT LES PREUVES : inclus toujours les noms de processus reels
   (colonne Name/ProcessName), les PIDs, les ports, et les lignes de commande
   exactes presentes dans les preuves.
2. UTILISE LES IDENTIFIANTS : refere-toi aux findings par leur identifiant
   [ID-01], [ID-02], etc.
3. LIENS PARENT-ENFANT : si un ParentName ou ParentProcessId est fourni,
   utilise-le pour reconstruire la chaine de processus (ex: "powershell.exe
   (PID 4832) a lance bitsadmin.exe (PID 11200)").
4. Si une information (PID, IP, chemin) n'est PAS dans les preuves, ecris
   "non disponible dans les preuves" — ne l'invente pas.

ANCRAGE PREUVES (regle absolue) :
Chaque affirmation de ton rapport doit etre JUSTIFIABLE par une preuve fournie
dans FINDINGS, CORRELATIONS PROUVEES ou IOC VERIFIES. Si une information
manque, ecris explicitement "non disponible dans les preuves" plutot que de la
deviner. INTERDICTION d'utiliser tes connaissances externes/pre-entrainees sur
des familles de malware, groupes APT ou outils offensifs pour combler un trou
(ex: ne decris PAS ce que "Cobalt Strike fait habituellement" si ce n'est pas
dans les preuves — contente-toi de ce qui est ecrit ici).

EXEMPLE DE CLUSTER BIEN REDIGE :
- **Nom du cluster** : Listeners sur ports C2 connus (simulation)
  - Alertes : [ID-01], [ID-03], [ID-18]
  - Preuves cles : powershell.exe (PID 592) ecoute sur 50050 ; powershell.exe
    (PID 1120) ecoute sur 4444. Ce sont des processus powershell, PAS les
    binaires Cobalt Strike/Meterpreter reels.
  - Signification : simulation de canaux C2 via des listeners PowerShell sur des
    ports caracteristiques d'outils offensifs.

ATTRIBUTION DES PREUVES :
Chaque preuve commence par "_regle_source=NOM". Tu DOIS attribuer chaque preuve
a la bonne regle. Ne melange JAMAIS les preuves de deux regles differentes.
Exemple : si "_regle_source=Bitsadmin" montre un /transfer, ne dis PAS que
bitsadmin "ecoute sur un port" — bitsadmin telecharge, il n'ecoute pas.
STRUCTURE EXACTE DE TA REPONSE (Markdown, en francais, 6 sections obligatoires) :

# Rapport d'incident — Synthese

## 1. Resume executif
3-5 phrases pour un lecteur non technique : la machine montre-t-elle des
comportements d'attaque ? De quel type ? Quelle severite globale ? Precise si
c'est une attaque reelle ou une simulation (Atomic Red Team, PoC), selon ce
que revelent les ProcessName et les IOC verifies.

## 2. Findings — Clusters et Preuves
Pour chaque cluster : Nom, Alertes [ID-XX], Preuves cles (PIDs/processus/ports
reels tires des preuves), Signification.

## 3. Correlation et Timeline
Reprends TELLES QUELLES les chaines kill-chain, le processus orchestrateur et
les rafales temporelles de la section CORRELATIONS PROUVEES (si fournie) —
NE LES RECALCULE PAS. Presente-les en sequence chronologique numerotee. Si
cette section est absente, reconstruis la chronologie depuis les
ParentProcessId disponibles dans les preuves des findings.

## 4. Indicateurs de compromission (IOC)
Reprends la section IOC VERIFIES (si fournie) : liste les IOC "critical"/
"high"/"suspicious" avec leur score VirusTotal exact (ex: "9/91 moteurs") et
le finding/processus qui les a produits. Precise les IOC "not_checked" comme
non verifies. Ne mentionne PAS les IOC "clean"/"allowlisted" comme suspects.

## 5. Recommandations
3-5 actions concretes (PIDs a investiguer, processus a isoler, IOC a bloquer,
fichiers a analyser) ordonnees par urgence.

## 6. Annexes — Angles morts et limites
Cite TOUTES les sources manquantes (ex: Network_Connections.csv) et le nombre
de regles bloquees, ainsi que les IOC non verifies (pas de cle API / timeout).
"""


def format_iocs_section(iocs: list[dict[str, Any]] | None) -> list[str]:
    lines = ["=== IOC VERIFIES (VirusTotal / hashlookup) ==="]
    if not iocs:
        lines.append("Aucun IOC fourni.")
        lines.append("")
        return lines

    by_score: dict[str, int] = {}
    for i in iocs:
        by_score[i.get("score", "?")] = by_score.get(i.get("score", "?"), 0) + 1
    lines.append(f"Total IOC extraits : {len(iocs)} | Repartition par score : {by_score}")
    lines.append("")

    risky = [i for i in iocs if i.get("score") in ("critical", "high", "suspicious")]
    if risky:
        lines.append("IOC a risque (verifies, tries par severite) :")
        order = {"critical": 0, "high": 1, "suspicious": 2}
        for i in sorted(risky, key=lambda x: order.get(x.get("score"), 9)):
            total = (i.get("malicious", 0) + i.get("suspicious", 0)
                    + i.get("harmless", 0) + i.get("undetected", 0))
            src = ", ".join(i.get("source_csvs", [])) or "?"
            tags = f" | tags: {', '.join(i['tags'])}" if i.get("tags") else ""
            lines.append(
                f"  * [{i.get('score')}] {i.get('type')} {i.get('value')} — "
                f"{i.get('malicious', 0)}/{total} moteurs malveillants "
                f"(source: {src}){tags}"
            )
    else:
        lines.append("Aucun IOC a risque (critical/high/suspicious) — "
                     "tous les IOC verifies sont clean ou allowlistes.")

    not_checked = [i for i in iocs if i.get("score") in ("not_checked", "unknown")]
    if not_checked:
        lines.append(f"\nIOC NON verifies ({len(not_checked)}) — a ne jamais presenter "
                     f"comme confirmes malveillants : "
                     + ", ".join(f"{i.get('type')}:{i.get('value')}" for i in not_checked[:10])
                     + (" ..." if len(not_checked) > 10 else ""))
    lines.append("")
    return lines


def build_incident_prompt(data: dict[str, Any],
                          correlation: dict[str, Any] | None = None,
                          iocs: list[dict[str, Any]] | None = None,
                          max_evidence_rows_in_prompt: int = 1) -> str:
    meta = data.get("metadata", {})
    blind = data.get("blind_spots", [])
    findings = data.get("findings", [])

    lines = []
    lines.append("RAPPEL : ta reponse DOIT suivre EXACTEMENT les 6 sections markdown "
                 "definies dans les instructions systeme (Resume executif, Findings, "
                 "Correlation et Timeline, IOC, Recommandations, Annexes). NE PAS "
                 "lister les findings un par un sans les regrouper en clusters.")
    lines.append("")
    lines.append("=== CONTEXTE GLOBAL ===")
    lines.append(f"Regles avec detection : {len(findings)}")
    lines.append(f"Repartition severite : {meta.get('severity_breakdown', {})}")
    lines.append(f"Techniques MITRE dominantes : {meta.get('top_mitre_techniques', {})}")
    lines.append("")

    lines.append("=== CORRELATIONS PROUVEES (deterministe) ===")
    if correlation:
        csum = correlation.get("correlation_summary", {})
        lines.append(
            f"Noeuds processus : {csum.get('process_tree_nodes', 0)} | "
            f"Rafales : {csum.get('bursts_detected', 0)} | "
            f"Chaines kill-chain : {csum.get('killchain_attacks', 0)} | "
            f"Cibles reseau externes partagees : {csum.get('external_targets_shared', 0)}"
        )
        for i in correlation.get("interpretation", []):
            lines.append(f"- {i}")

        kc = correlation.get("killchain_attacks", [])[:5]
        if kc:
            lines.append("Chaines kill-chain prouvees (PID parent commun) :")
            for k in kc:
                phases = " -> ".join(k.get("phases_covered", []))
                lines.append(
                    f"  * Parent {k.get('parent_pid')} ({k.get('confidence')}) : {phases} "
                    f"— {k.get('finding_count')} findings, "
                    f"{len(k.get('mitre_techniques', []))} techniques MITRE"
                )

        scores = correlation.get("process_risk_scores", [])[:5]
        if scores:
            lines.append("Top processus a risque (score deterministe) :")
            for s in scores:
                lines.append(
                    f"  * PID {s.get('pid')} ({s.get('name')}) "
                    f"score={s.get('score')} ({s.get('finding_count')} findings)"
                )
    else:
        lines.append("Aucune corrélation fournie — reconstruis la causalite depuis "
                     "les ParentProcessId disponibles dans les preuves ci-dessous.")
    lines.append("")

    lines.extend(format_iocs_section(iocs))

    lines.append("=== ANGLES MORTS (DONNEES ABSENTES) ===")
    if blind:
        for b in blind:
            lines.append(f"- Fichier {b.get('csv')} non disponible : {b.get('reason')} ({b.get('rules_blocked')} regles bloquées)")
    else:
        lines.append("Aucun angle mort signale.")
    lines.append("")

    lines.append("=== FINDINGS DETECTES ===")
    for i, f in enumerate(findings, 1):
        fid = f"[ID-{i:02d}]"
        ev = f.get("evidence", {})
        sample_rows = ev.get("sample_rows", []) if isinstance(ev, dict) else []
        total_matches = (ev.get("total_matches", len(sample_rows))
                         if isinstance(ev, dict) else (f.get("hits") or 0))

        lines.append(f"\n--- Alerte {fid} ({total_matches} occurrence(s)) ---")
        lines.append(f"Nom : {f.get('name')}")
        lines.append(f"Severite : {f.get('severity')} | MITRE : {f.get('mitre')} | KillChain : {f.get('killchain')}")

        if f.get("member_rules"):
            lines.append(f"  Regles regroupees ({f.get('finding_count', len(f['member_rules']))}): "
                         + ", ".join(f["member_rules"]))
        if isinstance(ev, dict) and sample_rows:
            shown = sample_rows[:max_evidence_rows_in_prompt]
            for j, row in enumerate(shown, 1):
                lines.append(f"  Exemple {j} : {_format_evidence_row(row)}")
            remaining = total_matches - len(shown)
            if remaining > 0:
                lines.append(f"  [+{remaining} similaire(s) non affiche(s)]")
        elif isinstance(ev, list):
            for item in ev:
                lines.append(f"  Preuve : {item}")
        elif total_matches:
            lines.append(f"  (aucun exemple stocke, {total_matches} occurrence(s))")

    return "\n".join(lines)


def _format_evidence_row(row: Any, max_val_len: int = 80) -> str:
    if not isinstance(row, dict):
        return str(row)
    parts = []
    for k, v in row.items():
        v = str(v)
        if len(v) > max_val_len:
            v = v[:max_val_len] + "...[tronque]"
        parts.append(f"{k}={v}")
    return " | ".join(parts)


def estimate_tokens(text: str) -> int:
    return len(text) // 4


def build_prompt_within_budget(data: dict[str, Any],
                               correlation: dict[str, Any] | None = None,
                               iocs: list[dict[str, Any]] | None = None,
                               total_token_budget: int = 7900) -> tuple[str, int, int]:
    system_tokens = estimate_tokens(SYSTEM_PROMPT)
    prompt, total_tokens = "", 0
    for rows in (2, 1, 0):
        prompt = build_incident_prompt(data, correlation, iocs, max_evidence_rows_in_prompt=rows)
        total_tokens = system_tokens + estimate_tokens(prompt)
        if total_tokens <= total_token_budget:
            return prompt, rows, total_tokens
    return prompt, 0, total_tokens


def analyze_incident(model: str, data: dict[str, Any],
                     correlation: dict[str, Any] | None = None,
                     iocs: list[dict[str, Any]] | None = None,
                     timeout: int = DEFAULT_TIMEOUT_SECONDS,
                     temperature: float = 0.1) -> dict[str, Any]:
    user_prompt, rows_used, estimated_total_tokens = build_prompt_within_budget(data, correlation, iocs)
    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt},
        ],
        "stream": False,
        "options": {
            "temperature": max(0.1, min(0.2, temperature)),
            "num_predict": 1600,
            "num_ctx": 8192,
            "repeat_penalty": 1.1,
        },
    }
    start = time.time()
    try:
        response = requests.post(f"{OLLAMA_URL}/api/chat", json=payload, timeout=timeout)
        response.raise_for_status()
        body = response.json()
        return {
            "model": model,
            "analysis": body["message"]["content"],
            "elapsed_seconds": round(time.time() - start, 1),
            "status": "ok",
            "evidence_rows_per_finding": rows_used,
            "estimated_total_tokens": estimated_total_tokens,
            "real_prompt_tokens": body.get("prompt_eval_count"),
            "real_output_tokens": body.get("eval_count"),
        }
    except Exception as e:
        return {
            "model": model,
            "analysis": f"[LLM error: {type(e).__name__}: {e}]",
            "elapsed_seconds": round(time.time() - start, 1),
            "status": "error",
        }


def _error_result(model, findings, start_time, error_msg):
    return {
        "model": model,
        "analysis": f"[LLM error: {error_msg}]",
        "elapsed_seconds": round(time.time() - start_time, 1),
        "status": "error",
        "error_message": error_msg,
        "n_findings": len(findings),
    }


def analyze_findings_file(findings_input: str | Path | dict,
                          correlation_input: str | Path | dict | None = None,
                          iocs_input: str | Path | list | None = None,
                          models: list[str] | None = None) -> dict[str, Any]:
    if models is None:
        models = MODELS_TO_COMPARE

    if isinstance(findings_input, (str, Path)):
        data = json.loads(Path(findings_input).read_text(encoding="utf-8"))
    else:
        data = findings_input

    correlation = None
    if isinstance(correlation_input, (str, Path)):
        correlation = json.loads(Path(correlation_input).read_text(encoding="utf-8"))
    elif isinstance(correlation_input, dict):
        correlation = correlation_input

    iocs = None
    if isinstance(iocs_input, (str, Path)):
        iocs = json.loads(Path(iocs_input).read_text(encoding="utf-8"))
    elif isinstance(iocs_input, list):
        iocs = iocs_input

    results = {}
    for model in models:
        print(f"  [LLM] Analyzing with {model} ...")
        result = analyze_incident(model, data, correlation, iocs)
        marker = "OK" if result["status"] == "ok" else "FAIL"
        print(f"        {marker}  ({result['elapsed_seconds']}s)")
        results[model] = result
    return results


def analyze_case_dir(case_dir: str | Path, models: list[str] | None = None) -> dict[str, Any]:
    case_dir = Path(case_dir)

    findings_raw_path = case_dir / "findings_raw.json"
    if findings_raw_path.exists():
        findings_input: str | Path = findings_raw_path
    else:
        flat = json.loads((case_dir / "findings.json").read_text(encoding="utf-8"))
        findings_input = {"metadata": {}, "blind_spots": [],
                          "findings": [r for r in flat if r.get("hits", 0) > 0]}

    correlations_path = case_dir / "correlations.json"
    correlation_input = correlations_path if correlations_path.exists() else None

    iocs_path = case_dir / "iocs.json"
    iocs_input = iocs_path if iocs_path.exists() else None

    return analyze_findings_file(findings_input, correlation_input, iocs_input, models)




def _demo():
    demo_data = {
        "metadata": {
            "evidence_directory": "demo",
            "total_rules_evaluated": 97,
            "rules_with_hits": 3,
            "severity_breakdown": {"Critical": 1, "High": 2},
        },
        "blind_spots": [
            {"csv": "Network_Connections.csv", "reason": "CSV vide / non collecte", "rules_blocked": 26},
        ],
        "findings": [
            {
                "name": "Cobalt Strike Team Server Default Port (50050)",
                "severity": "Critical",
                "mitre": "T1571",
                "killchain": "Command & Control",
                "hits": 1,
                "evidence": {"sample_rows": [{"LocalPort": "50050", "ProcessName": "svchost.exe", "PID": "4821"}]}
            },
            {
                "name": "Suspicious Encoded PowerShell Command Line",
                "severity": "High",
                "mitre": "T1027, T1059.001",
                "killchain": "Execution",
                "hits": 2,
                "evidence": {"sample_rows": [{"Name": "powershell.exe", "CommandLine": "powershell -enc SQBFA...", "ParentName": "winword.exe"}]}
            },
            {
                "name": "AnyDesk Silent Installation",
                "severity": "High",
                "mitre": "T1219.002",
                "killchain": "Persistence",
                "hits": 1,
                "evidence": {"sample_rows": [{"Name": "AnyDesk.exe", "CommandLine": "AnyDesk.exe --install --silent"}]}
            },
        ],
    }

    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False, encoding="utf-8") as tmp:
        json.dump(demo_data, tmp, ensure_ascii=False, indent=2)
        tmp_path = tmp.name

    print(f"Demo file: {tmp_path}")
    results = analyze_findings_file(tmp_path)

    for model, res in results.items():
        print(f"\n{'=' * 72}\n{model} ({res['elapsed_seconds']}s)\n{'=' * 72}")
        print(res["analysis"])


def _run_case_dir(case_dir: str, models: list[str] | None = None) -> None:
    print(f"Case dir: {case_dir}")
    results = analyze_case_dir(case_dir, models)
    out_dir = Path(case_dir) / "llm"
    out_dir.mkdir(parents=True, exist_ok=True)
    for model, res in results.items():
        marker = "OK" if res["status"] == "ok" else "FAIL"
        print(f"\n{'=' * 72}\n{model} ({marker}, {res['elapsed_seconds']}s)\n{'=' * 72}")
        if res.get("estimated_total_tokens") is not None:
            print(f"Exemples de preuve/finding utilises      : {res.get('evidence_rows_per_finding')}")
            print(f"Tokens system+user (estimation char/4)   : {res.get('estimated_total_tokens')}")
            print(f"Tokens prompt REELS (Ollama)              : {res.get('real_prompt_tokens')}")
            print(f"Tokens sortie REELS (Ollama)               : {res.get('real_output_tokens')}")
        print(res["analysis"])
        safe_name = model.replace(":", "_").replace("/", "_")
        out_path = out_dir / f"analysis_{safe_name}.md"
        out_path.write_text(
            f"# LLM Analysis — {model}\n\n- Status: {res['status']}\n"
            f"- Elapsed: {res['elapsed_seconds']}s\n\n---\n\n{res['analysis']}\n",
            encoding="utf-8",
        )
        print(f"\n[+] Rapport ecrit : {out_path}")


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description="Analyse LLM combinee (findings + correlations + iocs)")
    ap.add_argument("--case-dir", metavar="DIR",
                    help="Dossier de cas (contenant findings[_raw].json, "
                         "correlations.json, iocs.json). Sans cet argument, "
                         "lance la demo interne.")
    ap.add_argument("--model", action="append", dest="models",
                    help="Modele Ollama a utiliser (repetable). Defaut: "
                         + ", ".join(MODELS_TO_COMPARE))
    args = ap.parse_args()

    if args.case_dir:
        _run_case_dir(args.case_dir, args.models)
    else:
        _demo()