"""
DFIR Central Server

This module is the central collection point of the pipeline. It receives the
ZIP archive sent by the PowerShell collector, stores it, safely extracts it,
then automatically triggers the rule engine and the correlation engine on the
extracted evidence, and returns the findings to the caller.

FLOW
    Victim machine                          This server
    --------------------------              ---------------------------------
    POST /upload (ZIP) ------------------>  1. Receives and validates the ZIP
                                             2. Stores it under cases/<case_id>/
                                             3. Extracts it securely
                                             4. Runs test_rules.py on evidence/
                                             5. Generates findings.json
                                             6. Returns {case_id, findings_count, ...}
"""
 
import os
import io
import re
import json
import shutil
import zipfile
import subprocess
from datetime import datetime
from pathlib import Path
from flask import Flask, request, jsonify
from werkzeug.utils import secure_filename
 
 
# =============================================================================
# Configuration
# =============================================================================
 
app = Flask(__name__)
 
BASE_DIR = Path(__file__).resolve().parent
 
CASES_DIR = BASE_DIR / "cases"
ANALYZER_DIR = BASE_DIR.parent / "analyzer"
 
MAX_ZIP_SIZE = 500 * 1024 * 1024
 
MAX_EXTRACTED_SIZE = 2 * 1024 * 1024 * 1024
 
app.config["MAX_CONTENT_LENGTH"] = MAX_ZIP_SIZE
 
CASES_DIR.mkdir(parents=True, exist_ok=True)
 
 
# =============================================================================
# Helpers
# =============================================================================
 
def generate_case_id(hostname: str) -> str:
    safe_host = re.sub(r"[^A-Za-z0-9_-]", "_", hostname or "unknown")
    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    return f"{safe_host}_{timestamp}"
 
 
def is_safe_zip(zip_path: Path) -> tuple[bool, str]:

    try:
        with zipfile.ZipFile(zip_path) as zf:
            total_size = 0
            for member in zf.namelist():
                if member.startswith("/") or member.startswith("\\"):
                    return False, f"Chemin absolu interdit dans le ZIP : {member}"
                if ".." in Path(member).parts:
                    return False, f"Traversee de repertoire interdite : {member}"
                info = zf.getinfo(member)
                total_size += info.file_size
                if total_size > MAX_EXTRACTED_SIZE:
                    return False, "Taille decompressee trop grande (zip-bomb ?)"
        return True, ""
    except zipfile.BadZipFile:
        return False, "Fichier ZIP invalide ou corrompu"
 
 
def safe_extract(zip_path: Path, dest_dir: Path) -> None:
    dest_dir.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path) as zf:
        for member in zf.namelist():
            target = (dest_dir / member).resolve()
            if not str(target).startswith(str(dest_dir.resolve())):
                raise ValueError(f"Extraction hors dossier cible bloquee : {member}")
            zf.extract(member, dest_dir)
 
 
def find_evidence_dir(extracted_dir: Path) -> Path:
  
   
    if list(extracted_dir.glob("*.csv")):
        return extracted_dir
  
    for sub in extracted_dir.iterdir():
        if sub.is_dir() and list(sub.glob("*.csv")):
            return sub
   
    return extracted_dir
 
 
def run_rules_engine(evidence_dir: Path, case_dir: Path) -> dict:

    findings_path = case_dir / "findings.json"
    raw_findings_path = case_dir / "findings_raw.json"

    import sys
    cmd = [
        sys.executable,
        str(ANALYZER_DIR / "test_rules.py"),
        str(evidence_dir),
        "--output-dir", str(case_dir),
        "--json", str(findings_path),
        "--export", "raw",
    ]

    try:

        env = {**os.environ, "PYTHONIOENCODING": "utf-8"}
        result = subprocess.run(
            cmd,
            cwd=str(ANALYZER_DIR),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=300,
            env=env,
        )
        return {
            "success": result.returncode in (0, 1),
            "returncode": result.returncode,
            "findings_path": findings_path if findings_path.exists() else None,
            "raw_findings_path": raw_findings_path if raw_findings_path.exists() else None,
            "stdout_tail": result.stdout[-500:] if result.stdout else "",
            "stderr_tail": result.stderr[-500:] if result.stderr else "",
        }
    except subprocess.TimeoutExpired:
        return {"success": False, "error": "Timeout de l'analyse (>300s)"}
    except FileNotFoundError:
        return {"success": False,
                "error": f"test_rules.py introuvable dans {ANALYZER_DIR}"}
    except Exception as e:
        return {"success": False, "error": f"{type(e).__name__}: {e}"}


def run_correlation_engine(raw_findings_path: Path, case_dir: Path) -> dict:
    """Lance correlation.py (5 axes IRFlow) sur le findings_raw.json d'un cas."""
    correlations_path = case_dir / "correlations.json"

    import sys
    cmd = [
        sys.executable,
        str(ANALYZER_DIR / "correlation.py"),
        str(raw_findings_path),
        "--json", str(correlations_path),
    ]

    try:
        env = {**os.environ, "PYTHONIOENCODING": "utf-8"}
        result = subprocess.run(
            cmd,
            cwd=str(ANALYZER_DIR),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=60,
            env=env,
        )
        return {
            "success": result.returncode == 0,
            "returncode": result.returncode,
            "correlations_path": correlations_path if correlations_path.exists() else None,
            "stdout_tail": result.stdout[-500:] if result.stdout else "",
            "stderr_tail": result.stderr[-500:] if result.stderr else "",
        }
    except subprocess.TimeoutExpired:
        return {"success": False, "error": "Timeout de la correlation (>60s)"}
    except FileNotFoundError:
        return {"success": False,
                "error": f"correlation.py introuvable dans {ANALYZER_DIR}"}
    except Exception as e:
        return {"success": False, "error": f"{type(e).__name__}: {e}"}
 
 
def count_findings(findings_path: Path) -> int:
    try:
        data = json.loads(findings_path.read_text(encoding="utf-8"))
        if isinstance(data, list):
            return sum(1 for r in data if r.get("hits", 0) > 0)
        if isinstance(data, dict):
            return len(data.get("findings", []))
        return 0
    except Exception:
        return 0
 
 
# =============================================================================
# Endpoints
# =============================================================================
 
@app.route("/health", methods=["GET"])
def health():
    """Verification simple que le serveur tourne."""
    return jsonify({
        "status": "ok",
        "service": "DFIR Central Server (Brique 2)",
        "cases_dir": str(CASES_DIR),
        "analyzer_dir": str(ANALYZER_DIR),
        "time": datetime.now().isoformat(),
    })
 
 
@app.route("/upload", methods=["POST"])
def upload():
    # --- Validation de la presence du fichier ---
    if "file" not in request.files:
        return jsonify({"error": "Aucun fichier 'file' dans la requete"}), 400
 
    uploaded = request.files["file"]
    if uploaded.filename == "":
        return jsonify({"error": "Nom de fichier vide"}), 400
 
    hostname = request.form.get("hostname", "unknown")
 
    # --- Creation du dossier de cas ---
    case_id = generate_case_id(hostname)
    case_dir = CASES_DIR / case_id
    case_dir.mkdir(parents=True, exist_ok=True)
 
    # --- Sauvegarde du ZIP ---
    zip_filename = secure_filename(uploaded.filename) or "upload.zip"
    zip_path = case_dir / zip_filename
    uploaded.save(str(zip_path))
 
    # --- Validation securite du ZIP ---
    safe, reason = is_safe_zip(zip_path)
    if not safe:
        # On nettoie le cas rejete
        shutil.rmtree(case_dir, ignore_errors=True)
        return jsonify({"error": f"ZIP rejete : {reason}"}), 400
 
    # --- Decompression securisee ---
    evidence_root = case_dir / "evidence"
    try:
        safe_extract(zip_path, evidence_root)
    except Exception as e:
        shutil.rmtree(case_dir, ignore_errors=True)
        return jsonify({"error": f"Echec decompression : {e}"}), 500
 
    # --- Localisation des CSV ---
    evidence_dir = find_evidence_dir(evidence_root)
    csv_count = len(list(evidence_dir.glob("*.csv")))
    if csv_count == 0:
        return jsonify({
            "error": "Aucun CSV trouve dans le ZIP",
            "case_id": case_id,
        }), 400
 
    # --- Lancement du moteur de regles ---
    analysis = run_rules_engine(evidence_dir, case_dir)
 
    if not analysis.get("success") or not analysis.get("findings_path"):
        return jsonify({
            "case_id": case_id,
            "status": "uploaded_but_analysis_failed",
            "csv_count": csv_count,
            "error": analysis.get("error", "Analyse echouee"),
            "stderr": analysis.get("stderr_tail", ""),
        }), 500
 
    # --- Comptage des findings ---
    findings_count = count_findings(analysis["findings_path"])

    # --- Correlation deterministe (Principe IRFlow) sur les findings avec hits ---
    correlations_url = None
    correlation_summary = None
    raw_findings_path = analysis.get("raw_findings_path")
    if raw_findings_path:
        correlation = run_correlation_engine(raw_findings_path, case_dir)
        if correlation.get("success") and correlation.get("correlations_path"):
            correlations_url = f"/cases/{case_id}/correlations"
            try:
                corr_data = json.loads(correlation["correlations_path"].read_text(encoding="utf-8"))
                correlation_summary = corr_data.get("correlation_summary")
            except Exception:
                pass

    # --- Reponse ---
    return jsonify({
        "case_id": case_id,
        "status": "analyzed",
        "hostname": hostname,
        "csv_count": csv_count,
        "findings_count": findings_count,
        "findings_url": f"/cases/{case_id}/findings",
        "correlations_url": correlations_url,
        "correlation_summary": correlation_summary,
        "time": datetime.now().isoformat(),
    }), 200
 
 
@app.route("/cases", methods=["GET"])
def list_cases():
    cases = []
    for case_dir in sorted(CASES_DIR.iterdir(), reverse=True):
        if not case_dir.is_dir():
            continue
        findings_path = case_dir / "findings.json"
        cases.append({
            "case_id": case_dir.name,
            "has_findings": findings_path.exists(),
            "findings_count": count_findings(findings_path) if findings_path.exists() else 0,
        })
    return jsonify({"cases": cases, "total": len(cases)})
 
 
@app.route("/cases/<case_id>/findings", methods=["GET"])
def get_findings(case_id):
    safe_id = secure_filename(case_id)
    findings_path = CASES_DIR / safe_id / "findings.json"
    if not findings_path.exists():
        return jsonify({"error": f"Findings introuvables pour {safe_id}"}), 404
    data = json.loads(findings_path.read_text(encoding="utf-8"))
    return jsonify(data)


@app.route("/cases/<case_id>/correlations", methods=["GET"])
def get_correlations(case_id):
    safe_id = secure_filename(case_id)
    correlations_path = CASES_DIR / safe_id / "correlations.json"
    if not correlations_path.exists():
        return jsonify({"error": f"Correlations introuvables pour {safe_id}"}), 404
    data = json.loads(correlations_path.read_text(encoding="utf-8"))
    return jsonify(data)
 
 
# =============================================================================
# Lancement
# =============================================================================
 
if __name__ == "__main__":
    print("=" * 60)
    print(" DFIR Central Server (Brique 2)")
    print("=" * 60)
    print(f" Cases dir    : {CASES_DIR}")
    print(f" Analyzer dir : {ANALYZER_DIR}")
    print(f" Max ZIP size : {MAX_ZIP_SIZE // (1024*1024)} Mo")
    print("=" * 60)
    print(" Endpoints :")
    print("   GET  /health")
    print("   POST /upload")
    print("   GET  /cases")
    print("   GET  /cases/<id>/findings")
    print("   GET  /cases/<id>/correlations")
    print("=" * 60)
    app.run(host="0.0.0.0", port=5000, debug=True)
 