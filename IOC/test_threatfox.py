"""
Test du pipeline IOC avec des IOC malveillants RÉELS de ThreatFox.
=================================================================
Principe : on récupère des IOC à verdict connu (malware actif),
on les injecte dans de faux CSV, on passe le pipeline dessus,
et on vérifie que le scoring les classe correctement.

Si un IOC que ThreatFox et la communauté considèrent malveillant
ressort 'clean' dans notre pipeline → faiblesse de scoring trouvée.

Usage :
    python test_threatfox.py
    (nécessite VT_API_KEY dans .env ou l'environnement)
"""
import os
import sys
import json
import time
import csv
import tempfile
import shutil
import subprocess

try:
    import requests
except ImportError:
    sys.exit("pip install requests")

# ---------------------------------------------------------------------------
# ÉTAPE A : récupérer des IOC frais de ThreatFox
# ---------------------------------------------------------------------------
import os
import sys
import json
import subprocess

def fetch_threatfox_iocs(csv_path="threatfox_recent.csv", max_per_type=5):
    """Lit les IOC depuis le dump CSV quotidien de ThreatFox.
    Pas d'API, pas de clé, pas de problème réseau.
    
    Format du CSV ThreatFox :
      col 0: first_seen_utc
      col 1: ioc_id
      col 2: ioc_value         <- l'IOC lui-même
      col 3: ioc_type           <- "domain", "sha256_hash", "ip:port", "url"
      col 7: malware_printable  <- nom lisible du malware
      col 9: confidence_level   <- 0-100
    
    Piège : chaque cellule est précédée d'un espace après la virgule,
    d'où skipinitialspace=True pour que csv.reader les ignore.
    """
    import csv as csvmod
    print(f"[1/4] Lecture des IOC depuis {csv_path}...")

    if not os.path.exists(csv_path):
        print(f"[!] Fichier {csv_path} introuvable.")
        print(f"    Télécharge-le d'abord :")
        print(f'    curl.exe -s -o {csv_path} '
              f'"https://threatfox.abuse.ch/export/csv/recent/"')
        sys.exit(1)

    hashes, ips, domains = [], [], []

    with open(csv_path, encoding="utf-8") as f:
        for row in csvmod.reader(f, skipinitialspace=True):
            if not row or row[0].strip().startswith("#"):
                continue
            try:
                value = row[2].strip()
                ioc_type = row[3].strip()
                malware = row[7].strip()
                confidence = int(row[9].strip())
            except (IndexError, ValueError):
                continue

            if confidence < 75:
                continue

            if ioc_type == "sha256_hash" and len(hashes) < max_per_type:
                hashes.append({"value": value, "malware": malware,
                               "confidence": confidence})

            elif ioc_type == "ip:port" and len(ips) < max_per_type:
                ip = value.split(":")[0]
                ips.append({"value": ip, "malware": malware,
                            "confidence": confidence})

            elif ioc_type == "domain" and len(domains) < max_per_type:
                domains.append({"value": value, "malware": malware,
                                "confidence": confidence})

            elif ioc_type == "url" and len(domains) < max_per_type:
                try:
                    host = value.split("//")[1].split("/")[0].split(":")[0]
                    domains.append({"value": host, "url": value,
                                    "malware": malware, "confidence": confidence})
                except IndexError:
                    continue

    print(f"      Récupérés : {len(hashes)} hashes, "
          f"{len(ips)} IP, {len(domains)} domaines")
    return hashes, ips, domains
    
# ---------------------------------------------------------------------------
# ÉTAPE B : fabriquer de faux CSV d'evidence contenant ces IOC
# ---------------------------------------------------------------------------
def create_fake_evidence(tmpdir, hashes, ips, domains):
    """Crée des CSV minimaux que le pipeline sait lire."""
    print(f"[2/4] Création des faux CSV dans {tmpdir}")

    with open(os.path.join(tmpdir, "Sysmon_ProcessCreation.csv"),
              "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["TimeCreated", "Image", "CommandLine", "Hashes"])
        for h in hashes:
            w.writerow(["2026-08-24 12:00:00",
                         f"C:\\malware\\{h['malware']}.exe",
                         f"{h['malware']}.exe",
                         f"SHA256={h['value']}"])

    with open(os.path.join(tmpdir, "Sysmon_NetworkConnections.csv"),
              "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["TimeCreated", "Image", "User", "Protocol",
                     "SourceIp", "SourcePort",
                     "DestinationIp", "DestinationPort", "DestHostname"])
        for ip in ips:
            w.writerow(["2026-08-24 12:00:00",
                         "C:\\malware\\beacon.exe", "VICTIM\\user",
                         "tcp", "192.168.1.10", "49152",
                         ip["value"], "443", ""])

    with open(os.path.join(tmpdir, "Sysmon_DNSQueries.csv"),
              "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["TimeCreated", "Image", "QueryName",
                     "QueryStatus", "QueryResults"])
        for d in domains:
            w.writerow(["2026-08-24 12:00:00",
                         "C:\\malware\\dropper.exe",
                         d["value"], "0", "-"])

    print(f"      3 CSV créés")


# ---------------------------------------------------------------------------
# ÉTAPE C : lancer le pipeline sur ces faux CSV
# ---------------------------------------------------------------------------
def run_pipeline(tmpdir):
    """Importe et lance le pipeline sur le dossier temporaire."""
    print("[3/4] Lancement du pipeline sur les IOC ThreatFox...")
    from ioc_pipeline import IOCPipeline
    output = os.path.join(tmpdir, "iocs_test.json")
    pipeline = IOCPipeline()
    pipeline.run(tmpdir, output=output)
    return json.load(open(output, encoding="utf-8"))


# ---------------------------------------------------------------------------
# ÉTAPE D : vérifier les résultats
# ---------------------------------------------------------------------------
def verify_results(results, hashes, ips, domains):
    """Chaque IOC ThreatFox (malveillant connu) doit sortir >= suspicious."""
    print("\n[4/4] Vérification des résultats")
    print("=" * 70)

    passed, failed, skipped = 0, 0, 0
    acceptable = ("critical", "high", "suspicious")

    result_map = {r["value"]: r for r in results}

    all_test_iocs = []
    for h in hashes:
        all_test_iocs.append(("hash", h["value"], h["malware"], h["confidence"]))
    for ip in ips:
        all_test_iocs.append(("ip", ip["value"], ip["malware"], ip["confidence"]))
    for d in domains:
        all_test_iocs.append(("domain", d["value"], d["malware"], d["confidence"]))

    for ioc_type, value, malware, conf in all_test_iocs:
        r = result_map.get(value)
        if not r:
            print(f"  [SKIP] {ioc_type:6s} {value[:45]:45s} "
                  f"(absent du resultat — filtre ?)")
            skipped += 1
            continue

        score = r.get("score", "?")
        mal = r.get("malicious", 0)

        if score in acceptable:
            print(f"  [ OK ] {ioc_type:6s} {value[:45]:45s} "
                  f"-> {score:12s} (mal={mal}) [{malware}]")
            passed += 1
        elif score == "allowlisted":
            
            print(f"  [WARN] {ioc_type:6s} {value[:45]:45s} "
                  f"-> ALLOWLISTED ! [{malware}] conf={conf}")
            failed += 1
        elif score == "clean":
            
            print(f"  [FAIL] {ioc_type:6s} {value[:45]:45s} "
                  f"-> CLEAN (mal={mal}) [{malware}] conf={conf}")
            failed += 1
        else:
            print(f"  [????] {ioc_type:6s} {value[:45]:45s} "
                  f"-> {score} [{malware}]")
            skipped += 1

    print("=" * 70)
    print(f"Résultat : {passed} OK / {failed} FAIL / {skipped} SKIP")

    if failed == 0:
        print("\n[+] SUCCES : aucun IOC malveillant classé 'clean' ou 'allowlisted'")
        print("    Le scoring du pipeline est cohérent avec ThreatFox.")
    else:
        print(f"\n[!] ATTENTION : {failed} IOC malveillant(s) mal classé(s)")
        print("    Investiguer le scoring ou les warninglists.")

    return passed, failed, skipped


# ---------------------------------------------------------------------------
# MAIN
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    
    csv_path = "threatfox_recent.csv"
    if not os.path.exists(csv_path):
        print(f"[0/4] {csv_path} introuvable, téléchargement depuis ThreatFox...")
        resp = requests.get("https://threatfox.abuse.ch/export/csv/recent/", timeout=30)
        resp.raise_for_status()
        with open(csv_path, "wb") as f:
            f.write(resp.content)

    hashes, ips, domains = fetch_threatfox_iocs(csv_path=csv_path, max_per_type=5)
    if not (hashes or ips or domains):
        sys.exit("Aucun IOC récupéré — vérifie le fichier CSV ou baisse le seuil de confiance")

   
    tmpdir = tempfile.mkdtemp(prefix="threatfox_test_")
    try:
        create_fake_evidence(tmpdir, hashes, ips, domains)
        results = run_pipeline(tmpdir)
        verify_results(results, hashes, ips, domains)
    finally:
        
        shutil.rmtree(tmpdir, ignore_errors=True)