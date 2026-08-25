import os
import pandas as pd
import re
import json



EXTRACTION_MAP = [
    ("Sysmon_DNSQueries.csv",        "QueryName",     IOCType.DOMAIN, "domain"),
    ("Sysmon_NetworkConnections.csv","DestHostname",  IOCType.DOMAIN, "domain"),
    ("Sysmon_NetworkConnections.csv","DestinationIp", IOCType.IP,     "ip"),
    ("File_Hashes.csv",              "SHA256",        IOCType.HASH,   "hash_raw"),
    ("Process_Tree.csv",             "SHA256",        IOCType.HASH,   "hash_raw"),
    ("Sysmon_ProcessCreation.csv",   "Hashes",        IOCType.HASH,   "hash_field"),
    ("Sysmon_ImageLoaded.csv",       "Hashes",        IOCType.HASH,   "hash_field"),
]

class IOCExtractor:

    RE_SHA256 = re.compile(r'\b[a-fA-F0-9]{64}\b')

    def extract(self, evidence_dir: str) -> dict[str, dict[str, list[str]]]:
        store = {"ips": {}, "domains": {}, "hashes": {}}

        for csv_name, column, ioc_type, mode in EXTRACTION_MAP:
            path = os.path.join(evidence_dir, csv_name)
            if not os.path.exists(path):
                continue

            df = pd.read_csv(path, dtype=str, keep_default_na=False,
                             encoding="utf-8-sig", on_bad_lines="skip")
            if column not in df.columns:
                print(f"[!] {csv_name}: colonne '{column}' absente, ignorée")
                continue

            for raw in df[column]:
                raw = (raw or "").strip()
                if not raw:
                    continue
                for value in self._parse(raw, mode):
                    bucket = {"ip": "ips", "domain": "domains",
                              "hash": "hashes", "hash_raw": "hashes",
                              "hash_field": "hashes"}[mode]
                    store[bucket].setdefault(value, [])
                    if csv_name not in store[bucket][value]:
                        store[bucket][value].append(csv_name)
        return store

    def _parse(self, raw: str, mode: str) -> list[str]:
        """Transforme une cellule brute en 0..N valeurs propres selon le mode."""
        if mode == "domain":
            return [raw.lower().rstrip(".")]
        if mode == "ip":
            return [raw.strip()]
        if mode == "hash_raw":
            return [raw.lower()] if self.RE_SHA256.fullmatch(raw) else []
        if mode == "hash_field":
            return [h.lower() for h in self.RE_SHA256.findall(raw)]
        return []