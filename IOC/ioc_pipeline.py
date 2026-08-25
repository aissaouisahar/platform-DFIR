"""
Brique 4 — Pipeline IOC 
======================================
"""

from __future__ import annotations

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

import os
import re
import json
import time
import base64
import argparse
import ipaddress
from urllib.parse import urlparse
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from typing import Optional
from warninglists import WarninglistManager

try:
    import requests
except ImportError:
    requests = None

try:
    import pandas as pd
except ImportError:
    raise SystemExit("pandas requis : pip install pandas")

try:
    import tldextract
    _TLD = tldextract.TLDExtract(suffix_list_urls=())
except ImportError:
    _TLD = None  


# =====================================================================
# CONFIGURATION AU NIVEAU MODULE
# =====================================================================


EXTRACTION_MAP = [
    ("Sysmon_DNSQueries.csv",         "QueryName",     "domain"),
    ("Sysmon_NetworkConnections.csv", "DestHostname",  "domain"),
    ("Sysmon_NetworkConnections.csv", "DestinationIp", "ip"),
    ("DNS_Cache.csv",                 "Entry",         "domain"),  
    ("File_Hashes.csv",               "SHA256",        "hash_raw"),
    ("Process_Tree.csv",              "SHA256",        "hash_raw"),
    ("Sysmon_ProcessCreation.csv",    "Hashes",        "hash_field"),
    ("Sysmon_ImageLoaded.csv",        "Hashes",        "hash_field"),
    ("Sysmon_DNSQueries.csv",       "QueryResults",  "dns_results"),  
    ("Sysmon_ProcessCreation.csv",   "CommandLine",   "url"),
    ("Encoded_PowerShell.csv",   "DecodedCommand", "url"),
]

EXECUTION_EVIDENCE_CSVS = {"Process_Tree.csv", "Sysmon_ProcessCreation.csv"}


BUCKET_BY_MODE = {"ip": "ips", "domain": "domains",
                  "hash_raw": "hashes", "hash_field": "hashes",
                  "dns_results": "ips", "url": "urls"}

ALLOWLIST_CIDRS = [
    "185.199.108.0/22",
    "140.82.112.0/20",
    "13.107.0.0/16",
    "150.171.0.0/16",
    "204.79.197.0/24",
    "23.192.0.0/11",
    "2.16.0.0/13",
    "104.16.0.0/13",
    "172.64.0.0/13",
    "142.250.0.0/15",
    "172.217.0.0/16",
]
_ALLOWLIST_NETS = [ipaddress.ip_network(c) for c in ALLOWLIST_CIDRS]


DOMAIN_ALLOWLIST = (
    "microsoft.com", "windows.com", "windowsupdate.com", "microsoft.net",
    "msftconnecttest.com", "msftncsi.com", "office.com", "office.net",
    "live.com", "bing.com", "msn.com", "azure.com", "azureedge.net",
    "msedge.net", "e-msedge.net", "s-msedge.net", "dual-s-msedge.net",
    "trafficmanager.net", "onenote.net", "sfx.ms",
    "digicert.com", "verisign.com", "lencr.org", "letsencrypt.org",
    "akamai.net", "akamaiedge.net", "edgekey.net", "edgesuite.net",
    "google.com", "gstatic.com", "googleapis.com",
    "in-addr.arpa", "windows.net", "exp-tas.com",
)

URL_SHORTENERS = frozenset({
    "bit.ly", "goo.gl", "ow.ly", "s.id", "smarturl.it",
    "tiny.pl", "tinyurl.com", "x.co",
    "t.co", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly", "rb.gy",
})

FALLBACK_TLDS = frozenset({
    "com", "net", "org", "io", "co", "edu", "gov", "info", "biz", "xyz",
    "app", "dev", "cloud", "top", "me", "cc", "tv", "ru", "cn", "uk",
    "de", "fr", "tn", "eu", "us", "jp", "in", "br", "arpa", "ms",
})


# =====================================================================
# TYPES & MODELS
# =====================================================================

class IOCType(str, Enum):
    IP = "ip"
    DOMAIN = "domain"
    HASH = "hash"
    URL = "url"


class RiskScore(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    SUSPICIOUS = "suspicious"
    CLEAN = "clean"
    UNKNOWN = "unknown"          
    ALLOWLISTED = "allowlisted"  
    NOT_CHECKED = "not_checked"  


@dataclass
class IOC:
    value: str
    type: IOCType
    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0
    reputation: int = 0
    status: str = "pending"
    score: RiskScore = RiskScore.NOT_CHECKED
    source_csvs: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["type"] = self.type.value
        d["score"] = self.score.value
        return d


# =====================================================================
# MODULE 1 — EXTRACTION 
# =====================================================================

class IOCExtractor:
    RE_SHA256 = re.compile(r'\b[a-fA-F0-9]{64}\b')
    RE_IPV4 = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
    RE_URL = re.compile(r'\bhttps?://[^\s"\'<>)\]\\]+', re.IGNORECASE)

    def extract(self, evidence_dir: str) -> dict[str, dict[str, list[str]]]:
        if not os.path.isdir(evidence_dir):
            raise FileNotFoundError(
                f"Dossier evidence introuvable: {evidence_dir}")
        

        store = {"ips": {}, "domains": {}, "hashes": {}, "urls": {}}
        csv_lus = 0 

        
        signed_ms: set[str] = set()
        path = os.path.join(evidence_dir, "Sysmon_ImageLoaded.csv")
        if os.path.exists(path):
            df = pd.read_csv(path, dtype=str, keep_default_na=False,
                             encoding="utf-8-sig", on_bad_lines="skip")
            if {"Hashes", "Signed", "Signature"} <= set(df.columns):
                for _, row in df.iterrows():
                    if (row["Signed"].strip().lower() == "true"
                            and row["Signature"].strip().startswith("Microsoft")):
                        for h in self.RE_SHA256.findall(row["Hashes"]):
                            signed_ms.add(h.lower())
        store["_signed_ms"] = signed_ms  

        for csv_name, column, mode in EXTRACTION_MAP:
            path = os.path.join(evidence_dir, csv_name)
            if not os.path.exists(path):
                continue  
            try:
                df = pd.read_csv(path, dtype=str, keep_default_na=False,
                                 encoding="utf-8-sig", on_bad_lines="skip")
            except Exception as e:
                print(f"[!] Lecture impossible {csv_name}: {e}")
                continue
            if column not in df.columns:
                print(f"[!] {csv_name}: colonne '{column}' absente, ignorée")
                continue
            bucket = BUCKET_BY_MODE.get(mode)
            if bucket is None:
                print(f"[!] EXTRACTION_MAP: mode inconnu {mode!r} "
                      f"pour {csv_name}/{column} -> entrée ignorée "
                      f"(modes valides: {sorted(BUCKET_BY_MODE)})")
                continue
            csv_lus += 1   
            for raw in df[column]:
                raw = (raw or "").strip()
                if not raw:
                    continue
                for value in self._parse(raw, mode):
                    store[bucket].setdefault(value, [])
                    if csv_name not in store[bucket][value]:
                        store[bucket][value].append(csv_name)

        if csv_lus == 0:
            raise FileNotFoundError(
                f"Aucun CSV d'EXTRACTION_MAP trouvé dans {evidence_dir} — "
                f"mauvais dossier, ou collecte incomplète ?")
        print(f"      {csv_lus} source(s) CSV lue(s)")
        return store

    def _parse(self, raw: str, mode: str) -> list[str]:
        if mode == "domain":
            return [raw.lower().rstrip(".")]
        if mode == "ip":
            return [raw.strip()]
        if mode == "hash_raw":
            return [raw.lower()] if self.RE_SHA256.fullmatch(raw) else []
        if mode == "hash_field":
            return [h.lower() for h in self.RE_SHA256.findall(raw)]
        if mode == "dns_results":
            return self.RE_IPV4.findall(raw)
        if mode == "url":
            return [u.rstrip(".,;:!") for u in self.RE_URL.findall(raw)]
        
        return []


# =====================================================================
# MODULE 2 — FILTRAGE 
# =====================================================================

class IOCFilter:

    def __init__(self, warninglists_dir: str = "watchlists"):
        self.wl = WarninglistManager(warninglists_dir)
        print(self.wl.summary())   

    def is_valid_domain(self, s: str) -> bool:
        s = s.lower().strip().rstrip(".")
        if "." not in s or " " in s:
            return False
        for part in s.split("."):
            if not part or not all(c.isalnum() or c == "-" for c in part):
                return False
        if _TLD is not None:
            ext = _TLD(s)
            return bool(ext.suffix) and bool(ext.domain)
        return s.rsplit(".", 1)[-1] in FALLBACK_TLDS

    def is_private_ip(self, ip: str) -> bool:
        try:
            a = ipaddress.ip_address(ip)
            return (a.is_private or a.is_loopback or a.is_multicast
                    or a.is_reserved or a.is_link_local or a.is_unspecified)
        except ValueError:
            return True 

    def is_allowlisted_ip(self, ip: str) -> bool:
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(a in net for net in _ALLOWLIST_NETS)

    def is_allowlisted_domain(self, domain: str) -> bool:
        d = domain.lower()
        return any(d == a or d.endswith("." + a) for a in DOMAIN_ALLOWLIST)

    def build_iocs(self, found: dict) -> list[IOC]:
        iocs: list[IOC] = []
        dropped = 0

        # ---------- IP ----------
        for ip, srcs in found["ips"].items():
            if self.is_private_ip(ip):
                continue
            ioc = IOC(ip, IOCType.IP, source_csvs=srcs)
            self._apply_wl(ioc, self.wl.check_ip(ip))
            iocs.append(ioc)

        # ---------- Domaines ----------
        for dom, srcs in found["domains"].items():
            if not self.is_valid_domain(dom):
                continue
            ioc = IOC(dom, IOCType.DOMAIN, source_csvs=srcs)
            self._apply_wl(ioc, self.wl.check_domain(dom))
            iocs.append(ioc)

        # ---------- Hashes ----------
        for h, srcs in found["hashes"].items():
            hit = self.wl.check_hash(h)
            if hit and hit[0] == "drop":
                dropped += 1
                continue

            if h in found.get("_signed_ms", set()):
                ioc = IOC(h, IOCType.HASH, source_csvs=srcs)
                ioc.tags.append("signed-microsoft")
                ioc.status = "allowlisted"
                ioc.score = RiskScore.ALLOWLISTED
                iocs.append(ioc)
                continue

            ioc = IOC(h, IOCType.HASH, source_csvs=srcs)
            self._apply_wl(ioc, hit)
            iocs.append(ioc)

        # ---------- URLs ----------
        for u, srcs in found.get("urls", {}).items():
            ioc = IOC(u, IOCType.URL, source_csvs=srcs)
            try:
                host = urlparse(u).hostname or ""
            except ValueError:
                host = ""
            self._apply_wl(ioc, self.wl.check_domain(host) if host else None)
            if host and self.is_url_shortener(host) \
                    and "url_shortener" not in ioc.tags:
                ioc.tags.append("url_shortener")
            iocs.append(ioc)

        if dropped:
            print(f"      {dropped} hash(es) 'drop' (fichier vide / FP connus)")
        return iocs

    @staticmethod
    def _apply_wl(ioc: IOC, hit):
        
        if not hit:
            return
        action, tag = hit
        ioc.tags.append(tag)
        if action == "allowlist":
            ioc.status = "allowlisted"        
            ioc.score = RiskScore.ALLOWLISTED
        elif action in ("popular", "test_artifact"):
            ioc.status = "skipped_" + action 

    def is_url_shortener(self, domain: str) -> bool:
        d = domain.lower().rstrip(".")
        return d in URL_SHORTENERS or any(d.endswith("." + s) for s in URL_SHORTENERS)

# =====================================================================
# MODULE 3 — VIRUSTOTAL 
# =====================================================================

class VirusTotalClient:
    BASE = "https://www.virustotal.com/api/v3"
    ENDPOINT = {IOCType.IP: "ip_addresses",
                IOCType.DOMAIN: "domains",
                IOCType.HASH: "files",
                IOCType.URL: "urls"}
    MIN_INTERVAL = 15.5      
    MAX_RETRIES = 3
    DEFINITIVE = ("checked", "unknown")
    CACHE_TTL_DAYS = 30      

    def __init__(self, api_key: Optional[str] = None,
                 cache_file: str = "vt_cache.json",
                 max_requests: int = 100):
      
        self.api_key = api_key if api_key is not None else os.environ.get("VT_API_KEY", "")
        self.cache_file = cache_file
        self.cache = self._load_cache()
        self.dry_run = not bool(self.api_key)
        self.max_requests = max_requests   
        self.requests_used = 0
        self._last_call = 0.0              

    def _load_cache(self) -> dict:
        if os.path.exists(self.cache_file):
            try:
                return json.load(open(self.cache_file, encoding="utf-8"))
            except (json.JSONDecodeError, OSError):
                return {}
        return {}

    def _save_cache(self):
        try:
            json.dump(self.cache, open(self.cache_file, "w", encoding="utf-8"),
                      indent=2)
        except OSError as e:
            print(f" Sauvegarde cache impossible: {e}")

    def _cache_fresh(self, entry: dict) -> bool:
        ts = entry.get("checked_at")
        if not ts:
            return True  
        try:
            age = datetime.now(timezone.utc) - datetime.fromisoformat(ts)
            return age.days < self.CACHE_TTL_DAYS
        except ValueError:
            return True

    def _throttle(self):

        elapsed = time.time() - self._last_call
        if elapsed < self.MIN_INTERVAL:
            time.sleep(self.MIN_INTERVAL - elapsed)
        self._last_call = time.time()

    def lookup(self, ioc: IOC) -> dict:
        entry = self.cache.get(ioc.value)
        if entry and entry.get("status") in self.DEFINITIVE and self._cache_fresh(entry):
            return entry
        if self.dry_run:
            return {"status": "not_checked", "reason": "pas de cle API"}
        if requests is None:
            return {"status": "error", "reason": "module requests absent"}
        if self.requests_used >= self.max_requests:
            return {"status": "not_checked", "reason": "budget epuise"}
        self._throttle()
        self.requests_used += 1
        if ioc.type == IOCType.URL:
            ioc_id = base64.urlsafe_b64encode(ioc.value.encode()).decode().rstrip("=")
        else:
            ioc_id = ioc.value
        url = f"{self.BASE}/{self.ENDPOINT[ioc.type]}/{ioc_id}"
        result = self._request_with_retry(url)
        result["checked_at"] = datetime.now(timezone.utc).isoformat()
        if result.get("status") in self.DEFINITIVE: 
            self.cache[ioc.value] = result
        return result
    
    def _request_with_retry(self, url: str) -> dict:
        for attempt in range(1, self.MAX_RETRIES + 1):
            try:
                r = requests.get(url, headers={"x-apikey": self.api_key},
                                 timeout=20)
            except requests.RequestException as e:
                return {"status": "error", "reason": str(e)}
            if r.status_code == 200:
                attrs = r.json().get("data", {}).get("attributes", {})
                stats = attrs.get("last_analysis_stats", {})
                return {"status": "checked",
                        "malicious": stats.get("malicious", 0),
                        "suspicious": stats.get("suspicious", 0),
                        "harmless": stats.get("harmless", 0),
                        "undetected": stats.get("undetected", 0),
                        "reputation": attrs.get("reputation", 0)}
            if r.status_code == 404:
                return {"status": "unknown", "reason": "jamais vu par VT"}
            if r.status_code == 401:
                return {"status": "error", "reason": "cle API invalide (401)"}
            if r.status_code == 429:

                wait = self.MIN_INTERVAL * attempt
                print(f"    [429] attente {wait:.0f}s "
                      f"(essai {attempt}/{self.MAX_RETRIES})")
                time.sleep(wait)
                continue
            return {"status": "error", "reason": f"HTTP {r.status_code}"}
        return {"status": "rate_limited", "reason": "429 apres retries"}

    def close(self):
        self._save_cache()


# =====================================================================
# MODULE 3.1 — HASHLOOKUP (CIRCL)
# =====================================================================

class HashlookupClient:

    BASE = "https://hashlookup.circl.lu"

    def __init__(self, cache_file: str = "hashlookup_cache.json"):
        
        self.cache_file = cache_file
        self.cache = {}
        if os.path.exists(cache_file):
            try:
                self.cache = json.load(open(cache_file, encoding="utf-8"))
            except (json.JSONDecodeError, OSError):
                pass

    def lookup(self, sha256: str) -> dict:
        h = sha256.lower()
        if h in self.cache:
            return self.cache[h]
        if requests is None:
            return {"known": False, "reason": "requests absent"}
        try:
            r = requests.get(f"{self.BASE}/lookup/sha256/{h}", timeout=10)
        except requests.RequestException as e:
            return {"known": False, "reason": str(e)}   
        if r.status_code == 200:
            data = r.json()
            result = {"known": True,
                      "filename": data.get("FileName", ""),
                      "trust": data.get("hashlookup:trust", 0),
                      "source": data.get("source", "")}
        elif r.status_code == 404:
            result = {"known": False}    
        else:
            return {"known": False, "reason": f"HTTP {r.status_code}"}
        self.cache[h] = result           
        time.sleep(0.2)                  
        return result

    def close(self):
        try:
            json.dump(self.cache, open(self.cache_file, "w", encoding="utf-8"),
                      indent=2)
        except OSError:
            pass

# =====================================================================
# MODULE 4 — SCORING
# =====================================================================

class RiskScorer:
    @staticmethod
    def score(res: dict, ioc_type: IOCType = None) -> RiskScore:
        status = res.get("status")
        if status == "allowlisted":
            return RiskScore.ALLOWLISTED
        if status == "not_checked":
            return RiskScore.NOT_CHECKED
        if status in ("unknown", "error", "rate_limited"):
            return RiskScore.UNKNOWN

        mal = res.get("malicious", 0)
        sus = res.get("suspicious", 0)

        harmless = res.get("harmless", 0)
        total = mal + sus + harmless + res.get("undetected", 0)
        ratio = mal / total if total else 0  

        if mal >= 5 or ratio >= 0.25:
            return RiskScore.CRITICAL     
        if mal >= 3:
            return RiskScore.HIGH
        if mal >= 1 or sus >= 1:
            return RiskScore.SUSPICIOUS
        return RiskScore.CLEAN

# =====================================================================
# ORCHESTRATEUR (priorisation + budget)
# =====================================================================

class IOCPipeline:

    def __init__(self, api_key: Optional[str] = None, max_requests: int = 100):
        self.hashlookup = HashlookupClient()
        self.extractor = IOCExtractor()
        self.filter = IOCFilter()
        self.vt = VirusTotalClient(api_key, max_requests=max_requests)
        self.scorer = RiskScorer()

    # --- priorité ---
    #  1. domaines non-allowlistés (un C2 vit dans le DNS)
    #  2. IP non-allowlistées
    #  3. hashes vus dans ProcessCreation 
    #  4. hashes restants 
    @staticmethod
    def _priority(ioc: IOC) -> int:
        if ioc.status == "allowlisted":
            return 99  
        if ioc.type == IOCType.DOMAIN:
            return 0
        if ioc.type == IOCType.IP:
            return 1
        if "Sysmon_ProcessCreation.csv" in ioc.source_csvs:
            return 2
        return 3

    def run(self, evidence_dir: str, output: str = "iocs.json") -> list[IOC]:
        print(f"[1/4] Extraction depuis {evidence_dir}")
        found = self.extractor.extract(evidence_dir)

        print("[2/4] Filtrage")
        iocs = self.filter.build_iocs(found)
        n_allow = sum(1 for i in iocs if i.status == "allowlisted")
        print(f"      {len(iocs)} IOC ({n_allow} allowlistés, non envoyés à VT)")

        mode = "DRY-RUN (pas de clé)" if self.vt.dry_run else \
               f"VirusTotal ACTIF (budget {self.vt.max_requests} requêtes)"
        print(f"[3/4] Vérification — {mode}")

        ordered = sorted(iocs, key=self._priority)
        for i, ioc in enumerate(ordered, 1):
            if ioc.status == "allowlisted":
                continue  
            if ioc.type == IOCType.HASH and ioc.status == "pending":
                hl = self.hashlookup.lookup(ioc.value)
                if hl.get("known"):
                    ioc.tags.append("hashlookup-known")
                    if hl.get("filename"):
                        ioc.tags.append(f"file:{hl['filename'][:40]}")
                    if hl.get("trust"):
                        ioc.tags.append(f"trust:{hl['trust']}")
                    if not (set(ioc.source_csvs) & EXECUTION_EVIDENCE_CSVS):
                        ioc.status = "skipped_hashlookup"
                        ioc.score = RiskScore.ALLOWLISTED
                        continue

            res = self.vt.lookup(ioc)
            ioc.status = res.get("status", "?")
            ioc.malicious = res.get("malicious", 0)
            ioc.suspicious = res.get("suspicious", 0)
            ioc.harmless = res.get("harmless", 0)
            ioc.undetected = res.get("undetected", 0)
            ioc.reputation = res.get("reputation", 0)
            ioc.score = self.scorer.score(res)
            if any(t in ("url_shortener", "dyndns") for t in ioc.tags) \
                    and ioc.score in (RiskScore.CLEAN, RiskScore.UNKNOWN):
                ioc.score = RiskScore.SUSPICIOUS
            reason = res.get("reason", "")
            print(f"      [{i}/{len(ordered)}] {ioc.type.value:6s} "
                  f"{ioc.value[:40]:40s} -> {ioc.score.value}"
                  + (f"  ({reason})" if reason else ""))

        self.hashlookup.close()   
        self.vt.close()
        print(f"      Requêtes API réellement consommées : "
              f"{self.vt.requests_used}/{self.vt.max_requests}")

        print("[4/4] Écriture du rapport")
        report = [ioc.to_dict() for ioc in iocs]
        json.dump(report, open(output, "w", encoding="utf-8"),
                  indent=2, ensure_ascii=False)

        self._print_summary(iocs)
        print(f"\n[+] {len(iocs)} IOC écrits dans {output}")
        return iocs

    @staticmethod
    def _print_summary(iocs: list[IOC]):
        from collections import Counter
        by_score = Counter(i.score.value for i in iocs)
        print("\n=== Résumé par niveau de risque ===")
        for s in ("critical", "high", "suspicious", "clean",
                  "unknown", "allowlisted", "not_checked"):
            if by_score.get(s):
                print(f"    {s:12s}: {by_score[s]}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Brique 4 — pipeline IOC v2")
    ap.add_argument("evidence_dir")
    ap.add_argument("--max-requests", type=int, default=100,
                    help="budget max de requêtes VirusTotal (défaut 100 = ~26 min)")
    ap.add_argument("--no-vt", action="store_true",
                    help="forcer le dry-run même si VT_API_KEY est définie")
    ap.add_argument("--output", default="iocs.json")
    args = ap.parse_args()

    key = "" if args.no_vt else None
    IOCPipeline(api_key=key, max_requests=args.max_requests) \
        .run(args.evidence_dir, output=args.output)