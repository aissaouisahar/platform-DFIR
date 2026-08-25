"""
warninglists.py — Intégration misp-warninglists 
================================================================= """
from __future__ import annotations

import os
import json
import ipaddress
from typing import Optional


WARNINGLIST_CONFIG = {
    "cloudflare.json":      ("allowlist", "cloudflare"),
    "github.json":          ("allowlist", "github"),
    "akamai.json":          ("allowlist", "akamai"),
    "fastly.json":          ("allowlist", "fastly"),
    "google-gcp.json":      ("allowlist", "google-gcp"),
    "amazon-aws.json":      ("allowlist", "amazon-aws"),
    "microsoft.json":       ("allowlist", "microsoft"),
    "crl-hostname.json":    ("allowlist", "crl-ocsp"),
    "crl-ip.json":          ("allowlist", "crl-ocsp"),
    "captive-portals.json": ("allowlist", "captive-portal"),
    "cisco_top1000.json":   ("popular", "top1000"),
    "url-shortener.json":   ("watchlist", "url_shortener"),
    "dynamic-dns.json":     ("watchlist", "dyndns"),
    "empty-hashes.json":    ("drop", "empty-file"),
    "common-ioc-false-positive.json": ("drop", "known-fp"),
    "eicar.com.json":       ("test_artifact", "eicar"),
    "custom-allowlist.json": ("allowlist", "custom"),
    "microsoft-azure.json":       ("allowlist", "azure"),
    "microsoft-office365.json":   ("allowlist", "o365"),
}


ACTION_PRIORITY = {"drop": 0, "watchlist": 1, "test_artifact": 2,
                   "allowlist": 3, "popular": 4}


class WarninglistManager:

    def __init__(self, directory: str = "watchlists"):
        self.networks: list[tuple] = []   
        self.domains_exact: dict[str, tuple] = {}  
        self.domains_suffix: dict[str, tuple] = {}  
        self.hashes: dict[str, tuple] = {}
        self.loaded: list[str] = []      
        if os.path.isdir(directory):
            self._load_dir(directory)
        else:
            print(f"[warninglists] dossier '{directory}' absent -> "
                  f"aucune liste chargée (le pipeline reste fonctionnel)")

    def _load_dir(self, directory: str):
        for fname, (action, tag) in WARNINGLIST_CONFIG.items():
            path = os.path.join(directory, fname)
            if not os.path.exists(path):
                continue  
            try:
                                data = json.load(open(path, encoding="utf-8-sig"))
            except (OSError, json.JSONDecodeError) as e:
                print(f"[warninglists] {fname} illisible: {e}")
                continue
            entries = data.get("list", [])
            ltype = data.get("type", "string")
            attrs = data.get("matching_attributes", [])
            if ltype == "cidr":
                self._load_cidr(entries, action, tag)
            elif ltype == "hostname" or any(a in ("hostname", "domain")
                                            for a in attrs):
                self._load_domains(entries, action, tag)
            else:  
                for e in entries:
                    self.hashes.setdefault(e.lower(), (action, tag))
            self.loaded.append(f"{fname} v{data.get('version', '?')} "
                               f"({len(entries)} entrées, action={action})")

    def _load_cidr(self, entries, action, tag):
        for e in entries:
            try:
                self.networks.append(
                    (ipaddress.ip_network(e, strict=False), action, tag))
            except ValueError:
                continue  

    def _load_domains(self, entries, action, tag):
        for e in entries:
            e = e.lower().strip()
            if e.startswith("."):  
                self._keep_best(self.domains_suffix, e.lstrip("."),
                                action, tag)
            else:
                self._keep_best(self.domains_exact, e, action, tag)

    def _keep_best(self, store, key, action, tag):
        """Si deux listes contiennent la même entrée, la plus prioritaire
        gagne (watchlist bat popular : bit.ly top-1000 reste un shortener)."""
        old = store.get(key)
        if old is None or ACTION_PRIORITY[action] < ACTION_PRIORITY[old[0]]:
            store[key] = (action, tag)

    # ------------------------------------------------------------------
    # MATCHING
    # ------------------------------------------------------------------
    def check_ip(self, ip: str) -> Optional[tuple]:
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return None
        for net, action, tag in self.networks:
            if a in net:
                return (action, tag)
        return None

    def check_domain(self, domain: str) -> Optional[tuple]:
        d = domain.lower().rstrip(".")
        best = None

        parts = d.split(".")
        for i in range(len(parts) - 1):
            candidate = ".".join(parts[i:])
            hit = self.domains_exact.get(candidate)
            if hit:
                best = self._better(best, hit)
        
        for suffix, hit in self.domains_suffix.items():
            if d == suffix or d.endswith("." + suffix):
                best = self._better(best, hit)
        return best

    def check_hash(self, h: str) -> Optional[tuple]:
        return self.hashes.get(h.lower())

    @staticmethod
    def _better(current, candidate):
        if current is None:
            return candidate
        return candidate if (ACTION_PRIORITY[candidate[0]]
                             < ACTION_PRIORITY[current[0]]) else current


    
    def summary(self) -> str:
        lines = [f"  - {l}" for l in self.loaded] or ["  (aucune liste)"]
        return "Warninglists chargées :\n" + "\n".join(lines)
