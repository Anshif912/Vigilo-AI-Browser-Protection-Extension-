"""
VIGILO Official Domain Intelligence Layer (v4.3.2)

Provides brand → official-domain registry lookups.

Design principles:
  - No hardcoded URL exceptions.
  - Brand-to-domain mapping only.
  - Produces POSITIVE/NEGATIVE/UNKNOWN signal states.
  - A match here is STRONG CONTRADICTORY EVIDENCE against phishing.
  - Absence of a match is UNKNOWN, not NEGATIVE.
"""

from __future__ import annotations
import re
import tldextract
import urllib.parse
from typing import Dict, Any, Optional


# ============================================================
# OFFICIAL BRAND REGISTRY
# Maps brand_key → set of official registered domains and
# their confirmed subdomain prefixes.
#
# Rules:
#   - Only add domains you can verify as officially operated.
#   - Do NOT add domains purely to suppress false positives.
#   - Do NOT add country-TLD variants unless you can confirm.
# ============================================================

OFFICIAL_BRAND_REGISTRY: Dict[str, Dict] = {
    "iana": {
        "registered_domains": {
            "example.com", "example.org", "example.net", "example.edu", "iana.org"
        },
        "confirmed_subdomain_prefixes": {
            "www"
        },
        "aliases": [],
    },
    "google": {
        "registered_domains": {
            "google.com", "gmail.com", "youtube.com",
            "google.co.in", "google.co.uk", "google.de",
            "google.fr", "google.co.jp", "google.ca",
            "google.com.au", "google.com.br", "google.es",
            "google.it", "google.co.kr", "google.ru",
            "googleapis.com", "googleusercontent.com",
            "googleadservices.com", "googletagmanager.com",
            "googlesyndication.com",
        },
        "confirmed_subdomain_prefixes": {
            "accounts", "mail", "drive", "myaccount", "support",
            "play", "cloud", "developers", "maps", "news",
            "translate", "analytics", "ads", "tagmanager",
        },
        "aliases": ["g00gle", "go0gle", "g0ogle", "g00g1e"],
    },
    "paypal": {
        "registered_domains": {
            "paypal.com", "paypal-objects.com",
        },
        "confirmed_subdomain_prefixes": {
            "www", "history", "developer", "c", "t", "checkout",
        },
        "aliases": ["paypa1", "payp4l", "payp@l"],
    },
    "microsoft": {
        "registered_domains": {
            "microsoft.com", "live.com", "outlook.com",
            "office.com", "microsoftonline.com", "office365.com",
            "skype.com", "xbox.com", "windows.com", "azure.com",
            "azureedge.net", "msecnd.net", "bing.com",
            "visualstudio.com", "github.com",
            "githubusercontent.com",
        },
        "confirmed_subdomain_prefixes": {
            "login", "portal", "account", "support", "myaccount",
            "manage", "learn", "docs", "go", "aka",
        },
        "aliases": ["micr0s0ft", "microsofl", "microsofft"],
    },
    "apple": {
        "registered_domains": {
            "apple.com", "icloud.com", "itunes.com", "mzstatic.com",
            "cdn-apple.com",
        },
        "confirmed_subdomain_prefixes": {
            "id", "icloud", "support", "developer", "store", "music",
        },
        "aliases": ["app1e", "appl3", "aapple"],
    },
    "github": {
        "registered_domains": {
            "github.com", "githubusercontent.com", "github.io",
            "githubassets.com", "githubstatus.com",
        },
        "confirmed_subdomain_prefixes": {
            "gist", "raw", "pages", "help", "docs", "desktop",
            "api", "codeload",
        },
        "aliases": ["githb", "gthub", "githubb"],
    },
    "amazon": {
        "registered_domains": {
            "amazon.com", "amazon.co.uk", "amazon.de",
            "amazon.co.jp", "amazon.fr", "amazon.in",
            "amazon.ca", "amazon.com.au", "amazon.com.br",
            "amazonaws.com", "media-amazon.com",
            "ssl-images-amazon.com", "cloudfront.net",
        },
        "confirmed_subdomain_prefixes": {
            "www", "s3", "console", "aws", "signin",
        },
        "aliases": ["amaz0n", "arnazon", "arnaz0n"],
    },
    "facebook": {
        "registered_domains": {
            "facebook.com", "fb.com", "fbcdn.net",
            "instagram.com", "whatsapp.com", "messenger.com",
            "oculus.com", "meta.com",
        },
        "confirmed_subdomain_prefixes": {
            "www", "m", "developers", "business", "help",
        },
        "aliases": ["faceb00k", "facebock", "faceboook"],
    },
    "twitter": {
        "registered_domains": {
            "twitter.com", "x.com", "t.co", "twimg.com",
        },
        "confirmed_subdomain_prefixes": {
            "www", "api", "mobile", "help",
        },
        "aliases": ["tw1tter", "twi11er"],
    },
    "instagram": {
        "registered_domains": {
            "instagram.com", "cdninstagram.com",
        },
        "confirmed_subdomain_prefixes": {"www"},
        "aliases": ["1nstagram", "instagramm"],
    },
    "netflix": {
        "registered_domains": {
            "netflix.com", "nflxso.net", "nflximg.com",
            "nflxvideo.net", "nflxext.com",
        },
        "confirmed_subdomain_prefixes": {"www", "help"},
        "aliases": ["netfl1x", "netf1ix", "nnetflix"],
    },
    "ollama": {
        "registered_domains": {"ollama.com", "ollama.ai"},
        "confirmed_subdomain_prefixes": {"www"},
        "aliases": ["o1lama", "ollarna"],
    },
    "huggingface": {
        "registered_domains": {"huggingface.co"},
        "confirmed_subdomain_prefixes": {"www", "api"},
        "aliases": ["huggingf4ce"],
    },
    "sbi": {
        "registered_domains": {
            "sbi.co.in", "statebankofindia.com",
            "onlinesbi.sbi", "sbi.co",
        },
        "confirmed_subdomain_prefixes": {
            "retail", "corporate", "mops",
        },
        "aliases": ["sbi-kyc", "sbi-net"],
    },
    "openai": {
        "registered_domains": {
            "openai.com", "chatgpt.com", "oaistatic.com",
        },
        "confirmed_subdomain_prefixes": {
            "api", "platform", "auth", "cdn",
        },
        "aliases": ["0penai", "openai-chat"],
    },
    "cloudflare": {
        "registered_domains": {
            "cloudflare.com", "cloudflaressl.com",
            "cloudflarestatus.com", "cloudflare.net",
        },
        "confirmed_subdomain_prefixes": {
            "www", "dash", "blog", "community",
        },
        "aliases": ["c1oudflare"],
    },
    "render": {
        "registered_domains": {
            "render.com",
        },
        "confirmed_subdomain_prefixes": {
            "www", "dashboard", "docs", "status", "api", "community",
        },
        "aliases": ["rendr", "r3nder"],
    },
}


class OfficialDomainIntel:
    """
    Resolves a URL against the official brand registry.

    Returns a structured result with signal states:
      is_official_domain     : bool   — registered domain is in official registry
      official_domain_match  : bool   — exact registered domain match
      official_subdomain_match: bool  — subdomain is a confirmed official subdomain
      brand_owner            : str|None — which brand owns this domain
      domain_relationship    : str    — one of: OFFICIAL, IMPERSONATION, UNRELATED, UNKNOWN
      impersonation_similarity: float — 0.0–1.0 visual similarity score for brand aliases
    """

    @staticmethod
    def analyze(url: str) -> Dict[str, Any]:
        result = {
            "is_official_domain":      False,
            "official_domain_match":   False,
            "official_subdomain_match": False,
            "brand_owner":             None,
            "domain_relationship":     "UNKNOWN",
            "impersonation_similarity": 0.0,
            "detected_brand_in_url":   None,
        }

        if not url:
            return result

        try:
            norm = url.lower().strip()
            if "://" not in norm:
                norm = "http://" + norm

            ext = tldextract.extract(norm)
            registered_domain = ext.registered_domain or ""
            subdomain         = ext.subdomain or ""
            domain_name       = ext.domain or ""

            parsed = urllib.parse.urlparse(norm)
            path   = parsed.path or ""

        except Exception:
            return result

        # ---- 1. Check exact registered domain match ----
        for brand, data in OFFICIAL_BRAND_REGISTRY.items():
            if registered_domain in data["registered_domains"]:
                result["is_official_domain"]     = True
                result["official_domain_match"]  = True
                result["brand_owner"]            = brand
                result["domain_relationship"]    = "OFFICIAL"

                # Check if subdomain is also confirmed
                if subdomain:
                    sd_parts = subdomain.split(".")
                    # Any subdomain label matches a confirmed prefix
                    if any(p in data["confirmed_subdomain_prefixes"] for p in sd_parts):
                        result["official_subdomain_match"] = True

                return result

        # ---- 2. Check visual similarity / impersonation ----
        # Look for brand tokens in domain name, registered domain, or subdomain
        host_parts = f"{subdomain}.{domain_name}".lower().strip(".")
        full_host  = f"{host_parts}.{ext.suffix}".strip(".")

        best_sim   = 0.0
        best_brand = None
        for brand, data in OFFICIAL_BRAND_REGISTRY.items():
            # Direct brand token presence
            if brand in host_parts:
                # Brand token present but domain is NOT official → impersonation
                sim = OfficialDomainIntel._brand_string_similarity(brand, domain_name)
                if sim > best_sim:
                    best_sim = sim
                    best_brand = brand

            # Alias/lookalike patterns
            for alias in data.get("aliases", []):
                if alias in host_parts:
                    if 0.9 > best_sim:
                        best_sim   = 0.9
                        best_brand = brand

        if best_brand is not None and best_sim > 0:
            result["detected_brand_in_url"]    = best_brand
            result["impersonation_similarity"] = best_sim
            if best_sim >= 0.5:
                result["domain_relationship"] = "IMPERSONATION"
            else:
                result["domain_relationship"] = "UNRELATED"
        else:
            result["domain_relationship"] = "UNRELATED"

        return result

    @staticmethod
    def _brand_string_similarity(brand: str, domain: str) -> float:
        """
        Simple token overlap similarity between brand name and domain string.
        Returns 0.0–1.0. Not edit distance — just overlap ratio.
        """
        if not brand or not domain:
            return 0.0
        # Count matching characters in order
        brand_set  = set(brand)
        domain_set = set(domain.replace("-", "").replace("_", ""))
        overlap    = len(brand_set & domain_set)
        return overlap / max(len(brand_set), 1)

    @staticmethod
    def is_auth_path_on_official_domain(url: str) -> bool:
        """
        Returns True if:
          - The URL's registered domain is official, AND
          - The path contains an authentication keyword (/login, /signin, etc.)
        This combination must be treated as SAFE, not as a phishing escalation.
        """
        result = OfficialDomainIntel.analyze(url)
        if not result["official_domain_match"]:
            return False

        try:
            norm = url.lower().strip()
            if "://" not in norm:
                norm = "http://" + norm
            parsed = urllib.parse.urlparse(norm)
            path = parsed.path.lower()
        except Exception:
            return False

        AUTH_PATHS = {
            "/login", "/signin", "/sign-in", "/auth",
            "/oauth", "/verify", "/account", "/accounts",
            "/password", "/forgot", "/reset", "/2fa",
            "/security", "/checkout", "/payment",
        }
        for auth_path in AUTH_PATHS:
            if path.startswith(auth_path) or f"{auth_path}/" in path:
                return True
        return False
