import re
import tldextract
from typing import Dict, Any, List

class BrandIntel:
    # Dedicated protected brands database
    PROTECTED_BRANDS = {
        "google": {
            "official_domains": ["google.com", "gmail.com", "youtube.com", "google.co.in", "google.co.uk", "google.de", "google.fr", "googleapis.com", "googleusercontent.com"],
            "official_subdomains": ["accounts", "mail", "drive", "myaccount", "support", "play"],
            "known_aliases": ["g00gle", "go0gle", "g0ogle"]
        },
        "paypal": {
            "official_domains": ["paypal.com", "paypal-objects.com"],
            "official_subdomains": ["www", "history", "developer", "c", "t"],
            "known_aliases": ["paypa1", "paypl", "payp[a41]l"]
        },
        "microsoft": {
            "official_domains": ["microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com", "office365.com", "skype.com", "xbox.com", "windows.com", "azure.com"],
            "official_subdomains": ["login", "login.microsoftonline", "portal", "account", "support"],
            "known_aliases": ["micr0s0ft", "microsoft-security", "microsoft-login"]
        },
        "apple": {
            "official_domains": ["apple.com", "icloud.com", "itunes.com", "cdn-apple.com"],
            "official_subdomains": ["id", "icloud", "support", "developer"],
            "known_aliases": ["app1e", "apple-id", "icloud-login"]
        },
        "github": {
            "official_domains": ["github.com", "githubusercontent.com", "github.io"],
            "official_subdomains": ["gist", "raw", "pages", "help"],
            "known_aliases": ["githb", "github-login"]
        },
        "ollama": {
            "official_domains": ["ollama.com", "ollama.ai"],
            "official_subdomains": ["www"],
            "known_aliases": ["ollama-ai"]
        },
        "sbi": {
            "official_domains": ["sbi.co.in", "statebankofindia.com", "onlinesbi.sbi", "sbi.co"],
            "official_subdomains": ["retail", "corporate", "mops"],
            "known_aliases": ["sbi-kyc", "sbi-netbanking"]
        },
        "amazon": {
            "official_domains": ["amazon.com", "amazon.co.uk", "amazon.de", "amazon.co.jp", "amazon.fr", "amazon.in", "amazon.ca", "amazonaws.com", "media-amazon.com"],
            "official_subdomains": ["www", "s3", "console", "aws", "signin"],
            "known_aliases": ["amaz0n", "arnazon"]
        },
        "facebook": {
            "official_domains": ["facebook.com", "fb.com", "fbcdn.net", "meta.com"],
            "official_subdomains": ["www", "m", "developers", "business"],
            "known_aliases": ["faceb00k", "faceboook"]
        },
        "twitter": {
            "official_domains": ["twitter.com", "x.com", "t.co"],
            "official_subdomains": ["www", "api", "mobile"],
            "known_aliases": ["tw1tter"]
        },
        "instagram": {
            "official_domains": ["instagram.com", "cdninstagram.com"],
            "official_subdomains": ["www"],
            "known_aliases": ["1nstagram"]
        },
        "netflix": {
            "official_domains": ["netflix.com", "nflxso.net", "nflximg.com"],
            "official_subdomains": ["www", "help"],
            "known_aliases": ["netfl1x"]
        },
        "huggingface": {
            "official_domains": ["huggingface.co"],
            "official_subdomains": ["www", "api"],
            "known_aliases": ["huggingf4ce"]
        },
        "openai": {
            "official_domains": ["openai.com", "chatgpt.com"],
            "official_subdomains": ["api", "platform"],
            "known_aliases": ["0penai"]
        },
        "cloudflare": {
            "official_domains": ["cloudflare.com", "cloudflare.net"],
            "official_subdomains": ["www", "dash"],
            "known_aliases": ["c1oudflare"]
        },
        "render": {
            "official_domains": ["render.com"],
            "official_subdomains": ["www", "dashboard", "docs", "status", "api"],
            "known_aliases": ["r3nder", "render-login"]
        },
        "iana": {
            "official_domains": ["example.com", "example.org", "example.net", "example.edu", "iana.org"],
            "official_subdomains": ["www"],
            "known_aliases": []
        }
    }

    @staticmethod
    def analyze_url(url: str) -> Dict[str, Any]:
        """
        Analyzes a URL for brand impersonation across the domain, subdomains, path, and query strings.
        Determines exact matches, visual lookalikes, and registered domain relationships.
        """
        result = {
            "is_official_domain": False,
            "brand_impersonation_in_domain": False,
            "brand_impersonation_in_subdomain": False,
            "brand_keyword_in_path": False,
            "brand_keyword_in_query": False,
            "detected_brand": None,
            "impersonation_details": []
        }
        
        if not url:
            return result
            
        try:
            extracted = tldextract.extract(url.lower())
            registered_domain = extracted.registered_domain
            subdomain = extracted.subdomain
            
            parsed = re.search(r"https?://([^/]+)", url.lower())
            hostname = parsed.group(1) if parsed else url.split("/")[2]
            
            # Parse path and query
            url_path = url.split("?")[0]
            path_part = url_path.split(hostname)[-1] if hostname in url_path else ""
            query_part = url.split("?")[1] if "?" in url else ""
            
            # 1. Check official domain match
            for brand, data in BrandIntel.PROTECTED_BRANDS.items():
                if registered_domain in data["official_domains"]:
                    result["is_official_domain"] = True
                    result["detected_brand"] = brand
                    break
                    
            # 2. Check for brand keyword or alias impersonations
            for brand, data in BrandIntel.PROTECTED_BRANDS.items():
                # Check registered domain impersonation
                # Check for lookalikes or exact brand name presence in registered domain
                # e.g., google.com.example.org (registered domain is example.org)
                # or g00gle-security.xyz (registered domain is g00gle-security.xyz)
                is_brand_in_reg_domain = (brand in registered_domain) or any(alias in registered_domain for alias in data["known_aliases"])
                
                # We only flag impersonation if the brand name is present in registered domain,
                # but the registered domain is NOT one of the official ones!
                if is_brand_in_reg_domain and (registered_domain not in data["official_domains"]):
                    result["brand_impersonation_in_domain"] = True
                    result["detected_brand"] = brand
                    result["impersonation_details"].append(f"Brand '{brand}' found in registered domain '{registered_domain}'")
                    
                # Check subdomain impersonation
                if subdomain:
                    is_brand_in_subdomain = (brand in subdomain) or any(alias in subdomain for alias in data["known_aliases"])
                    if is_brand_in_subdomain and (registered_domain not in data["official_domains"]):
                        result["brand_impersonation_in_subdomain"] = True
                        result["detected_brand"] = brand
                        result["impersonation_details"].append(f"Brand '{brand}' found in subdomain '{subdomain}'")
                        
                # Check path impersonation
                if path_part:
                    is_brand_in_path = (brand in path_part) or any(alias in path_part for alias in data["known_aliases"])
                    if is_brand_in_path and (registered_domain not in data["official_domains"]):
                        result["brand_keyword_in_path"] = True
                        result["detected_brand"] = brand
                        result["impersonation_details"].append(f"Brand '{brand}' found in path '{path_part}'")
                        
                # Check query impersonation
                if query_part:
                    is_brand_in_query = (brand in query_part) or any(alias in query_part for alias in data["known_aliases"])
                    if is_brand_in_query and (registered_domain not in data["official_domains"]):
                        result["brand_keyword_in_query"] = True
                        result["detected_brand"] = brand
                        result["impersonation_details"].append(f"Brand '{brand}' found in query '{query_part}'")
                        
            return result
        except Exception:
            return result
