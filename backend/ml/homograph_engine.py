import unicodedata
import re
from typing import Dict, Any

class HomographEngine:
    # Common Latin lookalikes in Cyrillic, Greek, or Cherokee blocks
    CONFUSABLES_MAP = {
        'а': 'a', 'б': '6', 'в': 'b', 'г': 'r', 'д': 'g', 'е': 'e', 'з': '3', 
        'и': 'u', 'к': 'k', 'м': 'm', 'н': 'h', 'о': 'o', 'р': 'p', 'с': 'c', 
        'т': 't', 'у': 'y', 'ф': 'o', 'х': 'x', 'щ': 'w', 'ь': 'b', 'я': 'r',
        'α': 'a', 'β': 'b', 'ε': 'e', 'η': 'n', 'ι': 'i', 'κ': 'k', 'ο': 'o',
        'ρ': 'p', 'τ': 't', 'υ': 'y', 'χ': 'x', 'ω': 'w', 'і': 'i', 'ѕ': 's'
    }

    @staticmethod
    def analyze_domain(domain: str) -> Dict[str, Any]:
        """
        Analyzes a domain name string for homograph, mixed-script, or Punycode deception.
        """
        if not domain:
            return {
                "homograph_detected": False,
                "mixed_script": False,
                "punycode_detected": False,
                "confusable_similarity": 0.0
            }
            
        domain_lower = domain.lower()
        
        # 1. Punycode check
        punycode_detected = any(part.startswith("xn--") for part in domain_lower.split("."))
        
        # Decode punycode to analyze unicode content
        decoded_domain = ""
        for part in domain_lower.split("."):
            if part.startswith("xn--"):
                try:
                    decoded_domain += part.encode('ascii').decode('idna') + "."
                except Exception:
                    decoded_domain += part + "."
            else:
                decoded_domain += part + "."
        decoded_domain = decoded_domain.rstrip(".")
        
        # 2. Script mixing check (Unicode script analysis)
        scripts = set()
        for char in decoded_domain:
            if char.isalnum():
                name = unicodedata.name(char, "")
                if "LATIN" in name:
                    scripts.add("Latin")
                elif "CYRILLIC" in name:
                    scripts.add("Cyrillic")
                elif "GREEK" in name:
                    scripts.add("Greek")
                elif "CHEROKEE" in name:
                    scripts.add("Cherokee")
                    
        mixed_script = len(scripts) > 1
        
        # 3. Lookalike confusable similarity
        confusable_count = 0
        total_alnum = sum(1 for c in decoded_domain if c.isalnum())
        
        for char in decoded_domain:
            if char in HomographEngine.CONFUSABLES_MAP:
                confusable_count += 1
                
        confusable_similarity = (confusable_count / total_alnum) if total_alnum > 0 else 0.0
        homograph_detected = punycode_detected or mixed_script or (confusable_similarity > 0.05)
        
        return {
            "homograph_detected": homograph_detected,
            "mixed_script": mixed_script,
            "punycode_detected": punycode_detected,
            "confusable_similarity": float(confusable_similarity)
        }
