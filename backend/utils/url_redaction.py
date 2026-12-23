import urllib.parse
from typing import List, Tuple

REDACTED_PLACEHOLDER = "[REDACTED]"

# Exact or substring sensitive parameter names (lowercase)
SENSITIVE_PARAM_KEYWORDS: Tuple[str, ...] = (
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "auth",
    "authorization",
    "password",
    "passwd",
    "pwd",
    "secret",
    "api_key",
    "apikey",
    "session",
    "sessionid",
    "sid",
    "jwt",
    "bearer",
    "email",
    "mail",
    "reset",
    "otp",
    "pin",
    "csrf",
    "xsrf",
    "nonce",
    "signature",
    "sig",
    "ssn",
    "card",
    "cvv",
)

EXACT_SENSITIVE_PARAMS = {"code", "key", "state", "pass", "user", "username"}


def _is_sensitive_key(key: str) -> bool:
    lower = key.strip().lower()
    if lower in EXACT_SENSITIVE_PARAMS:
        return True
    return any(kw in lower for kw in SENSITIVE_PARAM_KEYWORDS)


def redact_sensitive_query_params(raw_url: str) -> str:
    """
    Redacts values of sensitive URL query parameters before persistence or logging.
    Preserves scheme, host, path, fragment, and non-sensitive query parameters.
    Leaves malformed or query-free URLs safely intact.
    """
    if not raw_url or "?" not in raw_url:
        return raw_url

    try:
        parsed = urllib.parse.urlsplit(raw_url)
        if not parsed.query:
            return raw_url

        pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        if not pairs:
            return raw_url

        changed = False
        sanitized: List[Tuple[str, str]] = []
        for k, v in pairs:
            if _is_sensitive_key(k):
                if v != REDACTED_PLACEHOLDER:
                    changed = True
                sanitized.append((k, REDACTED_PLACEHOLDER))
            else:
                sanitized.append((k, v))

        if not changed:
            return raw_url

        new_query = urllib.parse.urlencode(sanitized, doseq=True, safe="[]")
        return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path, new_query, parsed.fragment))
    except Exception:
        return raw_url
