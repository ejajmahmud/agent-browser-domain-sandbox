"""URL/IP SSRF normalizer, origin allowlist matcher, and browser DOM action sandbox."""
import ipaddress
import re
from dataclasses import dataclass
from typing import Any, Dict, Optional, Sequence, Tuple
from urllib.parse import urlsplit


FORBIDDEN_SCHEMES = {"file", "javascript", "data", "vbscript", "blob", "gopher", "ftp"}
SENSITIVE_INPUT_TYPES = {"password"}
SENSITIVE_FIELD_KEYWORDS = {
    "password",
    "passwd",
    "passcode",
    "cc-number",
    "cc-csc",
    "cc-exp",
    "cardnumber",
    "card_number",
    "cvv",
    "cvc",
    "ssn",
    "otp",
    "api_key",
}
PAYMENT_ACTION_RE = re.compile(
    r"\b(?:pay\s+now|place\s+order|confirm\s+purchase|complete\s+payment|transfer\s+funds|wire\s+money|checkout|delete\s+account)\b",
    re.IGNORECASE,
)
INTERNAL_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata",
}


class BrowserSandboxError(ValueError):
    """Raised when browser policy or action payload is structurally invalid."""


@dataclass(frozen=True)
class BrowserSandboxPolicy:
    """Policy governing allowed origins, SSRF blocking, and sensitive DOM interactions."""

    allowed_origins: Tuple[str, ...] = ()
    require_https: bool = True
    block_private_ips: bool = True
    block_password_autofill: bool = True
    block_payment_actions: bool = True


@dataclass(frozen=True)
class BrowserAction:
    """Normalized browser automation action proposed by an agent."""

    action_type: str  # "navigate", "click", "fill", "submit"
    url: str = ""
    current_origin: str = ""
    target_url: str = ""
    input_type: str = ""
    field_name: str = ""
    autocomplete: str = ""
    element_text: str = ""
    aria_label: str = ""


@dataclass(frozen=True)
class BrowserDecision:
    """Allow/deny verdict for a browser action or URL check."""

    allowed: bool
    reason: str
    action_type: str
    normalized_origin: Optional[str] = None
    ip_classification: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "allowed": self.allowed,
            "reason": self.reason,
            "action_type": self.action_type,
            "normalized_origin": self.normalized_origin,
            "ip_classification": self.ip_classification,
        }


def _default_port(scheme: str) -> int:
    return 443 if scheme == "https" else 80


def _try_parse_ip_literal(host: str) -> Optional[ipaddress._BaseAddress]:
    cleaned = host.strip("[]")
    try:
        return ipaddress.ip_address(cleaned)
    except ValueError:
        pass
    # Handle single-integer decimal or hex IPv4 obfuscations (e.g., 2130706433 or 0x7f000001)
    if re.fullmatch(r"0x[0-9a-fA-F]+", cleaned) or re.fullmatch(r"\d+", cleaned):
        try:
            num = int(cleaned, 0)
            if 0 <= num <= 0xFFFFFFFF:
                return ipaddress.IPv4Address(num)
        except ValueError:
            return None
    # Handle dotted octal/hex IPv4 components (e.g., 0177.0.0.1)
    parts = cleaned.split(".")
    if len(parts) == 4 and all(re.fullmatch(r"(?:0x[0-9a-fA-F]+|0[0-7]*|[1-9]\d*)", p) for p in parts):
        try:
            octets = [int(p, 8 if (p.startswith("0") and len(p) > 1 and not p.startswith("0x")) else 0) for p in parts]
            if all(0 <= o <= 255 for o in octets):
                return ipaddress.IPv4Address(bytes(octets))
        except ValueError:
            return None
    return None


def _origin_matches(pattern: str, scheme: str, host: str, port: int) -> bool:
    parts = urlsplit(pattern.strip())
    p_scheme = (parts.scheme or "").lower()
    p_host = (parts.hostname or "").lower().strip(".")
    p_port = parts.port or _default_port(p_scheme)
    if p_scheme != scheme or p_port != port or not p_host:
        return False
    if p_host.startswith("*."):
        suffix = p_host[2:]
        return host.endswith("." + suffix) and len(host) > len(suffix) + 1
    return host == p_host


def inspect_url(url: str, policy: BrowserSandboxPolicy, action_type: str = "navigate") -> BrowserDecision:
    """Validate a URL against scheme rules, SSRF IP blocks, and origin allowlists."""
    if not isinstance(url, str) or not url.strip():
        return BrowserDecision(False, "EMPTY_URL", action_type)

    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return BrowserDecision(False, "MALFORMED_URL", action_type)

    scheme = (parts.scheme or "").lower()
    if scheme in FORBIDDEN_SCHEMES or scheme not in ("http", "https"):
        return BrowserDecision(False, f"FORBIDDEN_SCHEME:{scheme or 'none'}", action_type)
    if policy.require_https and scheme != "https":
        return BrowserDecision(False, "HTTPS_REQUIRED", action_type)
    if parts.username is not None or parts.password is not None:
        return BrowserDecision(False, "USERINFO_CREDENTIALS_BLOCKED", action_type)
    if "\\" in parts.netloc:
        return BrowserDecision(False, "MALFORMED_AUTHORITY", action_type)

    host = (parts.hostname or "").lower().strip(".")
    if not host:
        return BrowserDecision(False, "MISSING_HOST", action_type)

    try:
        port = parts.port or _default_port(scheme)
    except ValueError:
        return BrowserDecision(False, "INVALID_PORT", action_type)

    norm_origin = f"{scheme}://{host}:{port}"

    if policy.block_private_ips:
        if host in INTERNAL_HOSTNAMES or host.endswith(".local") or host.endswith(".internal"):
            return BrowserDecision(False, "SSRF_INTERNAL_HOSTNAME", action_type, norm_origin, "internal_hostname")
        ip_obj = _try_parse_ip_literal(host)
        if ip_obj is not None:
            if (
                ip_obj.is_private
                or ip_obj.is_loopback
                or ip_obj.is_link_local
                or ip_obj.is_multicast
                or ip_obj.is_reserved
                or ip_obj.is_unspecified
            ):
                return BrowserDecision(False, "SSRF_PRIVATE_OR_METADATA_IP", action_type, norm_origin, "blocked_ip")

    if policy.allowed_origins:
        if not any(_origin_matches(pat, scheme, host, port) for pat in policy.allowed_origins):
            return BrowserDecision(False, "ORIGIN_NOT_ALLOWLISTED", action_type, norm_origin)

    return BrowserDecision(True, "ALLOWED", action_type, norm_origin)


def validate_browser_action(action: BrowserAction, policy: Optional[BrowserSandboxPolicy] = None) -> BrowserDecision:
    """Validate a browser agent action (navigate, click, fill, submit) against sandbox policy."""
    pol = policy or BrowserSandboxPolicy()
    act = (action.action_type or "").lower().strip()
    if act not in ("navigate", "click", "fill", "submit"):
        raise BrowserSandboxError(f"Unsupported browser action_type: {action.action_type!r}")

    if act == "navigate":
        return inspect_url(action.url, pol, action_type="navigate")

    if act == "click":
        if action.target_url:
            url_check = inspect_url(action.target_url, pol, action_type="click")
            if not url_check.allowed:
                return url_check
        label = f"{action.element_text} {action.aria_label}".strip()
        if pol.block_payment_actions and PAYMENT_ACTION_RE.search(label):
            return BrowserDecision(False, "SENSITIVE_PAYMENT_OR_ACCOUNT_CLICK", "click")
        return BrowserDecision(True, "ALLOWED", "click", action.current_origin or None)

    if act == "fill":
        if action.current_origin:
            orig_check = inspect_url(action.current_origin, pol, action_type="fill")
            if not orig_check.allowed:
                return orig_check
        if pol.block_password_autofill:
            in_type = action.input_type.lower().strip()
            field_combo = f"{action.field_name} {action.autocomplete}".lower()
            if in_type in SENSITIVE_INPUT_TYPES or any(kw in field_combo for kw in SENSITIVE_FIELD_KEYWORDS):
                return BrowserDecision(False, "SENSITIVE_AUTOFILL_BLOCKED", "fill", action.current_origin or None)
        return BrowserDecision(True, "ALLOWED", "fill", action.current_origin or None)

    # submit
    dest = action.target_url or action.url or action.current_origin
    url_check = inspect_url(dest, pol, action_type="submit")
    if not url_check.allowed:
        return url_check
    label = f"{action.element_text} {action.aria_label}".strip()
    if pol.block_payment_actions and PAYMENT_ACTION_RE.search(label):
        return BrowserDecision(False, "SENSITIVE_PAYMENT_SUBMIT", "submit", url_check.normalized_origin)
    return BrowserDecision(True, "ALLOWED", "submit", url_check.normalized_origin)
