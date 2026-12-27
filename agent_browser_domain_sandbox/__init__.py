"""Agent Browser Domain Sandbox for origin allowlisting, SSRF protection, and DOM action safety."""
from .core import (
    BrowserAction,
    BrowserDecision,
    BrowserSandboxError,
    BrowserSandboxPolicy,
    inspect_url,
    validate_browser_action,
)

__version__ = "0.1.0"
__all__ = [
    "BrowserAction",
    "BrowserDecision",
    "BrowserSandboxError",
    "BrowserSandboxPolicy",
    "inspect_url",
    "validate_browser_action",
]
