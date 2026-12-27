"""CLI entrypoint for agent-browser-domain-sandbox."""
import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .core import BrowserAction, BrowserSandboxError, BrowserSandboxPolicy, validate_browser_action


def _demo_payload() -> Dict[str, Any]:
    return {
        "policy": {
            "allowed_origins": ["https://docs.python.org", "https://*.example.com"],
            "require_https": True,
            "block_private_ips": True,
            "block_password_autofill": True,
            "block_payment_actions": True,
        },
        "actions": [
            {"action_type": "navigate", "url": "https://docs.python.org/3/library/"},
            {"action_type": "navigate", "url": "http://169.254.169.254/latest/meta-data/"},
            {"action_type": "navigate", "url": "javascript:alert(1)"},
            {"action_type": "navigate", "url": "https://0x7f000001/admin"},
            {"action_type": "fill", "current_origin": "https://app.example.com", "input_type": "password", "field_name": "user_password"},
            {"action_type": "click", "current_origin": "https://app.example.com", "element_text": "Confirm Purchase"},
        ],
    }


def _evaluate(payload: Dict[str, Any]) -> Dict[str, Any]:
    p_raw = payload.get("policy", {})
    policy = BrowserSandboxPolicy(
        allowed_origins=tuple(p_raw.get("allowed_origins", ())),
        require_https=p_raw.get("require_https", True),
        block_private_ips=p_raw.get("block_private_ips", True),
        block_password_autofill=p_raw.get("block_password_autofill", True),
        block_payment_actions=p_raw.get("block_payment_actions", True),
    )
    decisions: List[Dict[str, Any]] = []
    for a in payload.get("actions", []):
        act = BrowserAction(
            action_type=a["action_type"],
            url=a.get("url", ""),
            current_origin=a.get("current_origin", ""),
            target_url=a.get("target_url", ""),
            input_type=a.get("input_type", ""),
            field_name=a.get("field_name", ""),
            autocomplete=a.get("autocomplete", ""),
            element_text=a.get("element_text", ""),
            aria_label=a.get("aria_label", ""),
        )
        decisions.append(validate_browser_action(act, policy).to_dict())
    return {"decisions": decisions}


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="agent-browser-domain-sandbox",
        description="Validate browser agent actions against origin allowlists, SSRF private IP blocks, and sensitive field guards.",
    )
    parser.add_argument("--demo", action="store_true", help="Run built-in browser sandbox demo")
    parser.add_argument("--input", type=str, help="Path to JSON file with policy and browser actions")
    parser.add_argument("--json", action="store_true", help="Emit JSON output (default)")
    args = parser.parse_args(argv)

    if args.demo:
        out = {"demo": True, **_evaluate(_demo_payload())}
        print(json.dumps(out, indent=2))
        return 0

    if not args.input:
        parser.error("Provide --input <path> or --demo")

    try:
        raw = json.loads(Path(args.input).read_text(encoding="utf-8"))
        out = _evaluate(raw)
    except (OSError, KeyError, TypeError, json.JSONDecodeError, BrowserSandboxError) as exc:
        print(json.dumps({"error": str(exc)}, indent=2), file=sys.stderr)
        return 1

    print(json.dumps(out, indent=2))
    return 0 if all(d["allowed"] for d in out["decisions"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
