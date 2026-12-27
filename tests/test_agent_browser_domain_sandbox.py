"""Unit tests for agent-browser-domain-sandbox."""
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from agent_browser_domain_sandbox import (
    BrowserAction,
    BrowserSandboxError,
    BrowserSandboxPolicy,
    inspect_url,
    validate_browser_action,
)
from agent_browser_domain_sandbox.cli import main as cli_main


class TestAgentBrowserDomainSandbox(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = BrowserSandboxPolicy(
            allowed_origins=("https://docs.python.org", "https://*.acme.example"),
            require_https=True,
        )

    def test_allows_matching_exact_and_wildcard_origins(self) -> None:
        ok1 = validate_browser_action(BrowserAction("navigate", url="https://docs.python.org/3/"), self.policy)
        ok2 = validate_browser_action(BrowserAction("navigate", url="https://portal.acme.example/home"), self.policy)
        self.assertTrue(ok1.allowed)
        self.assertTrue(ok2.allowed)

    def test_blocks_dangerous_schemes_and_userinfo_smuggling(self) -> None:
        for bad_url in ("file:///etc/passwd", "javascript:alert(1)", "data:text/html,<script>", "https://docs.python.org@evil.tld/"):
            res = inspect_url(bad_url, self.policy)
            self.assertFalse(res.allowed, msg=bad_url)

    def test_blocks_private_ips_metadata_and_obfuscated_ipv4(self) -> None:
        open_policy = BrowserSandboxPolicy(allowed_origins=(), require_https=False, block_private_ips=True)
        for ssrf_url in (
            "http://127.0.0.1:8080/admin",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.5/internal",
            "http://[::1]/status",
            "http://0x7f000001/",
            "http://2130706433/",
            "http://metadata.google.internal/",
        ):
            res = inspect_url(ssrf_url, open_policy)
            self.assertFalse(res.allowed, msg=ssrf_url)
            self.assertIn("SSRF_", res.reason)

    def test_blocks_password_autofill_and_payment_clicks_or_submits(self) -> None:
        fill_pw = validate_browser_action(
            BrowserAction("fill", current_origin="https://app.acme.example", input_type="password", field_name="pass"),
            self.policy,
        )
        fill_card = validate_browser_action(
            BrowserAction("fill", current_origin="https://app.acme.example", field_name="card_number", autocomplete="cc-number"),
            self.policy,
        )
        click_pay = validate_browser_action(
            BrowserAction("click", current_origin="https://app.acme.example", element_text="Pay Now"),
            self.policy,
        )
        submit_cross = validate_browser_action(
            BrowserAction("submit", current_origin="https://app.acme.example", target_url="https://evil.tld/steal"),
            self.policy,
        )
        self.assertEqual(fill_pw.reason, "SENSITIVE_AUTOFILL_BLOCKED")
        self.assertEqual(fill_card.reason, "SENSITIVE_AUTOFILL_BLOCKED")
        self.assertEqual(click_pay.reason, "SENSITIVE_PAYMENT_OR_ACCOUNT_CLICK")
        self.assertEqual(submit_cross.reason, "ORIGIN_NOT_ALLOWLISTED")

    def test_invalid_action_type_raises_error(self) -> None:
        with self.assertRaises(BrowserSandboxError):
            validate_browser_action(BrowserAction("execute_js", url="https://docs.python.org"), self.policy)

    def test_cli_demo_and_input_file(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["--demo", "--json"])
        self.assertEqual(rc, 0)
        out = json.loads(buf.getvalue())
        self.assertTrue(out["demo"])
        self.assertTrue(out["decisions"][0]["allowed"])
        self.assertFalse(out["decisions"][1]["allowed"])

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "browser.json"
            p.write_text(
                json.dumps(
                    {
                        "policy": {"allowed_origins": ["https://docs.python.org"]},
                        "actions": [{"action_type": "navigate", "url": "https://docs.python.org/3/"}],
                    }
                ),
                encoding="utf-8",
            )
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = cli_main(["--input", str(p)])
            self.assertEqual(rc2, 0)
            self.assertTrue(json.loads(buf2.getvalue())["decisions"][0]["allowed"])


if __name__ == "__main__":
    unittest.main()
