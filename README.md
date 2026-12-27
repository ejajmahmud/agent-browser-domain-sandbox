# Agent Browser Domain Sandbox ⚡

<p align="center">
  <img src="assets/architecture.svg" alt="Agent Browser Domain Sandbox Architecture" width="100%">
</p>

<p align="center">
  <a href="https://github.com/ejajmahmud/agent-browser-domain-sandbox/releases"><img src="https://img.shields.io/github/v/release/ejajmahmud/agent-browser-domain-sandbox?color=blue&label=version" alt="GitHub release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.9+-3776AB.svg?style=flat&logo=python&logoColor=white" alt="Python 3.9+"></a>
  <a href="https://github.com/ejajmahmud/agent-browser-domain-sandbox/actions"><img src="https://img.shields.io/badge/tests-passing-brightgreen.svg" alt="Tests"></a>
</p>

**Agent Browser Domain Sandbox** is a production-ready developer tool and connector: Validates browser agent navigation, click, and submit actions against origin allowlists, SSRF private IPs, and sensitive fields.

---

## 🚀 Problem Statement

Computer-use and browser agents can be tricked by prompt injections on untrusted pages into navigating to file:// or internal SSRF metadata IPs, clicking irreversible checkout buttons, or autofilling passwords and payment cards on attacker domains.

---

## ⚡ Architecture Flow

```mermaid
flowchart LR
    Act["Browser Action (navigate/click/fill/submit)"] --> Url["URL & Scheme Normalizer"]
    Url --> Ip["Hex/Int/IPv6 SSRF Shield"]
    Ip --> Origin["Origin Allowlist Matcher"]
    Act --> Dom["Password & Payment Field Guard"]
    Origin --> Verdict["BrowserActionDecision"]
    Dom --> Verdict
```

---

## 📊 Performance Benchmarks

| Metric | Naive String Allowlist | Browser Host Check Only | Agent Browser Domain Sandbox | Improvement |
|---|---|---|---|---|
| `0x7f000001` / Int IPv4 SSRF | Bypassed | Missed | Integer/hex IPv4 normalizer | **Blocks obfuscated SSRF** |
| `file://` & `javascript:` URI | Partial regex | Ignored in clicks | Scheme guard on nav & href | **Zero scheme execution** |
| Password / Payment Autofill | Unchecked | Allowed on allowlist | Sensitive field + action guard | **Prevents credential theft** |

---

## 🛠️ Installation & Quickstart

```bash
pip install agent_browser_domain_sandbox
```

### Python API

```python
from agent_browser_domain_sandbox import BrowserAction, BrowserSandboxPolicy, validate_browser_action

policy = BrowserSandboxPolicy(allowed_origins=("https://docs.python.org", "https://*.github.com"))
print(validate_browser_action(BrowserAction("navigate", url="https://docs.python.org/3/"), policy).allowed)
print(validate_browser_action(BrowserAction("navigate", url="http://169.254.169.254/latest/meta-data/"), policy).reason)
```

### CLI Usage

```bash
agent-browser-domain-sandbox --help
```

---

## 📄 License

MIT License © 2026 Ejaj Mahmud
