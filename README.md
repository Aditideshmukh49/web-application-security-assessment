# Web Application Security Assessment Toolkit

A beginner-friendly, defensive web security assessment toolkit for **web applications you own or are explicitly authorized to test**. It performs low-impact checks and creates JSON, Markdown, and HTML reports.

## Features
- HTTP response and security-header review
- TLS certificate and protocol configuration inspection
- Cookie security-attribute review
- `robots.txt` and `security.txt` discovery
- Optional Nmap TCP connect scan (only when explicitly enabled)
- Optional WhatWeb and Nikto integrations (only when explicitly enabled)
- Risk-rated findings with remediation guidance
- JSON, Markdown, and standalone HTML reports
- Unit tests and GitHub Actions CI

## Safety and scope
This project is designed for authorized assessment, learning, and defensive validation. It does **not** exploit vulnerabilities, brute-force credentials, bypass authentication, fuzz forms, or attempt denial of service. Only scan systems you own or have written permission to assess. The optional Nmap/WhatWeb/Nikto modes send additional requests and should be used only within an agreed scope.

## Requirements
- Python 3.10+
- `requests` (installed from `requirements.txt`)
- Optional: Nmap, WhatWeb, Nikto

## Quick start
```bash
git clone https://github.com/Aditideshmukh49/web-application-security-assessment.git
cd web-application-security-assessment
python -m venv .venv
# Linux/macOS
source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
python webassess.py --url https://example.com --confirm-authorized
```

Use a local lab such as OWASP Juice Shop or a deliberately vulnerable training application that you run yourself. Do not use public targets without permission.

## Usage
Basic, low-impact assessment:
```bash
python webassess.py --url https://your-lab.local --confirm-authorized
```

Choose output directory:
```bash
python webassess.py --url https://your-lab.local --confirm-authorized --output reports
```

Enable optional Nmap discovery:
```bash
python webassess.py --url https://your-lab.local --confirm-authorized --nmap
```

Enable optional WhatWeb and Nikto:
```bash
python webassess.py --url https://your-lab.local --confirm-authorized --whatweb --nikto
```

Optional tools are never launched unless their flags are supplied. Nmap uses a conservative TCP connect scan of common ports. Nikto may generate more requests; use it only with explicit authorization.

## Output
Each run creates timestamped files:
- `assessment_<timestamp>.json` — machine-readable results
- `assessment_<timestamp>.md` — readable findings and remediation
- `assessment_<timestamp>.html` — standalone report

## Checks performed
| Area | Checks |
|---|---|
| HTTP | Status, final URL, redirect count, server disclosure |
| Headers | CSP, HSTS, X-Content-Type-Options, frame protection, Referrer-Policy, Permissions-Policy |
| Cookies | Secure, HttpOnly, SameSite attributes |
| TLS | Certificate validity dates, issuer, hostname match, negotiated TLS version |
| Discovery | robots.txt and well-known security.txt |
| Optional network | Nmap TCP connect scan of common ports |
| Optional web tools | WhatWeb and Nikto versioned output |

A missing header is a review item, not proof of exploitability. Interpret results in application context.

## Project structure
```
web-application-security-assessment/
├── webassess.py
├── requirements.txt
├── .gitignore
├── tests/
│   └── test_assessment.py
├── docs/
│   ├── methodology.md
│   └── report-guide.md
└── .github/workflows/
    └── tests.yml
```

## Testing
```bash
python -m unittest discover -s tests -v
```

## Limitations
This is a learning and triage tool, not a substitute for a full penetration test, secure code review, authenticated testing, or a qualified security assessment. It does not verify business-logic flaws or prove that a reported weakness is exploitable.

## Author
**Aditi Deshmukh** — Cybersecurity learning portfolio project.

## License
MIT. See [LICENSE](LICENSE).
