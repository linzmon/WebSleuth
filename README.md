
# WebSleuth

**GitHub Repository:** https://github.com/linzmon/WebSleuth

### Python-Based Web Application Security Assessment Framework

WebSleuth is a Python-based web application security assessment framework designed to perform HTTP reconnaissance, website crawling, security configuration analysis, passive vulnerability checks, risk prioritisation, and automated report generation.

The project aims to provide a structured approach to identifying common web security weaknesses and presenting assessment results in readable formats.

## Features

- **HTTP Reconnaissance:** Collects HTTP response information, status codes, server details, page titles, response headers, and cookies.
- **Website Crawling:** Discovers internal pages, links, forms, and query parameters.
- **Robots.txt Analysis:** Checks crawling permissions using robots.txt rules.
- **JavaScript Endpoint Discovery:** Identifies potential API endpoints from JavaScript files and inline scripts.
- **Security Header Analysis:** Checks common headers including CSP, HSTS, X-Frame-Options, Referrer-Policy, and Permissions-Policy.
- **Cookie Security Analysis:** Examines Secure, HttpOnly, and SameSite attributes.
- **TLS Certificate Inspection:** Extracts certificate metadata and inspects hostname matching and validity information.
- **Passive Vulnerability Assessment:** Identifies potential security configuration issues, HTTP form submissions, server version disclosure, and sensitive-looking paths.
- **Risk Assessment:** Calculates a custom weighted risk score to help prioritise findings.
- **Automated Reporting:** Generates JSON and HTML security assessment reports.

## Project Structure

```text
websleuth/
│
├── main.py
├── requirements.txt
├── README.md
│
├── modules/
│   ├── recon.py
│   ├── crawler.py
│   ├── headers.py
│   ├── cookies.py
│   ├── tls_analysis.py
│   ├── vulnerability.py
│   └── risk.py
│
├── reports/
│   ├── report.py
│   └── output/
│
├── tests/
│   ├── test_recon.py
│   ├── test_headers.py
│   ├── test_risk.py
│   └── test_reports.py
│
└── core/
```

## Technologies Used

- Python 3
- Requests
- BeautifulSoup
- Rich
- Cryptography
- Pytest
- Kali Linux


## Installation

Clone the repository:

```bash
git clone https://github.com/linzmon/WebSleuth
cd websleuth
```

Create and activate a virtual environment:

```bash
python3 -m venv venv
source venv/bin/activate
```

Install dependencies:

```bash
python -m pip install -r requirements.txt
```

## Usage

Start WebSleuth:

```bash
python3 main.py
```

Enter the authorised HTTP or HTTPS target URL when prompted.

Example:

```text
Enter authorised target URL:
http://127.0.0.1:8000/test_crawler.html
```

WebSleuth performs the configured assessment stages and displays the results in the terminal.

## Generated Reports

The framework generates two report formats:

**JSON Report**

```text
reports/output/websleuth_report.json
```

**HTML Report**

```text
reports/output/websleuth_report.html
```

The reports contain assessment information, risk summaries, severity counts, findings, evidence, and remediation recommendations.

The HTML report can be opened in a web browser.

## Risk Scoring

WebSleuth uses a custom weighted scoring mechanism:

| Severity | Weight |
|---|---:|
| Critical | 10 |
| High | 7 |
| Medium | 4 |
| Low | 1 |
| Informational | 0 |

The total weighted score is used to calculate a project-specific risk level.

**Note:** This is a custom prioritisation mechanism, not a CVSS calculation.

## Automated Testing

WebSleuth uses Pytest to validate selected project modules.

Run the complete test suite:

```bash
python3 -m pytest -v
```

Current test coverage includes:

- HTTP reconnaissance
- Security header analysis
- Risk score calculation
- JSON report generation
- HTML report generation
- HTML output escaping

Latest verified result: **14 tests passed.**

## Security and Scope Considerations

- Only assess websites and systems for which you have explicit authorisation.
- The assessment uses passive checks and does not attempt automated exploitation.
- The crawler is designed to remain within the target origin and respect robots.txt rules.
- Sensitive-looking paths are reported as discoveries; their accessibility is not confirmed.
- Security-header checks use basic configuration heuristics and do not establish that an application is secure or vulnerable.
- TLS certificate inspection reports certificate metadata; it does not establish certificate-chain trust.
- Findings should be manually validated before being treated as confirmed vulnerabilities.

## Project Status

Core functionality, integrated assessment workflow, JSON and HTML reporting, and the current automated test suite have been implemented.

Further improvements may include expanded test coverage, more detailed validation logic, and additional assessment capabilities.

## Author

Developed as a cybersecurity learning and portfolio project.
