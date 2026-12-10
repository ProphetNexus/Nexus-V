# Security Policy

## Supported Versions

Security patches and vulnerability fixes are provided for the release branches listed below. Older branches do not receive security updates.

| Version | Supported          |
| ------- | ------------------ |
| 1.x.x   | :white_check_mark: |
| < 1.0   | :x:                |

## Scope & Responsible Use

Nexus-V is a Python cybersecurity dashboard and vulnerability/threat-data tool that ingests records such as NVD CVE data and MITRE ATT&CK matrices into a database backend (such as MariaDB/MySQL) for analysis and visualization.

* **In scope:** Vulnerabilities in Nexus-V source code, database schema/query handling (e.g., SQL injection), API or dashboard authentication/authorization flaws, dependency vulnerabilities, or unsafe defaults in configuration examples.
* **Out of scope:** Public data feeds (e.g., NVD, MITRE ATT&CK) or third-party platforms outside the Nexus-V repository, as well as unauthorized scanning or exploitation of systems you do not own or have explicit authorization to test.

## Reporting a Vulnerability

**Please do not open a public GitHub Issue for security vulnerabilities.** Public issues expose unpatched weaknesses before a fix or mitigation is ready.

### How to Submit a Report

* **GitHub Private Vulnerability Reporting:** If enabled on `ProphetNexus/Nexus-V`, use the **Security** tab -> **Report a vulnerability** to submit a private advisory directly.
* **Direct Contact:** If private advisories are not enabled or unreachable, reach out directly to the repository maintainer (`ProphetNexus`) via the contact details listed on the GitHub profile.

Include as much actionable detail as possible so the issue can be reproduced and verified quickly:

* Affected Nexus-V version or commit hash
* Python version, operating system, and database engine/version
* Step-by-step reproduction steps or a proof-of-concept
* Potential security impact and any suggested remediation

### Response & Disclosure Process

* **Acknowledgment:** Expect an initial acknowledgment within **72 hours** of report submission.
* **Status Updates:** Expect progress updates at least every **7 days** (or sooner when triage state changes) until the report is resolved or closed.
* **Accepted Reports:** Confirmed vulnerabilities will be prioritized based on severity and impact. A fix will be developed and tested on supported versions, and a security patch or advisory will be published. Reporters may be credited in release notes or advisories unless they prefer to remain anonymous.
* **Declined Reports:** If a report is determined not to be a security vulnerability, not reproducible, or out of scope, you will receive a clear explanation of the rationale.

Please allow a reasonable remediation window before publicly disclosing details of a reported vulnerability so users can apply fixes safely.
