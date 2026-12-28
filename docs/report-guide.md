# Report Interpretation Guide

## Start with the summary
Review the severity counts, then inspect every finding. This project intentionally favors transparent evidence and remediation notes over claiming that a target is exploitable.

## Validate before reporting
- Reproduce the observation manually.
- Confirm the affected URL, response, and relevant application behavior.
- Check whether a reverse proxy, CDN, or gateway adds or removes headers.
- Confirm whether the recommendation applies to the application's architecture.
- Record the date, scope, tool versions, and limitations.

## Suggested professional report format
1. Executive summary
2. Scope and authorization
3. Methodology and tools
4. Findings with severity, evidence, impact, and remediation
5. Limitations
6. Retest results

## Evidence handling
Do not place credentials, session cookies, personal data, or secrets in public reports or GitHub. Redact sensitive values before sharing evidence.
