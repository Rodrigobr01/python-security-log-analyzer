# Security remediation — v4.1.0

## Evidence and scope

The previous [v4.0.0 CI run](https://github.com/Rodrigobr01/python-security-log-analyzer/actions/runs/52193459892) blocked on pip-audit and Trivy. Its artifact reported one Pillow advisory (CVE-2026-137940, no fix listed in that scan) and high-severity findings in the Debian base image and Python tooling. No findings were suppressed.

## Changes

- Remove the third-party runtime dependency tree, including Pillow, Streamlit, Pandas, Plotly, and transitive packages, by replacing the local dashboard with an HTML/HTTP implementation entirely in the Python standard library.
- Migrate from python:3.13-slim to the official Alpine 3.23 base with package upgrades at build and install only Alpine's python3 runtime. No pip packages, package exclusions, or vulnerability ignore rules in runtime.
- Non-root UID 10001; default dashboard bind is loopback on host. Docker binds in the container with loopback-only host mapping in documented usage.
- Bound CSV bytes/rows, validate IPs, counts, statuses and timestamps; escape HTML, expose only three routes, use restrictive security headers and normalize downloadable CSV.
- Keep Bandit medium/high, pip-audit strict for declared runtime dependencies, and Trivy HIGH/CRITICAL image gates. Artifact reports are retained even if a gate fails. Coverage includes the dashboard.
- CI executes HTTP smoke, non-root check, and synthetic log monitor. No actual attack traffic and no cloud provisioning.

## Limitations

The dashboard uses Python's HTTP server for a local lab only, not Internet-facing production. Audit reports are point-in-time evidence, not proof of absence of all vulnerabilities. pip-audit checks the runtime declaration (zero third-party Python packages); the OS and installed Python runtime are covered by the image scan. Docker tags and advisories can change; rebuild, re-scan, and review before each future release. CI tools themselves are not runtime dependencies.

## Validation

Run `python -m unittest discover -s tests -v` and see the current [CI run](https://github.com/Rodrigobr01/python-security-log-analyzer/actions) for coverage, Bandit, pip-audit, Trivy, and container smoke artifacts.
