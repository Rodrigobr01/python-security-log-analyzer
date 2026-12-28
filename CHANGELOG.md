# v4.1.0 — 2026-12-27

- Replaced Streamlit/Pandas/Plotly and their transitive dependencies with a standard-library HTTP dashboard, preserving metrics, filtering and CSV export.
- Alpine base, upgrade packages at build, non-root UID 10001.
- Eight dashboard tests; coverage includes all runtime modules; strict pip-audit and Trivy gates, browser-free HTTP smoke.
- See security remediation for scope and limitations.

# v4.0.0 — 2026-12-27

- Bounded local synthetic log monitoring and 16 new tests.
- Coverage gate, Bandit, pip-audit and Trivy checks in CI.
- Non-root Docker image and corrected documentation.

# Changelog

All notable changes to this project will be documented
in this file.

## [3.0.0] - 2026-11-29

### Added

- Security Engine 2.0.
- Sliding window detection algorithm.
- Configurable detection threshold.
- Configurable detection time window.
- Ten additional automated tests.
- Improved exception handling.
- Atomic CSV report replacement.
- Chronological event processing.

### Changed

- Refactored security analysis architecture.
- Improved suspicious IP classification.
- Expanded automated tests from 8 to 18.

## [2.0.0]

### Added

- Interactive Streamlit dashboard.
- Security indicators and metrics.
- Plotly charts.
- IP classification filters.
- CSV report download.

## [1.1.0]

### Added

- IP address validation.
- Timestamp validation.
- Invalid record detection.
- CSV report generation.

## [1.0.0]

### Added

- Initial Python security log analyzer.
- Authentication event analysis.
- Failed login detection.
- Suspicious IP identification.
