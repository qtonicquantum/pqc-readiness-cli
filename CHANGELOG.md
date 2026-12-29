# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]
### Security
- Pin third-party GitHub Actions to full commit SHAs and set least-privilege workflow permissions (WO-2026-12-29-01 M-04). Dependabot already updates github-actions weekly.

### Notes
- Mutation testing (mutmut) is available via manual workflow_dispatch only. Hosted-runner stability issues with mutmut 3.x prevent reliable scheduled execution; opt-in for now.


## [0.1.0] - 2026-05-08

### Added
- Initial public release of `pqc-readiness-cli`.
- Local file inventory (PEM/DER/CRT/CER) using the `cryptography` library.
- CycloneDX 1.7 CBOM emission via `cyclonedx-python-lib`.
- NIST SP 800-57 Rev 5 strength assessment for RSA and EC keys.
- ML-KEM, ML-DSA, SLH-DSA OID detection per the NIST CSOR registry.
- Click-based CLI with `inventory`, `algorithms`, and `version` subcommands.

### Notes
- Coverage threshold tuned for the v0.1.0 surface; will tighten as additional
  scanners (SSH known_hosts, JKS/PKCS#12) are added.
