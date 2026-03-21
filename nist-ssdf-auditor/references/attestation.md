# EO 14028 / OMB M-22-18 Attestation Guidance

Guidance for software producers selling to the U.S. federal government on SSDF self-attestation requirements under Executive Order 14028 and OMB Memorandum M-22-18.

---

## Background

**Executive Order 14028** (May 2021) — "Improving the Nation's Cybersecurity" — required NIST to publish guidance for secure software development, resulting in NIST SP 800-218 (SSDF).

**OMB M-22-18** (September 2022) — Required federal agencies to obtain self-attestation from software producers that their software development practices conform to NIST SP 800-218. Software that cannot be attested to must have a Plan of Action and Milestones (POA&M).

**Who is affected:** Any software producer that sells software (including SaaS) to U.S. federal agencies.

---

## What Self-Attestation Covers

The attestation covers the **minimum SSDF practices** required by OMB. These are a subset of the full SSDF:

| Minimum Practice | SSDF ID | Requirement |
|-----------------|---------|-------------|
| Secure development environment | PO.5 | Protect development environments from unauthorized access |
| Source code management | PS.1 | Store code in version-controlled repositories with access controls |
| Security testing | PW.7 | Use automated security testing tools (SAST, SCA) |
| Vulnerability disclosure | RV.1.2 | Maintain a vulnerability disclosure/reporting policy |
| Vulnerability remediation | RV.2 | Assess and remediate known vulnerabilities |
| Code review | PW.6 | Human review of code prior to release |
| Software Bill of Materials (SBOM) | PS.3 / PW.3 | Maintain SBOM for software provided to federal agencies |

---

## Attestation Readiness Checklist

### Organizational Controls (often not visible in code)

- [ ] **Security roles defined** — documented who is responsible for security decisions (PO.1)
- [ ] **Secure development environment policy** — written policy for protecting development systems; MFA on all developer accounts (PO.5)
- [ ] **Training program** — developers complete security training relevant to their role (PO.4)
- [ ] **Vulnerability disclosure policy** — `SECURITY.md` with contact info and response SLA published (RV.1.2)
- [ ] **Vulnerability remediation SLA** — documented timeframes for fixing CRITICAL, HIGH, MEDIUM vulnerabilities (RV.2)

### Technical Controls (verifiable in codebase)

- [ ] **Source code in version control** — all code in git with access controls (PS.1.1)
- [ ] **Branch protection / required reviews** — no direct pushes to production branches; at least one reviewer required (PS.1.2, PW.6)
- [ ] **SAST in CI pipeline** — automated static analysis runs on every PR (PW.7.1)
- [ ] **SCA / dependency scanning in CI** — known CVEs in dependencies detected automatically (PW.7.1, RV.1.1)
- [ ] **Secret scanning in CI** — secrets/credentials not committed to source (PO.5.3)
- [ ] **Lock files present** — reproducible builds with pinned dependencies (PW.3)
- [ ] **No hardcoded secrets in source** — verified by scanning or SAST (PO.5.3)
- [ ] **Secure build process** — CI builds are automated, reproducible, and non-root (PW.5)
- [ ] **Security headers configured** — CSP, HSTS, X-Content-Type-Options active in production (PW.9)

### SBOM Requirements

- [ ] **SBOM generated** — Software Bill of Materials in SPDX or CycloneDX format
- [ ] **SBOM available to federal customers** — distributed with release or available on request
- [ ] **SBOM kept current** — regenerated on each release

**Generate SBOM:**

```bash
# Using syft (SPDX or CycloneDX)
syft . -o spdx-json > sbom.spdx.json
syft . -o cyclonedx-json > sbom.cyclonedx.json

# For container images
syft myapp:1.2.3 -o cyclonedx-json > sbom.cyclonedx.json

# Using CycloneDX for Node.js
npx @cyclonedx/cyclonedx-npm --output-file sbom.cyclonedx.json

# Using CycloneDX for Python
pip install cyclonedx-bom
cyclonedx-py --output sbom.cyclonedx.json
```

---

## Plan of Action and Milestones (POA&M)

If you cannot fully attest, you must submit a POA&M to the federal agency describing:

1. **Which SSDF practices are not yet met** — reference specific practice IDs
2. **Why** — technical debt, organizational gap, resource constraint
3. **Planned remediation** — specific actions with target dates
4. **Risk acceptance** — what compensating controls are in place during the gap period

### POA&M Template

```markdown
# SSDF Plan of Action and Milestones
**Organization:** <name>
**Software Product:** <name>
**Date:** <date>
**Contact:** <security@example.com>

## Gap Summary

| SSDF Practice | Gap Description | Severity | Target Date | Compensating Control |
|---------------|----------------|----------|-------------|---------------------|
| PW.7.1 (SAST) | SAST not yet in CI pipeline | High | 2025-Q2 | Manual code review checklist in use |
| PS.2 (Signing) | Release artifacts not signed | Medium | 2025-Q3 | SHA-256 checksums published |

## Remediation Plan

### PW.7.1 — SAST Integration
- **Action:** Integrate Semgrep into GitHub Actions CI pipeline
- **Owner:** Platform Engineering team
- **Target:** Q2 2025
- **Milestone 1:** Semgrep configured in audit mode (no blocking) — 2025-03-01
- **Milestone 2:** Semgrep blocking on CRITICAL findings — 2025-04-01
- **Milestone 3:** Semgrep blocking on HIGH findings — 2025-05-01
```

---

## Attestation Posture Ratings

Use these ratings in audit reports when assessing EO 14028 readiness:

| Rating | Description |
|--------|-------------|
| **Attestation Ready** | All minimum SSDF practices implemented; SBOM available; self-attestation can be signed immediately |
| **Minor Gaps** | ≤2 low-severity gaps; POA&M can address within 30 days; attestation likely acceptable with POA&M |
| **Moderate Gaps** | 3–5 gaps including at least one HIGH severity; POA&M required; federal agency must be notified |
| **Not Ready** | Missing critical controls (no SAST, no SCA, no branch protection, hardcoded secrets); significant remediation required before attestation |

---

## Resources

- NIST SP 800-218 (SSDF): https://csrc.nist.gov/publications/detail/sp/800-218/final
- OMB M-22-18: https://www.whitehouse.gov/wp-content/uploads/2022/09/M-22-18.pdf
- CISA SBOM guidance: https://www.cisa.gov/sbom
- EO 14028 (full text): https://www.federalregister.gov/documents/2021/05/17/2021-10460/improving-the-nations-cybersecurity
