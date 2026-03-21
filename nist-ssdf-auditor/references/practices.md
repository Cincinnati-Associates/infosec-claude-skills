# SSDF Practice Descriptions and Notional Implementations

Full descriptions of every SSDF v1.1 practice and its tasks, with notional implementations for software development teams.

---

## PO — Prepare the Organization

### PO.1 — Define Security Requirements

**Outcome:** Organizations identify and document security requirements for the software they produce, communicate those requirements to development teams, and ensure that teams address them.

| Task | Description | Notional Implementation |
|------|-------------|------------------------|
| PO.1.1 | Identify and document all security requirements | Maintain a `SECURITY_REQUIREMENTS.md` or equivalent; use security user stories in sprint planning |
| PO.1.2 | Identify security requirements for acquired software | Document third-party security expectations in vendor onboarding checklist |
| PO.1.3 | Communicate requirements to development teams | Security requirements referenced in PR templates, onboarding docs, or design review process |

**Evidence to look for in code:**
- `SECURITY.md` with scope and contact info
- PR templates with security checklist items
- Design docs that reference threat model or security requirements

---

### PO.2 — Implement a Risk-Based Approach to Software Security

**Outcome:** Organizations assess, categorize, and prioritize software security risks and address them accordingly.

| Task | Description | Notional Implementation |
|------|-------------|------------------------|
| PO.2.1 | Use risk-based approach for security decisions | Risk register or security backlog; severity SLAs for vulnerability remediation |
| PO.2.2 | Include supply chain risk considerations | Third-party component assessment process; approved component registry |

---

### PO.3 — Implement Supporting Toolchains

**Outcome:** Organizations use automated toolchains to support secure software development and maintenance.

| Task | Description | Notional Implementation |
|------|-------------|------------------------|
| PO.3.1 | Define and document tools for each phase of development | CI pipeline includes SAST, SCA, secret scanning, and DAST stages |
| PO.3.2 | Maintain tools and ensure they remain effective | Tooling versions pinned; regular review of rule sets and suppression files |

**Evidence to look for:**
- `.semgrep.yml`, `sonar-project.properties`, `.snyk`, `codeql-config.yml`
- CI workflow files that invoke security tools
- Pre-commit hooks (`.husky/`, `.pre-commit-config.yaml`)

---

### PO.4 — Define and Use Criteria for Software Security Checks

**Outcome:** Organizations define criteria for security checks and use them consistently throughout development.

| Task | Description | Notional Implementation |
|------|-------------|------------------------|
| PO.4.1 | Define criteria for security approvals | PR merge criteria include no new CRITICAL/HIGH findings from SAST/SCA |
| PO.4.2 | Implement criteria in tooling | CI pipeline gates on security tool exit codes; branch protection requires green status checks |

---

### PO.5 — Implement and Maintain Secure Environments for Software Development

**Outcome:** Organizations protect development environments (code, dependencies, build systems) from compromise.

| Task | Description | Notional Implementation |
|------|-------------|------------------------|
| PO.5.1 | Separate and protect each environment | Dev/staging/prod environments isolated; access controls on production |
| PO.5.2 | Secure developer systems and access | MFA on all developer accounts; short-lived credentials; no long-term static keys |
| PO.5.3 | Encrypt sensitive data in development environments | `.env` files gitignored; secrets in vault/environment secrets manager; no hardcoded secrets |

---

## PS — Protect the Software

### PS.1 — Protect All Forms of Code from Unauthorized Access and Tampering

**Outcome:** Only authorized people can make changes to code, and changes are tracked.

| Task | Description | Notional Implementation |
|------|-------------|------------------------|
| PS.1.1 | Store all code in a repository | All code in version-controlled repo; no out-of-band deployments |
| PS.1.2 | Protect code from unauthorized changes | Branch protection on `main`/`release`; required PR reviews; CODEOWNERS for sensitive paths |
| PS.1.3 | Restrict access to code repositories | Repo access scoped by role; no public write access; audit log of access changes |

**Evidence to look for:**
- `.github/CODEOWNERS`
- Branch protection rules (documented or enforced via CI)
- Signed commits in git log (`git log --show-signature`)

---

### PS.2 — Provide a Mechanism for Verifying Software Integrity

**Outcome:** Customers and users can verify that software has not been tampered with after release.

| Task | Description | Notional Implementation |
|------|-------------|------------------------|
| PS.2.1 | Make integrity verification available | Release artifacts include SHA-256 checksums or are signed with Sigstore/Cosign |
| PS.2.2 | Distribute software integrity information | `checksums.txt` / `.sig` files published with each release; container images signed and pushed to registry |

**Evidence to look for:**
- `cosign sign` / `cosign verify` in CI workflows
- `sha256sum` / `shasum` in release pipeline
- `SBOM` generation (`syft`, `cyclonedx`)
- GitHub release assets include `.sha256` files

---

### PS.3 — Archive and Protect Each Software Release

**Outcome:** Releases are archived in an immutable form so that vulnerabilities can be investigated and patches backported.

| Task | Description | Notional Implementation |
|------|-------------|------------------------|
| PS.3.1 | Reliably archive each release | Container images pushed to immutable registry tags; GitHub releases created with locked artifacts |
| PS.3.2 | Protect archived releases | Registry retention policy; artifacts stored with versioned, non-overwritable tags (`:1.2.3` not `:latest`) |

---

## PW — Produce Well-Secured Software

### PW.1 — Design Software to Meet Security Requirements and Mitigate Security Risks

**Outcome:** Software is designed from the start with security in mind, including threat modeling.

| Task | Description | Notional Implementation |
|------|-------------|------------------------|
| PW.1.1 | Use a risk-based approach to design | Threat model created before implementation; data flow diagrams annotated with trust boundaries |
| PW.1.2 | Document security design decisions | Architecture Decision Records (ADRs) for security-significant choices |
| PW.1.3 | Incorporate security requirements into design | Security requirements traced to design components; reviewed in design review meetings |

**Evidence to look for:**
- `ARCHITECTURE.md`, `docs/architecture/`, `docs/adr/`
- Threat model diagrams (`.drawio`, `.png` in docs)
- Design review notes referencing security requirements

---

### PW.2 — Review the Software Design to Verify Compliance with Security Requirements

**Outcome:** Software designs are reviewed against security requirements before implementation begins.

| Task | Description | Notional Implementation |
|------|-------------|------------------------|
| PW.2.1 | Verify design against security requirements | Security design review checklist completed before sprint start |

---

### PW.3 — Reuse Existing, Well-Secured Software When Feasible

**Outcome:** Teams use well-maintained, vetted components rather than reinventing security mechanisms.

| Task | Description | Notional Implementation |
|------|-------------|------------------------|
| PW.3.1 | Acquire and maintain a list of acceptable components | Approved dependency list or internal registry; policy against using abandoned packages |
| PW.3.2 | Create and maintain components with well-secured code | Internal shared libraries for auth, crypto, and logging reviewed by security team |

**Evidence to look for:**
- Lock files present (`package-lock.json`, `poetry.lock`, `go.sum`)
- Exact version pinning in dependency manifests
- No use of known-compromised or abandoned packages

---

### PW.4 — Reuse Existing, Well-Secured Software When Feasible (Secure Coding)

**Outcome:** Source code is free of vulnerabilities introduced during coding.

| Task | Description | Notional Implementation |
|------|-------------|------------------------|
| PW.4.1 | Follow secure coding standards | Coding standards documented; linters and SAST configured to enforce them |
| PW.4.2 | Verify that third-party code follows standards | SCA for dependencies; review of critical third-party security advisories |

**Key patterns to check:** See `checks.md` → PW.4 section for grep commands covering secrets, crypto, injection, and auth patterns.

---

### PW.5 — Create Source Code by Adhering to Secure Coding Practices (Build Security)

**Outcome:** The build process itself is secure — reproducible, minimal, and not introducing vulnerabilities.

| Task | Description | Notional Implementation |
|------|-------------|------------------------|
| PW.5.1 | Build environments are as secure as production | CI runners are ephemeral, isolated, and use pinned tool versions |
| PW.5.2 | Build processes are documented and automated | All builds via CI; no manual `git push` to production |
| PW.5.3 | Minimize attack surface of build artifacts | Multi-stage Docker builds; no dev dependencies in production images; non-root USER |

**Dockerfile best practices:**

```dockerfile
# CORRECT — multi-stage, non-root, pinned base
FROM node:20.11.0-alpine3.19 AS builder
WORKDIR /app
COPY package*.json ./
RUN npm ci --only=production
COPY . .
RUN npm run build

FROM node:20.11.0-alpine3.19
RUN addgroup -S appgroup && adduser -S appuser -G appgroup
WORKDIR /app
COPY --from=builder /app/dist ./dist
COPY --from=builder /app/node_modules ./node_modules
USER appuser
EXPOSE 3000
CMD ["node", "dist/index.js"]
```

---

### PW.6 — Configure Processes to Undermine Exploitation of Vulnerabilities (Code Review)

**Outcome:** All code changes are reviewed by humans and/or automated tools before integration.

| Task | Description | Notional Implementation |
|------|-------------|------------------------|
| PW.6.1 | Require code review for all changes to sensitive code | Branch protection requires ≥1 reviewer; CODEOWNERS for auth/crypto paths require security team review |
| PW.6.2 | Perform security-focused code review | Security checklist in PR template; SAST results reviewed before merge |

---

### PW.7 — Test Executable Code to Identify Vulnerabilities (SAST/DAST/SCA)

**Outcome:** Security testing is automated and run on every code change.

| Task | Description | Notional Implementation |
|------|-------------|------------------------|
| PW.7.1 | Use automated security testing tools | SAST, SCA, and secret scanning in every PR pipeline |
| PW.7.2 | Perform penetration testing | Annual pentest or continuous DAST (OWASP ZAP, Burp Suite) |
| PW.7.3 | Incorporate security testing into test suites | Security-focused unit and integration tests for auth, authz, input validation |

**Recommended CI pipeline stages:**

```yaml
# .github/workflows/security.yml (excerpt)
jobs:
  sast:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: returntocorp/semgrep-action@v1
        with:
          config: p/owasp-top-ten

  sca:
    steps:
      - run: npm audit --audit-level=high
      # or: pip-audit / mvn dependency-check:check

  secrets:
    steps:
      - uses: gitleaks/gitleaks-action@v2

  container:
    steps:
      - uses: aquasecurity/trivy-action@master
        with:
          image-ref: myapp:${{ github.sha }}
          severity: CRITICAL,HIGH
          exit-code: 1
```

---

### PW.8 — Ensure That Executable Code Is Secure (IaC / Deploy Configuration)

**Outcome:** Infrastructure and deployment configurations follow security best practices.

| Task | Description | Notional Implementation |
|------|-------------|------------------------|
| PW.8.1 | Scan IaC for misconfigurations | `checkov`, `tfsec`, or `terrascan` in CI for Terraform, Helm, K8s manifests |
| PW.8.2 | Apply least privilege to runtime permissions | IAM roles scoped to minimum required; no wildcard `Action: *` |

---

### PW.9 — Configure the Software to Have a Secure Baseline by Default

**Outcome:** Default configurations are secure; users must opt-in to weaker settings, not opt-out.

| Task | Description | Notional Implementation |
|------|-------------|------------------------|
| PW.9.1 | Default configurations are secure | `DEBUG=false` by default; cookies are `httpOnly`/`Secure`/`SameSite=Strict` by default |
| PW.9.2 | Provide guidance on secure configuration | `DEPLOYMENT.md` or `CONFIGURATION.md` documents required environment variables and security settings |

---

## RV — Respond to Vulnerabilities

### RV.1 — Identify and Confirm Vulnerabilities on an Ongoing Basis

**Outcome:** Teams actively monitor for new vulnerabilities in their software and its dependencies.

| Task | Description | Notional Implementation |
|------|-------------|------------------------|
| RV.1.1 | Monitor for vulnerabilities in all software components | Dependabot or Renovate alerts on new CVEs; subscription to NVD feed for critical components |
| RV.1.2 | Receive vulnerability reports from external parties | `SECURITY.md` with responsible disclosure policy and contact; HackerOne or equivalent |
| RV.1.3 | Assess reported vulnerabilities | Triage SLA documented (e.g., CRITICAL = 24h, HIGH = 7d) |

---

### RV.2 — Assess, Prioritize, and Remediate Vulnerabilities

**Outcome:** Identified vulnerabilities are fixed according to their severity and impact.

| Task | Description | Notional Implementation |
|------|-------------|------------------------|
| RV.2.1 | Assess each vulnerability | Severity scored using CVSS; business impact considered in prioritization |
| RV.2.2 | Plan and implement remediation | Security fix PRs tracked in backlog; patches released per severity SLAs |
| RV.2.3 | Release patches and notify users | Patch release notes in CHANGELOG; GitHub Security Advisories published |

---

### RV.3 — Analyze Vulnerabilities to Identify Their Root Causes

**Outcome:** Teams learn from vulnerabilities to prevent recurrence.

| Task | Description | Notional Implementation |
|------|-------------|------------------------|
| RV.3.1 | Analyze vulnerabilities to understand root cause | Post-mortem / blameless retrospective after each significant vulnerability |
| RV.3.2 | Address root causes across the codebase | Search for same vulnerability class across codebase after finding one instance; regression tests added |

---

## SSDF Practice Summary Table

| ID | Practice | Key Evidence in Codebase |
|----|----------|--------------------------|
| PO.1 | Security requirements defined | `SECURITY.md`, security user stories, PR templates |
| PO.2 | Risk-based approach | Risk register, severity SLAs, security backlog |
| PO.3 | Supporting toolchains | SAST/SCA config files, CI security stages, pre-commit hooks |
| PO.4 | Security check criteria | CI gate on security findings, merge requirements |
| PO.5 | Secure environments | `.env` gitignored, secrets manager integration, no static keys |
| PS.1 | Code access protection | Branch protection, CODEOWNERS, required reviews |
| PS.2 | Integrity verification | Signed releases, checksums, SBOM, Sigstore |
| PS.3 | Release archival | Immutable registry tags, GitHub release artifacts |
| PW.1 | Security design | Threat model docs, ADRs, architecture diagrams |
| PW.2 | Design review | Design review checklist, pre-sprint security gate |
| PW.3 | Secure component reuse | Lock files, pinned versions, approved package list |
| PW.4 | Secure coding | No secrets in code, parameterized queries, safe crypto, input validation |
| PW.5 | Secure build | Multi-stage Docker, non-root, pinned base image, no dev deps in prod |
| PW.6 | Code review | Required reviewers, CODEOWNERS, security PR checklist |
| PW.7 | Security testing | SAST, SCA, secret scanning, DAST in CI |
| PW.8 | IaC security | checkov/tfsec, least-privilege IAM, no wildcard permissions |
| PW.9 | Secure defaults | `httpOnly` cookies, `DEBUG=false`, security headers on |
| RV.1 | Vuln identification | Dependabot, `SECURITY.md`, disclosure policy |
| RV.2 | Vuln remediation | Triage SLA, security changelogs, advisories published |
| RV.3 | Root cause analysis | Post-mortems, regression tests, codebase-wide fixes |
