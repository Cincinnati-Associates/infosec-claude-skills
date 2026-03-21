# SSDF Audit Check Catalogue

Targeted commands and patterns for each SSDF practice group. Run the checks relevant to the detected stack during Step 2 of the audit workflow.

---

## PO — Prepare the Organization

### PO.1 — Define Security Roles and Responsibilities

```bash
# Look for SECURITY.md, security policy, or responsible disclosure docs
find . -maxdepth 3 -iname "SECURITY*" -o -iname "SECURITY_POLICY*" | head -10

# CONTRIBUTING.md may define who reviews security changes
find . -maxdepth 3 -iname "CONTRIBUTING*" | head -5

# Check for CODEOWNERS assigning security-sensitive paths
cat .github/CODEOWNERS 2>/dev/null || cat CODEOWNERS 2>/dev/null

# Branch protection evidence (presence of required review config)
cat .github/branch-protection.json 2>/dev/null
```

**Evidence of ✅:** `SECURITY.md` exists with contact info, CODEOWNERS defines reviewers for auth/crypto paths, branch protection requires reviewer approval.

**Common gap:** No `SECURITY.md`, no defined escalation path for vulnerabilities.

---

### PO.2 — Implement Supporting Processes

```bash
# Incident response / runbooks
find . -iname "runbook*" -o -iname "incident*" -o -iname "playbook*" | head -10

# Change management evidence in CI
grep -r "approval\|LGTM\|review required\|protected" .github/workflows/ 2>/dev/null | head -10

# Semantic versioning signals
cat CHANGELOG.md 2>/dev/null | head -40
git tag --list | sort -V | tail -10 2>/dev/null
```

---

### PO.3 — Implement a Supporting Toolchain

```bash
# SAST tooling configured
find . -name ".semgrep*" -o -name "sonar-project.properties" \
       -o -name ".snyk" -o -name ".grype*" -o -name "codeql-config*" 2>/dev/null

# Pre-commit hooks
cat .pre-commit-config.yaml 2>/dev/null
ls .husky/ 2>/dev/null

# Secret scanning config
find . -name ".gitleaks*" -o -name "trufflehog*" | head -5
```

---

### PO.4 — Define and Use Criteria for Software Security Checks

```bash
# Security-tagged issues / labels in GitHub
# (check .github/labels.yml or issue templates for security labels)
find .github -name "*.yml" -o -name "*.yaml" | xargs grep -l "security\|vuln" 2>/dev/null

# Security-specific PR templates
cat .github/pull_request_template.md 2>/dev/null | grep -i "security\|vuln\|test" | head -10
```

---

### PO.5 — Implement and Maintain Secure Environments

```bash
# Environment variable handling — look for dotenv patterns
grep -r "dotenv\|load_dotenv\|from_env\|os\.environ" --include="*.js" --include="*.ts" \
     --include="*.py" -l . 2>/dev/null | head -10

# Check for .env files committed (should not be)
git ls-files | grep "\.env$\|\.env\." | head -10

# Secrets manager integration
grep -r "aws.*ssm\|secretsmanager\|vault\|keyvault\|doppler\|1password" \
     --include="*.tf" --include="*.yml" --include="*.py" --include="*.ts" \
     -l . 2>/dev/null | head -10
```

---

## PS — Protect the Software

### PS.1 — Protect All Forms of Code from Unauthorized Access and Tampering

```bash
# Branch protection / required reviews (GitHub Actions evidence)
grep -r "pull_request\|required.*review\|protected.*branch" .github/workflows/ 2>/dev/null | head -10

# Signed commits policy
cat .github/workflows/*.yml 2>/dev/null | grep -i "sign\|gpg\|sigstore" | head -10

# Git hooks enforcing signing
cat .husky/pre-commit 2>/dev/null
cat .git/hooks/pre-commit 2>/dev/null
```

**Evidence of ✅:** CI pipeline requires PR approval before merge, signed commits enforced, branch protection enabled.

---

### PS.2 — Provide a Mechanism for Verifying Software Integrity

```bash
# Release artifact signing
find . -name "*.sig" -o -name "*.asc" -o -name "checksums.txt" -o -name "SHA256SUMS" | head -10

# Cosign / Sigstore usage in CI
grep -r "cosign\|sigstore\|rekor" .github/workflows/ 2>/dev/null | head -10

# Docker image signing
grep -r "docker.*sign\|DOCKER_CONTENT_TRUST\|cosign.*sign" .github/workflows/ 2>/dev/null | head -10

# SBOM generation
grep -r "syft\|cyclonedx\|spdx\|sbom" .github/workflows/ 2>/dev/null | head -10
```

---

### PS.3 — Archive and Protect Each Software Release

```bash
# Release pipeline / artifact storage
grep -r "release\|artifact\|upload.*asset\|github.*release" .github/workflows/ 2>/dev/null | head -20

# Container registry push
grep -r "docker.*push\|ecr\|gcr\|ghcr" .github/workflows/ 2>/dev/null | head -10

# Retention / immutability policies (Terraform)
grep -r "lifecycle\|prevent_destroy\|versioning" --include="*.tf" . 2>/dev/null | head -10
```

---

## PW — Produce Well-Secured Software

### PW.1 — Design Software to Meet Security Requirements

```bash
# Threat model documents
find . -iname "threat*model*" -o -iname "*threat*model*" \
       -o -iname "architecture*security*" 2>/dev/null | head -10

# Architecture / design docs
find . -maxdepth 4 -iname "ARCHITECTURE*" -o -iname "DESIGN*" \
       -o -name "adr" -type d 2>/dev/null | head -10

# Security requirements in issues / docs
find . -maxdepth 3 -iname "requirements*" | head -5
```

---

### PW.3 — Reuse Existing, Well-Secured Software

```bash
# Lock files present (reproducible builds)
find . -maxdepth 2 \( -name "package-lock.json" -o -name "yarn.lock" \
       -o -name "pnpm-lock.yaml" -o -name "Pipfile.lock" -o -name "poetry.lock" \
       -o -name "go.sum" -o -name "Cargo.lock" -o -name "composer.lock" \
       -o -name "Gemfile.lock" \) | head -10

# Dependency pinning (no floating versions)
# Node.js: check for ^ or ~ vs exact versions
cat package.json 2>/dev/null | grep -E '"[^"]+": "\^|~' | head -10

# Python: check for unpinned deps
cat requirements.txt 2>/dev/null | grep -v "==" | grep -v "^#" | grep -v "^$" | head -10
```

---

### PW.4 — Secure Coding Practices

#### Secrets Detection

```bash
# Hardcoded secrets — broad scan
grep -rn --include="*.js" --include="*.ts" --include="*.py" --include="*.java" \
     --include="*.go" --include="*.rb" --include="*.env" \
     -E "(password|secret|api_key|apikey|token|private_key)\s*=\s*['\"][^'\"]{6,}['\"]" \
     . 2>/dev/null | grep -v "test\|spec\|mock\|example\|placeholder\|TODO" | head -20

# AWS key patterns
grep -rn "AKIA[0-9A-Z]{16}" . 2>/dev/null | head -5

# Private key material
grep -rn "BEGIN.*PRIVATE KEY\|BEGIN RSA" . 2>/dev/null | head -5
```

#### Cryptography

```bash
# Weak hashing (MD5, SHA1 for security purposes)
grep -rn --include="*.js" --include="*.ts" --include="*.py" --include="*.java" \
     "md5\|sha1\|SHA1\|createHash.*md5\|hashlib\.md5\|hashlib\.sha1\|MessageDigest.*MD5" \
     . 2>/dev/null | grep -v "test\|spec\|checksum\|etag\|content-hash" | head -10

# Weak cipher modes (ECB)
grep -rn "AES.*ECB\|ECB.*AES\|Cipher.*ECB\|createCipheriv.*ecb" \
     --include="*.js" --include="*.ts" --include="*.py" --include="*.java" \
     . 2>/dev/null | head -10

# Random number generation quality
grep -rn "Math\.random\|random\.random()\|rand()" \
     --include="*.js" --include="*.ts" --include="*.py" \
     . 2>/dev/null | grep -v "test\|spec\|seed\|id\|color\|shuffle\|sample" | head -10
```

#### Input Validation

```bash
# SQL injection risk — string concatenation in queries
grep -rn --include="*.js" --include="*.ts" --include="*.py" --include="*.java" \
     -E "query\(.*\+|execute\(.*\%|raw\(.*\+|format\(.*SQL" \
     . 2>/dev/null | head -10

# Dangerous eval usage
grep -rn "eval(\|exec(\|new Function(" \
     --include="*.js" --include="*.ts" . 2>/dev/null \
     | grep -v "test\|spec\|node_modules" | head -10

# Unsafe YAML loading (Python)
grep -rn "yaml\.load(" --include="*.py" . 2>/dev/null \
     | grep -v "safe_load\|Loader=yaml.SafeLoader" | head -10

# Unsafe deserialization (Python)
grep -rn "pickle\.loads\|pickle\.load(" --include="*.py" . 2>/dev/null | head -5
```

#### Authentication / Authorization Patterns

```bash
# JWT usage — look for alg:none risk, missing expiry
grep -rn "jwt\.sign\|jwt\.decode\|jwt\.verify" \
     --include="*.js" --include="*.ts" . 2>/dev/null | head -10

# Password hashing library usage
grep -rn "bcrypt\|argon2\|scrypt\|pbkdf2" \
     --include="*.js" --include="*.ts" --include="*.py" \
     . 2>/dev/null | head -5

# localStorage for tokens (should be httpOnly cookies)
grep -rn "localStorage\.set\|sessionStorage\.set" \
     --include="*.js" --include="*.ts" --include="*.jsx" --include="*.tsx" \
     . 2>/dev/null | grep -i "token\|jwt\|auth" | head -10
```

---

### PW.5 — Create Source Code by Adhering to Secure Coding Practices (Build)

```bash
# Dockerfile security patterns
find . -name "Dockerfile*" | xargs grep -l "." 2>/dev/null | head -5

# Check for root user in Dockerfile
grep -n "USER root\|USER 0" Dockerfile 2>/dev/null
grep -n "^USER" Dockerfile 2>/dev/null  # should be non-root

# Check for pinned base image digests vs floating tags
grep "^FROM" Dockerfile 2>/dev/null

# Secrets in Dockerfile (ARG/ENV for secrets)
grep -n "ARG.*SECRET\|ARG.*PASSWORD\|ARG.*TOKEN\|ENV.*SECRET\|ENV.*PASSWORD" \
     Dockerfile 2>/dev/null | head -10

# Multi-stage build (reduces attack surface)
grep -c "^FROM" Dockerfile 2>/dev/null

# .dockerignore present
ls .dockerignore 2>/dev/null
```

---

### PW.6 — Review the Software for Security Vulnerabilities

```bash
# PR review evidence — require reviews in CI
grep -r "required.*reviewers\|minimum.*approvals\|review.*required" \
     .github/workflows/ 2>/dev/null | head -10

# Automated review tooling in CI
grep -r "semgrep\|sonarqube\|codeql\|snyk.*code\|checkmarx\|veracode" \
     .github/workflows/ 2>/dev/null | head -10

# Pull request template with security checklist
cat .github/pull_request_template.md 2>/dev/null
```

---

### PW.7 — Test the Software for Security Vulnerabilities (SAST/DAST/SCA)

```bash
# SAST in CI pipeline
grep -rn "semgrep\|codeql\|snyk.*code\|sonar\|bandit\|gosec\|spotbugs\|eslint.*security" \
     .github/workflows/ 2>/dev/null | head -10

# SCA / dependency scanning in CI
grep -rn "npm audit\|pip-audit\|trivy\|grype\|snyk.*test\|dependency-check\|safety" \
     .github/workflows/ 2>/dev/null | head -10

# DAST configuration
find . -name "zap*.yaml" -o -name "burp*.yaml" -o -name "*dast*" 2>/dev/null | head -5

# Container scanning in CI
grep -rn "trivy\|grype\|clair\|docker.*scan\|scout" \
     .github/workflows/ 2>/dev/null | head -10

# Secret scanning in CI
grep -rn "gitleaks\|trufflehog\|detect-secrets\|secret.*scan" \
     .github/workflows/ 2>/dev/null | head -10
```

---

### PW.8 — Ensure the Executable Code is Secure (IaC / Deploy Config)

```bash
# Terraform security scanning
find . -name "*.tf" | head -5
grep -rn "tfsec\|checkov\|terrascan\|infracost" .github/workflows/ 2>/dev/null | head -5

# Kubernetes manifests — check for privileged containers, hostNetwork, root
find . -name "*.yaml" -o -name "*.yml" | xargs grep -l "kind: Deployment\|kind: Pod" \
     2>/dev/null | head -5
# Then check those files for:
grep -rn "privileged: true\|hostNetwork: true\|runAsUser: 0\|allowPrivilegeEscalation: true" \
     --include="*.yaml" --include="*.yml" . 2>/dev/null | head -10

# Helm chart values for security
find . -name "values.yaml" | xargs grep -l "security\|podSecurity" 2>/dev/null | head -5

# Network policies present
find . -name "*.yaml" | xargs grep -l "NetworkPolicy" 2>/dev/null | head -5
```

---

### PW.9 — Configure the Software to Have a Secure Baseline

```bash
# Security headers middleware (Node.js)
grep -rn "helmet\|cors\|csp\|hsts" \
     --include="*.js" --include="*.ts" . 2>/dev/null | head -10

# Rate limiting
grep -rn "rateLimit\|rate.limit\|throttle\|slowDown" \
     --include="*.js" --include="*.ts" --include="*.py" . 2>/dev/null | head -10

# HTTPS enforcement
grep -rn "force.*https\|redirect.*https\|http.*to.*https\|HSTS" \
     --include="*.js" --include="*.ts" --include="*.py" --include="*.tf" \
     . 2>/dev/null | head -10

# Secure cookie flags
grep -rn "httpOnly\|sameSite\|secure.*true\|SameSite" \
     --include="*.js" --include="*.ts" --include="*.py" . 2>/dev/null | head -10
```

---

## RV — Respond to Vulnerabilities

### RV.1 — Gather Information to Identify Potential Vulnerabilities

```bash
# Dependency vulnerability scanning in CI (see PW.7 checks)
# Automated CVE monitoring
find . -name "dependabot.yml" -o -name "renovate.json" -o -name "renovate.json5" \
     2>/dev/null | head -5
cat .github/dependabot.yml 2>/dev/null
cat renovate.json 2>/dev/null

# npm audit report
npm audit --json 2>/dev/null | python3 -c \
  "import json,sys; d=json.load(sys.stdin); print(f\"Critical: {d['metadata']['vulnerabilities']['critical']}, High: {d['metadata']['vulnerabilities']['high']}\")" \
  2>/dev/null

# pip-audit
pip-audit 2>/dev/null | head -20
```

---

### RV.2 — Assess, Prioritize, and Remediate Vulnerabilities

```bash
# CHANGELOG / release notes referencing security fixes
grep -i "security\|CVE\|vuln\|fix.*exploit\|patch" CHANGELOG.md 2>/dev/null | head -20

# Git log for security fixes
git log --oneline --all 2>/dev/null | grep -i "security\|CVE\|fix.*vuln\|patch" | head -10

# GitHub Security Advisories (GHSA) references
grep -rn "GHSA\|CVE-" --include="*.md" --include="*.txt" . 2>/dev/null | head -10

# Dependabot PRs / auto-merge configuration
grep -r "auto.*merge\|dependabot.*merge" .github/workflows/ 2>/dev/null | head -5
```

---

### RV.3 — Analyze Vulnerabilities to Identify Root Causes

```bash
# Post-mortem / retrospective documents
find . -iname "*postmortem*" -o -iname "*post-mortem*" \
       -o -iname "*retrospective*" -o -iname "*incident*report*" 2>/dev/null | head -10

# Architecture Decision Records (ADRs) referencing security decisions
find . -name "adr" -type d 2>/dev/null
find . -path "*/docs/decisions*" -o -path "*/docs/adr*" 2>/dev/null | head -10
grep -rn "security\|vuln" docs/ 2>/dev/null | grep -i "decision\|adr\|record" | head -10
```

---

## Stack-Specific Supplemental Checks

### Node.js / TypeScript

```bash
# Check for known-bad packages
npm ls 2>/dev/null | grep -i "event-stream\|flatmap-stream" | head -5

# Check .npmrc for registry configuration
cat .npmrc 2>/dev/null

# Verify scripts in package.json don't run untrusted code
cat package.json 2>/dev/null | python3 -c "import json,sys; p=json.load(sys.stdin); [print(k,v) for k,v in p.get('scripts',{}).items()]"
```

### Python

```bash
# Check for use of dangerous functions
grep -rn "__import__\|importlib\.import_module\|subprocess.*shell=True\|os\.system" \
     --include="*.py" . 2>/dev/null | head -10

# Verify requirements are pinned
grep -v "==" requirements.txt 2>/dev/null | grep -v "^#\|^$\|-r " | head -10
```

### Java / Maven / Gradle

```bash
# Maven dependency check plugin configured
grep -r "dependency-check\|owasp" pom.xml build.gradle 2>/dev/null | head -5

# Deserialization risk
grep -rn "ObjectInputStream\|readObject\|XMLDecoder" --include="*.java" . 2>/dev/null | head -10

# Spring Security configured
grep -rn "SecurityFilterChain\|WebSecurityConfigurerAdapter\|@EnableWebSecurity" \
     --include="*.java" . 2>/dev/null | head -5
```

### Docker / Kubernetes

```bash
# Full Dockerfile analysis
cat Dockerfile 2>/dev/null

# Check for secrets baked into image layers
grep -n "COPY.*\.env\|ADD.*\.env\|COPY.*secret\|COPY.*credentials" Dockerfile 2>/dev/null

# K8s pod security standards
grep -rn "podSecurityContext\|securityContext\|runAsNonRoot\|readOnlyRootFilesystem" \
     --include="*.yaml" --include="*.yml" . 2>/dev/null | head -10

# Resource limits set (DoS prevention)
grep -rn "resources:\|limits:\|requests:" \
     --include="*.yaml" --include="*.yml" . 2>/dev/null | head -10
```

### Terraform / IaC

```bash
# Public S3 buckets
grep -rn "acl.*public\|public_access.*false\|block_public" \
     --include="*.tf" . 2>/dev/null | head -10

# Encryption at rest
grep -rn "encrypted\|kms_key\|server_side_encryption" \
     --include="*.tf" . 2>/dev/null | head -10

# Overly permissive IAM
grep -rn "\"*\"\|Action.*\*\|Resource.*\*" \
     --include="*.tf" --include="*.json" . 2>/dev/null \
     | grep -i "iam\|policy\|role" | head -10

# Logging enabled
grep -rn "logging\|cloudtrail\|audit.*log" \
     --include="*.tf" . 2>/dev/null | head -10
```
