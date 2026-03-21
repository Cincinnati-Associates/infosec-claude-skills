# Security Checklists by Development Phase

Use these checklists during design, implementation, and review to catch OWASP issues before they ship.

---

## Design Phase

Use before writing code, during architecture review, or when designing a new feature.

### Authentication & Sessions
- [ ] Passwords hashed with bcrypt, scrypt, or argon2 (cost factor ≥ 12)
- [ ] Session tokens are random (≥ 128 bits entropy), not predictable
- [ ] Session IDs regenerated after login (prevents session fixation)
- [ ] Session expiry set (short for access tokens: 15m–1h; longer for refresh tokens with rotation)
- [ ] Refresh tokens are single-use and stored hashed server-side
- [ ] MFA available on sensitive operations (account changes, payments)
- [ ] Password reset links expire (≤ 1 hour) and are single-use
- [ ] Account lockout or progressive delay after N failed attempts

### Authorization
- [ ] Access control decisions made server-side, not client-side
- [ ] Every endpoint has an explicit access control requirement documented
- [ ] Object-level authorization: every data access validates ownership
- [ ] Role-based checks applied via middleware, not ad-hoc in handlers
- [ ] Principle of least privilege: tokens/sessions carry only needed permissions
- [ ] Admin functionality is on a separate path/router with explicit role guard

### Data Protection
- [ ] PII and sensitive data identified and classified
- [ ] Sensitive data encrypted at rest (AES-256-GCM or equivalent)
- [ ] TLS enforced for all external communications (no HTTP fallback)
- [ ] Secrets stored in environment variables or a secrets manager (not source code)
- [ ] Credit card / financial data is tokenized (not stored raw)

### API Design
- [ ] Resource IDs are non-sequential (UUIDs, not auto-increment integers) for sensitive objects
- [ ] Response models use explicit DTOs (no ORM models returned directly)
- [ ] Update endpoints use field allowlists (no mass assignment)
- [ ] Pagination enforced with a maximum page size
- [ ] Rate limiting planned for all public and auth endpoints
- [ ] API versioning strategy defined (sunset policy for old versions)

---

## Implementation Phase

Apply these checks while writing code, during code review, or before opening a PR.

### Input Validation
- [ ] All user input validated before use (type, format, length, range)
- [ ] SQL queries use parameterized statements or ORM — no string concatenation
- [ ] HTML output encoded to prevent XSS (framework auto-escaping active)
- [ ] File uploads validated: MIME type, extension allowlist, max size
- [ ] Redirect targets validated against an allowlist of permitted paths/domains
- [ ] YAML parsed with SafeLoader; `eval()` / `new Function()` absent from codebase
- [ ] OS commands use array args (no `shell=True`, no string interpolation)

### Authentication Implementation
- [ ] JWT has `exp` claim; `alg: none` rejected by verifier config
- [ ] Tokens not placed in URLs or query parameters
- [ ] Tokens set in `httpOnly`, `Secure`, `SameSite=Strict` cookies for browser clients
- [ ] CSRF protection active for cookie-authenticated state-changing requests
- [ ] Timing-safe comparison used when verifying tokens or passwords (`timingSafeEqual`, `hmac.compare_digest`)

### Authorization Implementation
- [ ] Auth middleware applied before every protected route handler
- [ ] Ownership check present in every handler that accepts a resource ID
- [ ] 404 returned instead of 403 when user lacks access to a resource (avoids confirming existence)
- [ ] Admin endpoints tested with a non-admin token — confirm 403 is returned

### Error Handling & Logging
- [ ] All error responses return generic messages (`"Internal server error"`) — no stack traces, SQL errors, or internal paths
- [ ] Structured logging in place with sensitive field redaction
- [ ] Failed login, access denied, and validation failure events logged with IP + user agent
- [ ] No passwords, tokens, secrets, or PII in log statements
- [ ] Logging library configured with a production-safe level (no DEBUG in production)

### Security Headers
- [ ] `helmet` (Node.js) / `Talisman` (Python) / Spring Security headers configured
- [ ] `Content-Security-Policy` restricts inline scripts and untrusted sources
- [ ] `Strict-Transport-Security` with `max-age ≥ 1 year` and `includeSubDomains`
- [ ] `X-Content-Type-Options: nosniff`
- [ ] `X-Frame-Options: DENY` (or CSP `frame-ancestors 'none'`)
- [ ] CORS `Access-Control-Allow-Origin` restricted to known origins; not `*` with credentials

### Outbound Requests (SSRF)
- [ ] User-controlled URLs validated: scheme (http/https only), hostname allowlist or IP block list
- [ ] Private/internal IP ranges blocked before request is sent
- [ ] Redirects disabled or re-validated after each hop
- [ ] Timeout set on all outbound requests (≤ 10s)
- [ ] External API responses validated with a schema before use

### Dependencies
- [ ] `npm audit` / `pip-audit` / `mvn dependency-check` run — no CRITICAL/HIGH unresolved
- [ ] Lock files committed (`package-lock.json`, `poetry.lock`, `Pipfile.lock`)
- [ ] Dependabot or Renovate configured for automated updates

---

## Pre-Release / Security Review Phase

Run before shipping to production or during a dedicated security review sprint.

### Automated Scanning
- [ ] SAST tool run (Semgrep, Snyk Code, CodeQL)
- [ ] Dependency vulnerability scan run with no unresolved HIGH/CRITICAL findings
- [ ] Container image scanned (Trivy, Docker Scout) — base image is not EOL
- [ ] Secrets scanner run (`truffleHog`, `gitleaks`) — no secrets in git history

### Manual Review
- [ ] Threat model reviewed: all trust boundaries identified, attack surfaces documented
- [ ] Authentication flows manually tested: login, logout, token refresh, account lockout
- [ ] Authorization matrix verified: each role tested against each endpoint
- [ ] All file upload paths tested with malicious payloads (polyglot files, oversized files)
- [ ] Password reset flow tested: token expiry, single-use enforcement, no user enumeration
- [ ] Error responses reviewed: no stack traces, no internal info, generic messages confirmed

### Infrastructure & Configuration
- [ ] Environment variables confirmed — no secrets in `Dockerfile`, CI config, or committed `.env`
- [ ] Production `DEBUG` / verbose logging disabled
- [ ] Default admin credentials changed on all services
- [ ] Unnecessary features, endpoints, and HTTP methods disabled
- [ ] Health/metrics endpoints return no sensitive internal information
- [ ] TLS certificate valid, not expiring within 30 days
- [ ] HTTPS redirect enforced at load balancer or application level

### API-Specific
- [ ] OpenAPI/Swagger spec generated from code — all endpoints documented
- [ ] Deprecated API versions have sunset headers and a removal date
- [ ] Rate limiting active on: login, registration, password reset, OTP, payment endpoints
- [ ] Pagination limits enforced on all list endpoints
- [ ] No undocumented debug or admin endpoints reachable without auth

---

## Incident / Post-Mortem Checklist

Run after a security incident to close gaps and prevent recurrence.

- [ ] Root cause documented (which OWASP category, which control was missing)
- [ ] Affected data identified and breach notification obligations assessed
- [ ] Vulnerable code path patched and deployed
- [ ] Tokens, sessions, and API keys rotated if exposure is possible
- [ ] Log review completed: determine scope and timeline of exploit
- [ ] Detection rule added to SIEM / alerting so future attempts are caught
- [ ] Regression test added for the specific vulnerability
- [ ] Threat model updated to reflect new attack surface knowledge
- [ ] Checklist above re-run for related code paths

---

## Quick Severity Triage

Use this to decide how urgently to fix a finding:

| Severity | Definition | Response |
|----------|-----------|----------|
| **CRITICAL** | Unauthenticated access to sensitive data or RCE | Fix immediately, consider taking feature offline |
| **HIGH** | Auth bypass, privilege escalation, significant data leak | Fix in current sprint, no new features until resolved |
| **MEDIUM** | Requires specific conditions, limited blast radius | Fix in next sprint |
| **LOW** | Best practice deviation, no direct exploitability | Fix in backlog, document accepted risk if deferred |
