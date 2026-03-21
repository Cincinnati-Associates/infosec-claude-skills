# OWASP Top 10 (2021) — Full Reference

Detailed vulnerability patterns, detection signals, and fix examples for each OWASP Top 10 (2021) category across TypeScript/Node.js, Python, and Java.

---

## A01:2021 — Broken Access Control

### What It Is
Access control enforces that users cannot act outside their intended permissions. Failures lead to unauthorized data access, privilege escalation, or destructive actions.

### Detection Signals
- Routes/endpoints with no authentication middleware
- Object IDs in URLs fetched without ownership check (`/api/orders/123`)
- CORS configured with `Access-Control-Allow-Origin: *` on credentialed endpoints
- Admin functionality reachable by non-admin roles
- `allowedOrigins` lists that include `null` or wildcard patterns

### TypeScript/Node.js

```typescript
// WRONG — fetches any order by ID, no ownership check
app.get('/api/orders/:id', authenticate, async (req, res) => {
  const order = await db.orders.findById(req.params.id);
  res.json(order);
});

// CORRECT — validates the order belongs to the requesting user
app.get('/api/orders/:id', authenticate, async (req, res) => {
  const order = await db.orders.findOne({
    id: req.params.id,
    userId: req.user.id,   // ownership check
  });
  if (!order) return res.status(404).json({ error: 'Not found' });
  res.json(order);
});

// CORRECT — role-based guard middleware
function requireRole(role: string) {
  return (req: Request, res: Response, next: NextFunction) => {
    if (!req.user?.roles.includes(role)) {
      return res.status(403).json({ error: 'Forbidden' });
    }
    next();
  };
}
app.delete('/api/admin/users/:id', authenticate, requireRole('admin'), deleteUser);
```

### Python (FastAPI)

```python
# WRONG
@app.get("/documents/{doc_id}")
async def get_document(doc_id: int, user=Depends(get_current_user)):
    return await db.documents.get(doc_id)  # no ownership check

# CORRECT
@app.get("/documents/{doc_id}")
async def get_document(doc_id: int, user=Depends(get_current_user)):
    doc = await db.documents.get(doc_id)
    if not doc or doc.owner_id != user.id:
        raise HTTPException(status_code=404)
    return doc
```

### Java (Spring)

```java
// CORRECT — method-level security with ownership check
@GetMapping("/api/orders/{id}")
@PreAuthorize("isAuthenticated()")
public ResponseEntity<Order> getOrder(@PathVariable Long id, Authentication auth) {
    Order order = orderService.findByIdAndOwner(id, auth.getName());
    return order != null ? ResponseEntity.ok(order) : ResponseEntity.notFound().build();
}
```

---

## A02:2021 — Cryptographic Failures

### What It Is
Sensitive data (passwords, PII, card numbers) exposed due to weak or missing encryption, poor key management, or insecure transmission.

### Detection Signals
- Passwords hashed with MD5, SHA-1, or SHA-256 (without salt/iterations)
- Secrets hardcoded in source (`const SECRET = "abc123"`)
- HTTP used for pages handling credentials or PII
- Database columns storing plaintext passwords, SSNs, or card numbers
- JWT signed with `alg: none` or a weak secret

### TypeScript/Node.js

```typescript
import bcrypt from 'bcrypt';
import crypto from 'crypto';

// WRONG
const hash = require('crypto').createHash('md5').update(password).digest('hex');

// CORRECT — bcrypt with cost factor ≥ 12
const SALT_ROUNDS = 12;
const hash = await bcrypt.hash(password, SALT_ROUNDS);
const isValid = await bcrypt.compare(inputPassword, hash);

// WRONG — hardcoded secret
const token = jwt.sign(payload, 'mysecret');

// CORRECT — secret from environment, minimum 256 bits
const token = jwt.sign(payload, process.env.JWT_SECRET!, {
  algorithm: 'HS256',
  expiresIn: '15m',
});

// Encrypt PII at rest (AES-256-GCM)
function encrypt(plaintext: string, key: Buffer): { iv: string; tag: string; data: string } {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  return {
    iv: iv.toString('hex'),
    tag: cipher.getAuthTag().toString('hex'),
    data: encrypted.toString('hex'),
  };
}
```

### Python

```python
from passlib.hash import argon2
import os

# WRONG
import hashlib
hashed = hashlib.sha256(password.encode()).hexdigest()

# CORRECT — argon2id
hashed = argon2.hash(password)
is_valid = argon2.verify(password, hashed)

# Secrets from environment only
import os
SECRET_KEY = os.environ["SECRET_KEY"]  # raises if missing — fail fast
```

### Java (Spring)

```java
// CORRECT — BCryptPasswordEncoder (cost 12)
@Bean
public PasswordEncoder passwordEncoder() {
    return new BCryptPasswordEncoder(12);
}

// In service
String hashed = passwordEncoder.encode(rawPassword);
boolean valid = passwordEncoder.matches(rawPassword, hashed);
```

---

## A03:2021 — Injection

### What It Is
Untrusted data sent to an interpreter (SQL, OS shell, LDAP, XML) as part of a command, allowing attackers to alter execution.

### Detection Signals
- Template literals or string concatenation in query strings
- `exec()`, `spawn()`, `subprocess.run(shell=True)` with user input
- LDAP filters built from user input
- XML parsing without disabling external entities (XXE)

### TypeScript/Node.js

```typescript
// WRONG — SQL injection
const rows = await db.query(`SELECT * FROM users WHERE email = '${req.body.email}'`);

// CORRECT — parameterized query
const rows = await db.query('SELECT * FROM users WHERE email = $1', [req.body.email]);

// CORRECT — ORM (Prisma)
const user = await prisma.user.findUnique({ where: { email: req.body.email } });

// WRONG — command injection
const { exec } = require('child_process');
exec(`convert ${req.query.file} output.png`);

// CORRECT — avoid shell, use array args, validate input
import { execFile } from 'child_process';
const allowedFiles = /^[a-zA-Z0-9_\-]+\.(png|jpg|jpeg)$/;
if (!allowedFiles.test(req.query.file)) throw new Error('Invalid filename');
execFile('convert', [req.query.file, 'output.png'], callback);
```

### Python

```python
# WRONG
cursor.execute(f"SELECT * FROM users WHERE email = '{email}'")

# CORRECT — parameterized
cursor.execute("SELECT * FROM users WHERE email = %s", (email,))

# CORRECT — ORM (SQLAlchemy)
user = session.query(User).filter_by(email=email).first()

# WRONG — command injection
import subprocess
subprocess.run(f"ping {host}", shell=True)

# CORRECT
import shlex
subprocess.run(["ping", "-c", "1", host])  # no shell, array args
```

### Java

```java
// WRONG — JDBC with string concatenation
Statement stmt = conn.createStatement();
ResultSet rs = stmt.executeQuery("SELECT * FROM users WHERE email = '" + email + "'");

// CORRECT — PreparedStatement
PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE email = ?");
ps.setString(1, email);
ResultSet rs = ps.executeQuery();

// CORRECT — JPA/Hibernate named parameter
TypedQuery<User> q = em.createQuery("SELECT u FROM User u WHERE u.email = :email", User.class);
q.setParameter("email", email);
```

---

## A04:2021 — Insecure Design

### What It Is
Missing security controls at the design level — no rate limiting, no abuse-case thinking, no threat modelling. Cannot be patched in; must be redesigned.

### Detection Signals
- No rate limiting on password reset, login, or OTP endpoints
- Predictable resource IDs (sequential integers) for sensitive objects
- Business flows with no anti-abuse controls (unlimited coupon redemptions, unbounded free trials)
- No account lockout after repeated failures

### TypeScript/Node.js

```typescript
import rateLimit from 'express-rate-limit';

// Rate limit auth endpoints
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,  // 15 minutes
  max: 10,
  message: { error: 'Too many attempts, try again later' },
  standardHeaders: true,
  legacyHeaders: false,
});
app.post('/auth/login', authLimiter, loginHandler);
app.post('/auth/reset-password', authLimiter, resetHandler);

// Use non-sequential IDs for sensitive resources
import { randomUUID } from 'crypto';
const orderId = randomUUID();  // not auto-increment integer
```

### Python (FastAPI + slowapi)

```python
from slowapi import Limiter
from slowapi.util import get_remote_address

limiter = Limiter(key_func=get_remote_address)

@app.post("/auth/login")
@limiter.limit("10/15minutes")
async def login(request: Request, credentials: LoginSchema):
    ...
```

---

## A05:2021 — Security Misconfiguration

### What It Is
Insecure default configurations, unnecessary features enabled, verbose error messages, missing security headers.

### Detection Signals
- `DEBUG=True` / `NODE_ENV=development` in production
- Default admin credentials not changed
- Directory listing enabled
- Stack traces returned in API error responses
- Missing `helmet` or equivalent security header middleware

### TypeScript/Node.js

```typescript
import helmet from 'helmet';
import express from 'express';

const app = express();

// Apply security headers
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      objectSrc: ["'none'"],
      upgradeInsecureRequests: [],
    },
  },
  hsts: { maxAge: 31536000, includeSubDomains: true, preload: true },
}));

// Never expose stack traces in production
app.use((err: Error, req: Request, res: Response, next: NextFunction) => {
  console.error(err);  // log internally
  res.status(500).json({ error: 'Internal server error' });  // generic to client
});

// Disable X-Powered-By
app.disable('x-powered-by');
```

### Python (Flask + Talisman)

```python
from flask_talisman import Talisman

app = Flask(__name__)
Talisman(app,
    force_https=True,
    strict_transport_security=True,
    content_security_policy={'default-src': "'self'"},
)

# Never show debug in production
app.config['DEBUG'] = os.environ.get('DEBUG', 'false').lower() == 'true'
app.config['PROPAGATE_EXCEPTIONS'] = False
```

### Java (Spring Security)

```java
@Configuration
@EnableWebSecurity
public class SecurityConfig {
    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
            .headers(headers -> headers
                .frameOptions(HeadersConfigurer.FrameOptionsConfig::deny)
                .contentTypeOptions(Customizer.withDefaults())
                .httpStrictTransportSecurity(hsts -> hsts
                    .maxAgeInSeconds(31536000)
                    .includeSubDomains(true))
            )
            .sessionManagement(sm -> sm
                .sessionCreationPolicy(SessionCreationPolicy.STATELESS));
        return http.build();
    }
}
```

---

## A06:2021 — Vulnerable and Outdated Components

### What It Is
Using components with known vulnerabilities (CVEs). Attackers can exploit published exploits automatically.

### Detection Signals
- `npm audit` / `pip audit` / `mvn dependency-check` reporting HIGH/CRITICAL CVEs
- Dependencies pinned to old major versions
- No automated dependency update tooling (Dependabot, Renovate)
- Container base images using EOL OS versions

### Mitigation Patterns

```bash
# Node.js — check and fix
npm audit
npm audit fix

# Python
pip install pip-audit
pip-audit

# Java (Maven)
mvn org.owasp:dependency-check-maven:check

# Docker — scan image
docker scout cves myapp:latest
trivy image myapp:latest
```

```yaml
# .github/dependabot.yml — automated updates
version: 2
updates:
  - package-ecosystem: "npm"
    directory: "/"
    schedule:
      interval: "weekly"
    open-pull-requests-limit: 10
  - package-ecosystem: "docker"
    directory: "/"
    schedule:
      interval: "weekly"
```

---

## A07:2021 — Identification and Authentication Failures

### What It Is
Broken authentication mechanisms — weak passwords, missing MFA, improper session management, credential stuffing susceptibility.

### Detection Signals
- No lockout or rate limiting on login
- Session tokens not rotated after login (session fixation)
- Tokens stored in `localStorage` instead of `httpOnly` cookies
- Password reset links that don't expire
- Missing MFA on sensitive operations

### TypeScript/Node.js

```typescript
import { randomBytes, timingSafeEqual } from 'crypto';

// Secure session configuration
app.use(session({
  secret: process.env.SESSION_SECRET!,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'strict',
    maxAge: 15 * 60 * 1000,  // 15 minutes
  },
}));

// Regenerate session ID after login (prevents session fixation)
app.post('/auth/login', async (req, res) => {
  const user = await validateCredentials(req.body);
  if (!user) return res.status(401).json({ error: 'Invalid credentials' });

  req.session.regenerate((err) => {
    if (err) return res.status(500).json({ error: 'Session error' });
    req.session.userId = user.id;
    res.json({ success: true });
  });
});

// Timing-safe token comparison (prevents timing attacks)
function safeCompare(a: string, b: string): boolean {
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

// Expiring password reset tokens
async function createResetToken(userId: string): Promise<string> {
  const token = randomBytes(32).toString('hex');
  const expiresAt = new Date(Date.now() + 60 * 60 * 1000); // 1 hour
  await db.resetTokens.create({ userId, token, expiresAt });
  return token;
}
```

---

## A08:2021 — Software and Data Integrity Failures

### What It Is
Code and infrastructure not protected against integrity violations — unverified updates, insecure deserialization, CI/CD pipeline injection.

### Detection Signals
- `eval()`, `new Function()`, or `pickle.loads()` on untrusted input
- CDN scripts without Subresource Integrity (SRI) hashes
- CI/CD pipelines that pull from unversioned/unverified external sources
- `yaml.load()` without SafeLoader

### TypeScript/Node.js

```typescript
import { z } from 'zod';

// WRONG — deserializing unvalidated JSON
const data = JSON.parse(req.body.payload);
data.role;  // attacker can inject arbitrary fields

// CORRECT — validate with schema
const PayloadSchema = z.object({
  userId: z.string().uuid(),
  action: z.enum(['read', 'write']),
});
const data = PayloadSchema.parse(JSON.parse(req.body.payload));

// WRONG — eval on user input
eval(req.query.expr);

// CDN scripts must include SRI
// <script src="https://cdn.example.com/lib.js"
//         integrity="sha384-<hash>"
//         crossorigin="anonymous"></script>
```

### Python

```python
import yaml

# WRONG
data = yaml.load(user_input)  # arbitrary code execution

# CORRECT
data = yaml.safe_load(user_input)

# WRONG
import pickle
obj = pickle.loads(untrusted_bytes)

# CORRECT — use JSON + schema validation instead
import json
from pydantic import BaseModel

class Payload(BaseModel):
    user_id: str
    action: str

data = Payload.model_validate_json(untrusted_string)
```

---

## A09:2021 — Security Logging and Monitoring Failures

### What It Is
Insufficient logging of security events, no alerting on failures, logs containing sensitive data, logs not protected from tampering.

### Detection Signals
- No logging on failed logins, access denials, or input validation failures
- `console.log(req.body)` — may include passwords or tokens
- No centralized log aggregation or alerting
- Logs stored without integrity protection

### TypeScript/Node.js

```typescript
import winston from 'winston';

const logger = winston.createLogger({
  level: 'info',
  format: winston.format.combine(
    winston.format.timestamp(),
    winston.format.json(),
  ),
  transports: [new winston.transports.Console()],
});

// Redact sensitive fields before logging
function redact(obj: Record<string, unknown>): Record<string, unknown> {
  const SENSITIVE = new Set(['password', 'token', 'secret', 'authorization', 'cookie', 'creditCard', 'ssn']);
  return Object.fromEntries(
    Object.entries(obj).map(([k, v]) => [k, SENSITIVE.has(k.toLowerCase()) ? '[REDACTED]' : v])
  );
}

// Log security events
app.post('/auth/login', async (req, res) => {
  const user = await validateCredentials(req.body);
  if (!user) {
    logger.warn('auth.login.failed', {
      email: req.body.email,
      ip: req.ip,
      userAgent: req.headers['user-agent'],
    });
    return res.status(401).json({ error: 'Invalid credentials' });
  }
  logger.info('auth.login.success', { userId: user.id, ip: req.ip });
  // ...
});
```

### Python

```python
import logging
import json

SENSITIVE_KEYS = {'password', 'token', 'secret', 'authorization', 'cookie'}

class RedactingFilter(logging.Filter):
    def filter(self, record):
        if hasattr(record, 'data') and isinstance(record.data, dict):
            record.data = {
                k: '[REDACTED]' if k.lower() in SENSITIVE_KEYS else v
                for k, v in record.data.items()
            }
        return True

logger = logging.getLogger(__name__)
logger.addFilter(RedactingFilter())
```

---

## A10:2021 — Server-Side Request Forgery (SSRF)

### What It Is
The server fetches a URL supplied or influenced by the user, allowing attackers to reach internal services, cloud metadata endpoints, or other resources.

### Detection Signals
- `fetch(req.query.url)`, `axios.get(req.body.webhookUrl)`, `requests.get(user_url)`
- URL redirect endpoints that follow redirects to internal addresses
- PDF/image generation services that load URLs
- File import features accepting remote URLs

### TypeScript/Node.js

```typescript
import { URL } from 'url';
import ipRangeCheck from 'ip-range-check';

const ALLOWED_SCHEMES = new Set(['http:', 'https:']);
const BLOCKED_RANGES = [
  '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16',
  '127.0.0.0/8', '169.254.0.0/16', '::1/128', 'fc00::/7',
];

async function safeRequest(rawUrl: string): Promise<Response> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error('Invalid URL');
  }

  if (!ALLOWED_SCHEMES.has(parsed.protocol)) {
    throw new Error('Scheme not allowed');
  }

  // Resolve hostname to IP and block private ranges
  const { address } = await dns.promises.lookup(parsed.hostname);
  if (ipRangeCheck(address, BLOCKED_RANGES)) {
    throw new Error('Target IP is in a blocked range');
  }

  // Disable redirect following (or re-validate after each redirect)
  return fetch(rawUrl, { redirect: 'error' });
}
```

### Python

```python
import ipaddress
import socket
from urllib.parse import urlparse
import httpx

BLOCKED = [
    ipaddress.ip_network('10.0.0.0/8'),
    ipaddress.ip_network('172.16.0.0/12'),
    ipaddress.ip_network('192.168.0.0/16'),
    ipaddress.ip_network('127.0.0.0/8'),
    ipaddress.ip_network('169.254.0.0/16'),
]

def safe_fetch(url: str) -> httpx.Response:
    parsed = urlparse(url)
    if parsed.scheme not in ('http', 'https'):
        raise ValueError('Scheme not allowed')
    ip = socket.gethostbyname(parsed.hostname)
    addr = ipaddress.ip_address(ip)
    if any(addr in net for net in BLOCKED):
        raise ValueError('Target IP in blocked range')
    return httpx.get(url, follow_redirects=False, timeout=10)
```

### Java

```java
private static final List<String> ALLOWED_HOSTS = List.of("api.example.com", "cdn.example.com");

public String safeFetch(String url) throws IOException {
    URL parsed = new URL(url);
    if (!List.of("http", "https").contains(parsed.getProtocol())) {
        throw new SecurityException("Scheme not allowed");
    }
    if (!ALLOWED_HOSTS.contains(parsed.getHost())) {
        throw new SecurityException("Host not in allowlist");
    }
    // Use allowlist over IP-range check when possible
    HttpURLConnection conn = (HttpURLConnection) parsed.openConnection();
    conn.setInstanceFollowRedirects(false);
    // ... read response
}
```
