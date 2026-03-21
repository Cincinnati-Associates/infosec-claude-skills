# OWASP API Security Top 10 (2023) — Full Reference

Detailed vulnerability patterns, detection signals, and fix examples for each OWASP API Security Top 10 (2023) category across TypeScript/Node.js, Python, and Java.

---

## API1:2023 — Broken Object Level Authorization (BOLA)

### What It Is
API endpoints that accept object IDs and return data without verifying that the requesting user owns or has access to that object. Formerly IDOR (Insecure Direct Object Reference).

### Detection Signals
- `GET /api/invoices/:id` — ID from path, no ownership check in handler
- Numeric sequential IDs make enumeration trivial (`/orders/1`, `/orders/2`)
- Same endpoint used for both owner and admin without role branching

### TypeScript/Node.js

```typescript
// WRONG — fetches any record
app.get('/api/invoices/:id', authenticate, async (req, res) => {
  const invoice = await db.invoices.findById(req.params.id);
  res.json(invoice);
});

// CORRECT — ownership enforced at query level
app.get('/api/invoices/:id', authenticate, async (req, res) => {
  const invoice = await db.invoices.findOne({
    id: req.params.id,
    ownerId: req.user.id,
  });
  if (!invoice) return res.status(404).json({ error: 'Not found' });
  res.json(invoice);
});

// Helper — reusable ownership guard
async function assertOwns(
  model: { findOne: Function },
  id: string,
  userId: string,
): Promise<void> {
  const record = await model.findOne({ id, ownerId: userId });
  if (!record) throw Object.assign(new Error('Not found'), { status: 404 });
}
```

### Python (FastAPI)

```python
@app.get("/invoices/{invoice_id}")
async def get_invoice(invoice_id: int, user: User = Depends(get_current_user)):
    invoice = await db.invoices.get(invoice_id)
    if not invoice or invoice.owner_id != user.id:
        raise HTTPException(status_code=404)  # 404 not 403 — don't confirm existence
    return invoice
```

### Java (Spring)

```java
@GetMapping("/api/invoices/{id}")
public ResponseEntity<Invoice> getInvoice(@PathVariable Long id, Authentication auth) {
    return invoiceRepository
        .findByIdAndOwnerUsername(id, auth.getName())
        .map(ResponseEntity::ok)
        .orElse(ResponseEntity.notFound().build());
}
```

---

## API2:2023 — Broken Authentication

### What It Is
Weak token generation, missing rate limits on auth endpoints, tokens exposed in URLs or logs, no token expiry.

### Detection Signals
- JWT tokens without expiry (`exp` claim missing)
- Tokens passed as query parameters (`?token=abc`)
- No brute-force protection on `/auth/login` or `/auth/token`
- Refresh tokens that never expire
- Auth tokens logged in access logs (via query string)

### TypeScript/Node.js

```typescript
import jwt from 'jsonwebtoken';
import rateLimit from 'express-rate-limit';
import { randomBytes } from 'crypto';

// WRONG — no expiry, weak secret
const token = jwt.sign({ userId }, 'secret');

// CORRECT — strong secret, short-lived access token, separate refresh token
const accessToken = jwt.sign(
  { userId: user.id, role: user.role },
  process.env.JWT_SECRET!,
  { expiresIn: '15m', algorithm: 'HS256' }
);
const refreshToken = randomBytes(40).toString('hex');
await db.refreshTokens.create({
  token: refreshToken,
  userId: user.id,
  expiresAt: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000), // 7 days
});

// Return tokens in httpOnly cookies, never in response body for browser clients
res.cookie('accessToken', accessToken, {
  httpOnly: true,
  secure: true,
  sameSite: 'strict',
  maxAge: 15 * 60 * 1000,
});

// Rate limit auth endpoints
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  skipSuccessfulRequests: true,
});
app.post('/auth/login', loginLimiter, loginHandler);
```

### Python

```python
from datetime import datetime, timedelta, timezone
from jose import jwt, JWTError
import secrets

SECRET_KEY = os.environ["JWT_SECRET_KEY"]
ALGORITHM = "HS256"

def create_access_token(user_id: str) -> str:
    return jwt.encode(
        {"sub": user_id, "exp": datetime.now(timezone.utc) + timedelta(minutes=15)},
        SECRET_KEY,
        algorithm=ALGORITHM,
    )

def create_refresh_token() -> str:
    return secrets.token_hex(40)
```

---

## API3:2023 — Broken Object Property Level Authorization

### What It Is
API returns more object properties than the client needs (over-fetching / mass exposure), or allows clients to set properties they should not (mass assignment).

### Detection Signals
- ORM model returned directly without a DTO/serializer (exposes `passwordHash`, `role`, `isAdmin`)
- `Object.assign(user, req.body)` or `user.update(req.body)` without allowlist
- Serializers using `__all__` fields

### TypeScript/Node.js

```typescript
// WRONG — returns full DB model including passwordHash, internalNotes
app.get('/api/users/me', authenticate, async (req, res) => {
  const user = await db.users.findById(req.user.id);
  res.json(user);
});

// CORRECT — explicit DTO
interface UserDTO {
  id: string;
  email: string;
  displayName: string;
  createdAt: Date;
}
function toUserDTO(user: User): UserDTO {
  return { id: user.id, email: user.email, displayName: user.displayName, createdAt: user.createdAt };
}
app.get('/api/users/me', authenticate, async (req, res) => {
  const user = await db.users.findById(req.user.id);
  res.json(toUserDTO(user));
});

// WRONG — mass assignment
app.patch('/api/users/me', authenticate, async (req, res) => {
  await db.users.update(req.user.id, req.body);  // attacker can set role: 'admin'
});

// CORRECT — explicit allowlist
const { displayName, bio } = req.body;
await db.users.update(req.user.id, { displayName, bio });
```

### Python (FastAPI + Pydantic)

```python
# Response model strips unlisted fields automatically
class UserResponse(BaseModel):
    id: str
    email: str
    display_name: str
    created_at: datetime

@app.get("/users/me", response_model=UserResponse)
async def get_me(user: User = Depends(get_current_user)):
    return user  # Pydantic serializes only declared fields

# Update — explicit allowed fields
class UserUpdate(BaseModel):
    display_name: Optional[str] = None
    bio: Optional[str] = None
    # role is NOT here — cannot be updated via this endpoint
```

### Java (Spring)

```java
// Use a separate DTO — never expose entity directly
public record UserResponse(String id, String email, String displayName) {}

@GetMapping("/api/users/me")
public UserResponse getMe(Authentication auth) {
    User user = userService.findByUsername(auth.getName());
    return new UserResponse(user.getId(), user.getEmail(), user.getDisplayName());
}
```

---

## API4:2023 — Unrestricted Resource Consumption

### What It Is
No limits on request rate, payload size, query depth, or pagination size — leading to DoS, excessive costs, or resource exhaustion.

### Detection Signals
- No `limit` cap on list endpoints (`/api/items?limit=999999`)
- GraphQL queries without depth/complexity limits
- File upload endpoints without size limits
- No rate limiting at the API gateway or application level

### TypeScript/Node.js

```typescript
import rateLimit from 'express-rate-limit';
import slowDown from 'express-slow-down';

// Pagination enforcement
app.get('/api/items', authenticate, async (req, res) => {
  const page = Math.max(1, parseInt(req.query.page as string) || 1);
  const limit = Math.min(100, Math.max(1, parseInt(req.query.limit as string) || 20));
  const items = await db.items.findAll({ offset: (page - 1) * limit, limit });
  res.json({ items, page, limit });
});

// Payload size limit (in addition to express.json limit)
app.use(express.json({ limit: '100kb' }));

// Speed limiter — slow down repeat requests before blocking
const speedLimiter = slowDown({
  windowMs: 15 * 60 * 1000,
  delayAfter: 50,
  delayMs: (hits) => hits * 100,
});
app.use('/api/', speedLimiter);

// GraphQL — complexity + depth limits
import depthLimit from 'graphql-depth-limit';
import { createComplexityLimitRule } from 'graphql-validation-complexity';
const validationRules = [depthLimit(5), createComplexityLimitRule(1000)];
```

### Python

```python
from fastapi import Query

@app.get("/items")
async def list_items(
    page: int = Query(default=1, ge=1),
    limit: int = Query(default=20, ge=1, le=100),  # max 100
):
    offset = (page - 1) * limit
    return await db.items.find_all(offset=offset, limit=limit)
```

---

## API5:2023 — Broken Function Level Authorization

### What It Is
Admin or privileged functions are accessible to lower-privilege users because authorization checks are missing or rely on obscurity (hidden URLs, HTTP methods).

### Detection Signals
- Admin endpoints (`/api/admin/*`, `/api/internal/*`) not behind role middleware
- Different HTTP methods on the same path with different privilege requirements but only one auth check
- Authorization based on UI hiding rather than server enforcement

### TypeScript/Node.js

```typescript
// Centralized role middleware
function requireRole(...roles: string[]) {
  return (req: Request, res: Response, next: NextFunction) => {
    if (!req.user || !roles.some(r => req.user!.roles.includes(r))) {
      return res.status(403).json({ error: 'Forbidden' });
    }
    next();
  };
}

// Apply to all admin routes via router
const adminRouter = express.Router();
adminRouter.use(authenticate, requireRole('admin'));
adminRouter.get('/users', listAllUsers);
adminRouter.delete('/users/:id', deleteUser);
app.use('/api/admin', adminRouter);

// Do NOT rely on the route being "hidden"
```

### Python (FastAPI)

```python
def require_admin(user: User = Depends(get_current_user)):
    if "admin" not in user.roles:
        raise HTTPException(status_code=403, detail="Admin only")
    return user

@app.delete("/admin/users/{user_id}")
async def delete_user(user_id: str, _: User = Depends(require_admin)):
    await db.users.delete(user_id)
```

---

## API6:2023 — Unrestricted Access to Sensitive Business Flows

### What It Is
Automated abuse of legitimate business flows — mass account creation, unlimited coupon redemption, credential stuffing, scalping bots.

### Detection Signals
- Purchase/checkout flow with no CAPTCHA or bot detection
- Password reset with no throttle per email address
- Referral or coupon codes with no per-user redemption limit
- Account creation with no email verification

### TypeScript/Node.js

```typescript
// Per-resource rate limiting (per email on password reset)
const resetLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,  // 1 hour
  max: 3,
  keyGenerator: (req) => req.body.email?.toLowerCase() || req.ip,
  message: { error: 'Too many reset requests for this email' },
});

// Enforce single redemption per user
app.post('/api/coupons/:code/redeem', authenticate, async (req, res) => {
  const existing = await db.redemptions.findOne({
    couponCode: req.params.code,
    userId: req.user.id,
  });
  if (existing) return res.status(409).json({ error: 'Already redeemed' });

  await db.$transaction([
    db.redemptions.create({ couponCode: req.params.code, userId: req.user.id }),
    db.orders.applyDiscount(req.body.orderId, req.params.code),
  ]);
  res.json({ success: true });
});
```

---

## API7:2023 — Server Side Request Forgery (SSRF)

See [owasp-top10-2021.md — A10:2021 SSRF](owasp-top10-2021.md) for full patterns. API-specific additions:

### API-Specific Detection Signals
- Webhook registration endpoints accepting arbitrary URLs
- Import-from-URL features (import spreadsheet from URL, fetch avatar from URL)
- PDF/screenshot generation services loading user-supplied URLs

### TypeScript/Node.js (Webhook validation)

```typescript
// Validate webhook URLs at registration time, not just at delivery
app.post('/api/webhooks', authenticate, async (req, res) => {
  const { url } = req.body;
  await assertSafeUrl(url);  // throws if internal IP/scheme

  // Also send a verification challenge — endpoint must echo it back
  const challenge = randomBytes(16).toString('hex');
  try {
    const response = await fetch(url, {
      method: 'POST',
      body: JSON.stringify({ challenge }),
      signal: AbortSignal.timeout(5000),
      redirect: 'error',
    });
    const data = await response.json();
    if (data.challenge !== challenge) throw new Error('Challenge mismatch');
  } catch {
    return res.status(400).json({ error: 'Webhook URL verification failed' });
  }

  await db.webhooks.create({ userId: req.user.id, url });
  res.json({ success: true });
});
```

---

## API8:2023 — Security Misconfiguration

### What It Is
Permissive CORS, unnecessary HTTP methods, debug endpoints exposed, default configs not hardened, missing TLS.

### Detection Signals
- `Access-Control-Allow-Origin: *` with `Access-Control-Allow-Credentials: true`
- `OPTIONS` returning all methods including unused ones
- `/api/debug`, `/api/health` returning internal system info
- HTTP (not HTTPS) endpoints in production

### TypeScript/Node.js

```typescript
import cors from 'cors';

const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || '').split(',').filter(Boolean);

app.use(cors({
  origin: (origin, callback) => {
    if (!origin || ALLOWED_ORIGINS.includes(origin)) {
      callback(null, true);
    } else {
      callback(new Error('Not allowed by CORS'));
    }
  },
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'PATCH'],
  allowedHeaders: ['Content-Type', 'Authorization'],
}));

// Health endpoint — never expose internals
app.get('/health', (req, res) => {
  res.json({ status: 'ok' });
  // Do NOT include: DB connection strings, env vars, version details, memory stats
});
```

---

## API9:2023 — Improper Inventory Management

### What It Is
Old or deprecated API versions left running, shadow/undocumented endpoints, or third-party-hosted APIs that bypass security controls.

### Detection Signals
- `/v1/` endpoints still active when `/v3/` is current
- Endpoints not listed in OpenAPI/Swagger spec
- Direct database or admin endpoints not behind the API gateway
- Third-party integrations bypassing auth middleware

### Mitigation Patterns

```typescript
// Version all routes explicitly
const v1Router = express.Router();
const v2Router = express.Router();

// Sunset deprecated versions with headers
v1Router.use((req, res, next) => {
  res.set('Deprecation', 'true');
  res.set('Sunset', 'Sat, 31 Dec 2025 23:59:59 GMT');
  res.set('Link', '</v2/>; rel="successor-version"');
  next();
});

app.use('/api/v1', v1Router);
app.use('/api/v2', v2Router);

// Generate OpenAPI spec from code — reject undocumented paths
// (use tools like tsoa, NestJS Swagger, or fastify-swagger)
```

---

## API10:2023 — Unsafe Consumption of External APIs

### What It Is
Trusting data from third-party APIs without validation — treating external responses as safe, following redirects blindly, no timeout or circuit breaker.

### Detection Signals
- Third-party API response passed directly to DB or rendered to users
- No schema validation on external API responses
- No timeout set on outbound HTTP calls
- Outbound requests that follow redirects without re-validation

### TypeScript/Node.js

```typescript
import { z } from 'zod';
import CircuitBreaker from 'opossum';

// Schema for external API response
const ExternalUserSchema = z.object({
  id: z.string(),
  email: z.string().email(),
  name: z.string().max(200),
  // Only declare fields you use — extra fields are stripped
});

async function fetchExternalUser(userId: string) {
  const response = await fetch(`https://api.partner.com/users/${userId}`, {
    signal: AbortSignal.timeout(5000),  // 5s timeout
    redirect: 'error',                  // no redirect following
    headers: { Authorization: `Bearer ${process.env.PARTNER_API_KEY}` },
  });

  if (!response.ok) throw new Error(`External API error: ${response.status}`);

  const raw = await response.json();
  return ExternalUserSchema.parse(raw);  // throws on unexpected shape
}

// Wrap with circuit breaker
const breaker = new CircuitBreaker(fetchExternalUser, {
  timeout: 5000,
  errorThresholdPercentage: 50,
  resetTimeout: 30000,
});
breaker.fallback(() => null);
```

### Python

```python
import httpx
from pydantic import BaseModel, EmailStr

class ExternalUser(BaseModel):
    id: str
    email: EmailStr
    name: str

async def fetch_external_user(user_id: str) -> ExternalUser:
    async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as client:
        resp = await client.get(
            f"https://api.partner.com/users/{user_id}",
            headers={"Authorization": f"Bearer {os.environ['PARTNER_API_KEY']}"},
        )
        resp.raise_for_status()
        return ExternalUser.model_validate(resp.json())
```
