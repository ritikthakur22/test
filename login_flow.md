# Baudhika ERP — Login, Token & Session Flow

This document explains the complete end-to-end authentication, MFA/OTP, cookie/token custody, BFF proxy, and session lifecycle across **Frontend (`BaudhikaERP-FE`)** and **Backend (`BaudhikaERP-BE`)**.

---

## 1. Architecture Overview: Two Planes + BFF Proxy

Authentication is strictly isolated into two planes:

1. **School (Tenant) Plane**: `/t/<slug>/login` (or `<slug>.localhost:3000/login`)
2. **Platform (Super-Admin) Plane**: `/login`

### BFF (Backend-for-Frontend) Security Model
The browser **never** holds or sees JWTs or refresh tokens in `localStorage`, `sessionStorage`, or JavaScript memory (`useSession` in Zustand is token-free).
- Auth actions (`login`, `verify-otp`, `session`, `logout`, `change-password`) hit Next.js Route Handlers at `/api/auth/*`.
- All other API calls go through the same-origin Next.js proxy at `/api/erp/[...path]`.
- Next.js stores the session credential inside an **`HttpOnly`, `SameSite=Strict`** cookie named `erp_sid` and attaches server-side authentication headers before forwarding to the NestJS backend (`NEXT_PUBLIC_API_URL`, default `http://localhost:4000`).

---

## 2. End-to-End Login & OTP Sequence Diagram

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant UI as Next.js UI (LoginPage / CredentialsStep / OtpStep)
    participant BFF as Next.js BFF (/api/auth/*)
    participant BE as NestJS Backend (TenantAuth / PlatformAuth)
    participant DB as Postgres (users, user_otp_challenges, user_sessions)

    User->>UI: Enter identifier (username/email/phone) + password
    UI->>BFF: POST /api/auth/school/login (or /platform/login)
    BFF->>BFF: isSameOriginRequest() + Zod + isValidSlug()
    BFF->>BE: POST /auth/browser/login (+ x-tenant-id, x-bff-secret)
    BE->>DB: Lookup user + check locked_until & passwordHash
    alt Wrong password or locked
        BE->>DB: Atomic failed_login_count++ (5 fails -> 15m lock)
        BE-->>BFF: 401 Invalid credentials
        BFF-->>UI: 401 Error
    else MFA required (Platform always, or School mfaEnabled / admin)
        BE->>DB: Invalidate old OTPs, insert HMAC-SHA256 OTP (5m TTL, max 5 tries)
        BE-->>User: Send 6-digit OTP via email
        BE-->>BFF: 200 { status: "otp_required", challengeId, destination }
        BFF-->>UI: 200 otp_required (No cookies set yet)
        User->>UI: Enter 6-digit OTP code
        UI->>BFF: POST /api/auth/school/verify-otp (or /platform/verify-otp)
        BFF->>BE: POST /auth/browser/verify-otp (+ x-tenant-id, x-bff-secret)
        BE->>DB: Atomic attempts++, verify HMAC hash, set consumed_at
        BE->>DB: Create session row & return sessionCredential
    else No MFA required (Non-admin School user)
        BE->>DB: Create session row & return sessionCredential
    end
    BE-->>BFF: 200 { status: "authenticated", mustChangePassword, sessionCredential }
    BFF->>BFF: encodeSession() -> v1.s.<slug>.<uuid>.<secret> (or v1.p...)
    BFF-->>UI: 200 { plane, slug, mustChangePassword } + Set-Cookie: erp_sid (HttpOnly, SameSite=Strict)
```

---

## 3. Protected API Request & Session Gate Flow

```mermaid
flowchart TD
    A[Page Load / Route Mount] --> B[SessionBoot: ensureSession]
    B --> C[GET /api/auth/session]
    C --> D{Valid erp_sid cookie?}
    D -- No --> E[Clear cookie -> authenticated: false]
    D -- Yes --> F[getBackendSession: validate with BE]
    F -- Valid --> G[useSession.setSession plane, slug]
    F -- 401 / Mismatch --> E

    G --> H[RequireAuth Gate]
    H --> I{authenticated && plane === expected && slug === urlSlug?}
    I -- No --> J[Clear session & redirect to /login or /t/slug/login]
    I -- Yes --> K{School plane & user not loaded?}
    K -- Yes --> L[GET /api/erp/auth/me -> hydrate roles & permissions]
    K -- No --> M{mustChangePassword?}
    L --> M
    M -- Yes --> N[Render PasswordChangeRequired screen]
    M -- No --> O[Render Protected Page]

    O --> P[App calls Axios /api/erp/...]
    P --> Q[BFF /api/erp/path: check Same-Origin & block /auth/*]
    Q --> R[Strip client cookie/auth, attach sessionHeaders + x-tenant-id]
    R --> S[Forward to NestJS Backend + Guard Check]
    S --> T[Return response with Cache-Control: private, no-store]
```

---

## 4. Detailed Step-by-Step Breakdown

### A. Step 1 — Credentials, Lockout & Enumeration Protection
- **Frontend UI**: `CredentialsStep` submits credentials via `schoolLogin()` or `platformLogin()` in `BaudhikaERP-FE/src/lib/api/auth.ts`.
- **Same-Origin Check**: `isSameOriginRequest()` in `BaudhikaERP-FE/src/server/auth-cookies.ts` rejects cross-site callers (`sec-fetch-site: cross-site | same-site` or mismatched `origin` vs `host`) with `403 Forbidden`.
- **Backend Validation** (`BaudhikaERP-BE/src/modules/tenant/auth/services/tenant-auth.service.ts`):
  - `classifyIdentifier()` identifies `username`, `email`, or `phone` (supporting Nepali phone variants via `phoneLookupVariants()`).
  - **Timing & Enumeration Defense**: Unknown users and locked accounts run `verifyDummy(password)` and return the same generic `401` message (`Invalid credentials. Repeated failures lock the account for 15 minutes.`).
  - **Account Lockout**: `recordFailure()` atomically increments `failed_login_count`. Reaching `LOCKOUT_THRESHOLD = 5` sets `locked_until` for `LOCKOUT_SECONDS = 900` (15 minutes) and resets the counter.
  - **Active Check**: Only after a valid password is verified does it check `user.status === UserStatus.ACTIVE` (`403 Account is not active`).

### B. Step 2 — MFA / OTP Challenge
- **When Required**:
  - **Platform Plane**: Always required on every login.
  - **School Plane**: Required when `user.mfaEnabled` is `true` or `access.requiresMfa(user.id)` is `true` (admin/principal roles).
- **OTP Storage & Verification**:
  - `startOtp()` invalidates prior unconsumed challenges for the user, generates a 6-digit code (`randomInt(0, 1_000_000)`), and hashes it with HMAC-SHA256 (`otp:${tenantId}:${userId}:${code}` using `TENANT_JWT_SECRET`).
  - Stored in `user_otp_challenges` with `OTP_TTL_MS = 5 minutes` and `OTP_MAX_ATTEMPTS = 5`.
  - `verifyOtp()` atomically increments `attempts` where `consumed_at IS NULL AND expires_at > now AND attempts < 5`, verifies the hash with `safeEqual()`, marks `consumed_at`, and verifies `emailVerifiedAt` if unset.

### C. Cookie Format & BFF Proxy (`erp_sid`)
- **Cookie Settings** (`BaudhikaERP-FE/src/server/auth-cookies.ts`):
  - Name: `erp_sid`
  - Flags: `httpOnly: true`, `sameSite: "strict"`, `path: "/"`, `maxAge: 7 days`, `secure: true` (production).
  - Legacy cookies (`erp_rt`, `erp_plane`, `erp_slug`) are explicitly cleared at `/` and `/api/auth` on login/logout.
- **Encoded Value** (`BaudhikaERP-FE/src/server/backend-session.ts`):
  - School: `v1.s.<slug>.<uuid>.<43-char-secret>`
  - Platform: `v1.p.<uuid>.<43-char-secret>`
  - `plane` and `slug` act as routing hints only; every request validates against the backend via `getBackendSession()`.
- **API Proxy** (`BaudhikaERP-FE/src/app/api/erp/[...path]/route.ts`):
  - Allows `public/*` routes without a cookie (for pre-login school branding).
  - Blocks direct proxy access to `/auth/*` and `/platform/auth/*` except `GET /auth/me`.
  - Strips incoming `cookie`, `authorization`, `x-bff-secret`, `if-none-match`, `if-modified-since`.
  - Attaches `authorization: BrowserSession <id>.<secret>`, `x-bff-secret`, and `x-tenant-id: session.slug`.
  - Sets `Cache-Control: private, no-store` on authenticated responses.

### D. Session Boot, Auth Gate & Logout
- **Memoized Boot**: `SessionBoot` (`src/components/auth/session-boot.tsx`) and `RequireAuth` (`src/components/auth/require-auth.tsx`) share one memoized `ensureSession()` call (`GET /api/auth/session`) per page load.
- **Plane & Tenant Isolation**: `RequireAuth` verifies `session.plane === plane` and `session.slug === urlSlug`. A platform session cannot open a school route, and School A's session cannot open School B's route.
- **Identity Hydration**: On the school plane, `RequireAuth` calls `schoolMe()` (`GET /api/erp/auth/me`) to populate `roles`, `permissions`, and `mustChangePassword` in `useSession` (`src/store/session-store.ts`).
- **Logout**: `POST /api/auth/logout` revokes the backend session first (`revokeBackendSession()`), then clears `erp_sid` and returns `204`. If revocation fails, the cookie is kept so sign-out can be retried.

---

## 5. Backend Token Rotation & Theft Detection (`BaudhikaERP-BE`)

```mermaid
flowchart LR
    T1[Session Row 1: family_id=F1] -->|POST /refresh| T2[Session Row 2: family_id=F1]
    T1 -.->|Marked revoked_at + replaced_by_id=Row2| T2
    T1 -->|Reused later by attacker!| X[Revoke ENTIRE family_id=F1 immediately]
```

In `BaudhikaERP-BE`:
- **Access JWT** (`15 min` TTL, `HS256`, audience `'tenant'` or `'platform'`): Payload `{ sub: userId, sid: familyId, tid: tenantId }`.
- **Refresh / Session Table**: `user_sessions` (tenant DB) and `platform_refresh_tokens` (master DB). Tokens are `<uuid>.<secret>` with `sha256(secret)` stored in `token_hash`.
  - Refresh TTL: **`7 days`** (`REFRESH_TTL_MS`)
  - Max Session Lifetime: **`30 days`** (`SESSION_MAX_MS`)
- **Guards** (`TenantAuthGuard` & `PlatformAuthGuard`):
  - Verify JWT signature, algorithm, audience, and tenant binding (`payload.tid === tenant.id`).
  - Confirm `user_sessions` row with `family_id = payload.sid` has `revoked_at IS NULL AND expires_at > now()`.
  - Enforce `user.status === ACTIVE`, `mustChangePassword` (`403 PASSWORD_CHANGE_REQUIRED` unless `@AllowPendingPasswordChange()`), and `@RequirePermissions`.

> **Current `Stage` Branch Sync Note (`FE Stage` vs `BE Stage`)**:
> - `BaudhikaERP-FE` (`Stage`, PR #36) uses BFF `/auth/browser/*` endpoints with `Authorization: BrowserSession <id>.<secret>` + `x-bff-secret`.
> - `BaudhikaERP-BE` (`Stage`, commit `585c59a`) currently exposes `/auth/login`, `/auth/verify-otp`, `/auth/refresh`, `/auth/logout`, `/auth/me`, and `/platform/auth/*` with `Bearer <JWT>`. The `/browser/*` endpoints are not yet merged into `BaudhikaERP-BE` `Stage`.

---

## 6. Full File Locations

### Frontend (`/home/crdy/extra/intern/task3/BaudhikaERP-FE`)
| Responsibility | File Path |
| :--- | :--- |
| School Login Page | `src/app/t/[tenant]/(auth)/login/page.tsx` |
| Platform Login Page | `src/app/(auth)/login/page.tsx` |
| Login UI Steps | `src/components/auth/credentials-step.tsx`, `src/components/auth/otp-step.tsx` |
| Login Step Zustand Store | `src/store/auth-flow-store.ts` |
| Client Auth API (`authHttp`) | `src/lib/api/auth.ts` |
| Client ERP Axios (`http`) | `src/lib/axios.ts` |
| Session Zustand Store (token-free) | `src/store/session-store.ts` |
| Boot & Route Guard | `src/components/auth/session-boot.tsx`, `src/components/auth/require-auth.tsx` |
| BFF Cookie & Same-Origin Utils | `src/server/auth-cookies.ts` |
| BFF Session Encoding & Validation | `src/server/backend-session.ts` |
| School Auth BFF Routes | `src/app/api/auth/school/login/route.ts`, `src/app/api/auth/school/verify-otp/route.ts`, `src/app/api/auth/school/change-password/route.ts` |
| Platform Auth BFF Routes | `src/app/api/auth/platform/login/route.ts`, `src/app/api/auth/platform/verify-otp/route.ts` |
| Session & Logout BFF Routes | `src/app/api/auth/session/route.ts`, `src/app/api/auth/logout/route.ts` |
| Generic ERP API BFF Proxy | `src/app/api/erp/[...path]/route.ts` |

### Backend (`/home/crdy/extra/intern/task3/BaudhikaERP-BE`)
| Responsibility | File Path |
| :--- | :--- |
| Tenant Auth Controller | `src/modules/tenant/auth/tenant-auth.controller.ts` |
| Tenant Auth Service (Login, OTP, Lockout) | `src/modules/tenant/auth/services/tenant-auth.service.ts` |
| Tenant Token Service (JWT & Rotation) | `src/modules/tenant/auth/services/tenant-token.service.ts` |
| Tenant Auth Guard | `src/modules/tenant/auth/tenant-auth.guard.ts` |
| Tenant Session Entity | `src/modules/tenant/auth/entities/user-session.tenant.entity.ts` |
| Tenant Auth Constants | `src/modules/tenant/auth/tenant-auth.constants.ts` |
| Platform Auth Controller | `src/modules/master/platform-auth/platform-auth.controller.ts` |
| Platform Auth Service | `src/modules/master/platform-auth/services/platform-auth.service.ts` |
| Platform Token Service | `src/modules/master/platform-auth/services/platform-token.service.ts` |
| Platform Auth Guard | `src/modules/master/platform-auth/platform-auth.guard.ts` |
| Platform Auth Constants | `src/modules/master/platform-auth/platform-auth.constants.ts` |
