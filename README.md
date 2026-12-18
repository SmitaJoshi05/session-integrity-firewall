# Session Integrity Firewall (SIF)

**Context-aware session validation and risk-based access control for Express APIs.**

Session Integrity Firewall is a cybersecurity research prototype that adds a stateful session-validation layer to JWT-based authentication. It binds an issued token to request-context hashes at login, validates that context on subsequent protected requests, assigns a deterministic risk score, and records the resulting access decision in PostgreSQL.

The current implementation is a Node.js backend with a protected demonstration endpoint, not a standalone network firewall or production-ready authentication service.

## Problem statement

A valid bearer token can be replayed after it is stolen, even without the original user's password. Signature and expiry checks alone do not establish whether the request originates from the same context as the login.

SIF explores an additional application-layer control for detecting contextual changes associated with session hijacking and token replay. It combines signed JWTs with server-side session records rather than relying solely on the token. Context matching is a risk signal, not proof of identity.

## Implemented security mechanisms

- **Authentication:** User registration and email/password login; passwords are hashed using bcrypt (cost factor 10). Registration validates inputs and requires a minimum of 15 characters and a maximum of 72 UTF-8 bytes.
- **JWT issuance and verification:** HS256-signed bearer tokens with pinned issuer and audience, unique JWT IDs, and configurable expiry (default: one hour).
- **Session binding:** SHA-256 hashes of the JWT, IP address and User-Agent are persisted at login. A composite context hash is derived from IP, User-Agent and Accept-Language.
- **Request validation:** The protected route verifies the JWT and checks the corresponding active session and context hashes.
- **Risk evaluation:** A deterministic, reason-based score and risk level are assigned to each protected request.
- **Access enforcement:** Requests are allowed, blocked with HTTP 403, or rejected with HTTP 401 when additional verification is indicated. The challenge response does not implement MFA.
- **Audit logging:** Protected-request decisions are written to the `session_events` table, including risk score, risk level, action and hashed context. Logging is best effort.
- **Session revocation:** Authenticated logout terminates only the matching token/user session.
- **Authentication throttling:** Process-local registration and login request limits.
- **Database layer:** Parameterized PostgreSQL queries and SQL migrations for users, active sessions and security events.

### Risk and decision policy

The current policy in [riskEngine.js](src/modules/riskEngine.js) and [decisionEngine.js](src/modules/decisionEngine.js) is based on the validator's first applicable reason, not a cumulative score.

| Validation reason | Score | Risk level | Decision | Protected endpoint response |
| --- | ---: | --- | --- | --- |
| `ok` | 0 | Low | Allow | 200 |
| `concurrent_session` | 95 | Critical | Block | 403 |
| `ip_mismatch` | 85 | Critical | Block | 403 |
| `ua_mismatch`, `device_mismatch` | 65 | High | Challenge | 401 |
| `no_token`, `invalid_token`, `session_not_found` | 100 | Critical | Block | 403 |
| `db_error` | 100 | Critical | Block | 503 |
| Other invalid reasons | 100 | Critical | Block | 403 |

The concurrency rule exists but is ineffective with the current unique-token schema. Unknown validation outcomes are blocked; database errors return 503.

## System architecture

The implemented system consists of modules within one Express process and a single PostgreSQL database. Only `GET /health` is currently wired to the full SIF pipeline.

```mermaid
flowchart TD
    C["API client"] --> A["Express server"]
    A -->|"POST /auth/register"| R["Register: bcrypt password hash"]
    A -->|"POST /auth/login"| L["Login: verify password and issue JWT"]
    R --> U[("users")]
    L --> U
    L --> B["Session binder: hash token and context"]
    B --> S[("active_sessions")]
    B -->|"JWT and session ID"| C
    A -->|"GET /health"| I["Request interceptor"]
    I --> V["Session validator"]
    S -.->|"Read active session"| V
    V --> K["Risk engine"]
    K --> D["Decision engine"]
    D --> G["Audit logger"]
    G --> E[("session_events")]
    G --> F{"Enforcement"}
    F -->|"Allow"| H["Protected health response: 200"]
    F -->|"Challenge"| Q["Verification required: 401"]
    F -->|"Block"| X["Access denied: 403"]
    subgraph DB["PostgreSQL"]
        U
        S
        E
    end
```

The auth router verifies the bearer token on logout and terminates the matching active session. Revocation is idempotent and does not require the original context.

### Data model

| Table | Purpose |
| --- | --- |
| `users` | Unique usernames and emails, bcrypt password hashes, creation timestamps. |
| `active_sessions` | User-linked UUID sessions, unique token hash, context hashes, timestamps and status. |
| `session_events` | Session/user references when available, risk scores, decisions, context hashes and event timestamps. |

## Technology stack

| Component | Technology |
| --- | --- |
| Runtime | Node.js (CommonJS) |
| Web framework | Express 5 |
| Database | PostgreSQL, `pg` |
| Authentication | `jsonwebtoken`, `bcryptjs` |
| Context hashing | Node.js built-in `crypto` (SHA-256) |
| Configuration | `dotenv` |
| Development | `nodemon`, npm |
| Manual API testing | Postman |

## Project structure

```text
session-integrity-firewall/
├── .postman/
│   └── resources.yaml
├── config/
│   └── .gitignore
├── Documentation/
│   ├── Abstract.docx
│   └── Review 1/
│       ├── ARCHITECTURE DOCUMENT.docx
│       ├── Product Vision.docx
│       ├── Product backlog.docx
│       └── SIF.pptx
├── postman/
│   └── globals/
│       └── workspace.globals.yaml
├── test/
│   └── security.test.js
├── src/
│   ├── app.js
│   ├── db/
│   │   ├── connection.js
│   │   ├── init.sql
│   │   ├── migrate.js
│   │   └── migrations/
│   │       ├── 001_create_users.sql
│   │       ├── 002_create_active_sessions.sql
│   │       └── 003_create_session_events.sql
│   ├── modules/
│   │   ├── auditLogger.js
│   │   ├── decisionEngine.js
│   │   ├── enforcementLayer.js
│   │   ├── interceptor.js
│   │   ├── riskEngine.js
│   │   ├── sessionBinder.js
│   │   └── sessionValidator.js
│   ├── routes/
│   │   ├── auth.js
│   │   └── protected.js
│   └── utils/
│       ├── hash.js
│       ├── jwt.js
│       ├── rateLimit.js
│       └── trustProxy.js
├── .gitignore
├── package.json
├── package-lock.json
└── README.md
```

`src/routes/protected.js` is empty; the demonstration route is defined directly in `src/app.js`. The documents in [Documentation](Documentation/) describe the broader research vision and may differ from the implemented architecture.

## Getting started

### Prerequisites

- Git
- Node.js 22 or newer recommended (Express 5 requires at least Node.js 18); npm
- A running PostgreSQL 13+ instance with a database role permitted to create the application tables and indexes
- PostgreSQL client tools (`createdb`, `psql`) for the commands below, or an equivalent database administration tool
- Postman for the manual request scenarios

### 1. Clone and install dependencies

```bash
git clone https://github.com/SmitaJoshi05/session-integrity-firewall.git
cd session-integrity-firewall
npm ci
```

Run all application commands from the repository root because the configuration path is relative to the working directory.

### 2. Prepare PostgreSQL

Start PostgreSQL using your local installation. With a role that can create databases, run:

```bash
createdb -h localhost -p 5432 -U YOUR_DB_USER sif_db
```

Replace `YOUR_DB_USER` with your actual PostgreSQL role. If the database already exists, use a fresh database for the initial migration or confirm that its schema has not been initialized.

### 3. Configure environment variables

Create `config/.env` locally (it is ignored by Git). Use the following sample, replacing placeholders with your own local values:

```dotenv
DB_HOST=localhost
DB_PORT=5432
DB_USER=YOUR_DB_USER
DB_PASSWORD=YOUR_DB_PASSWORD
DB_NAME=sif_db
JWT_SECRET=REPLACE_WITH_RANDOM_SECRET_AT_LEAST_32_BYTES
JWT_EXPIRES_IN=1h
# TRUST_PROXY=192.0.2.10
PORT=3000
```

| Variable | Description |
| --- | --- |
| `DB_HOST`, `DB_PORT` | PostgreSQL address and port. |
| `DB_USER`, `DB_PASSWORD` | Local database authentication. |
| `DB_NAME` | Database used by the application and migration runner. |
| `JWT_SECRET` | Required private signing secret of at least 32 bytes; use a strong, randomly generated value. |
| `JWT_EXPIRES_IN` | JWT lifetime; defaults to `1h`. Use a positive integer and unit (`s`, `m`, `h`, `d`), up to seven days. |
| `TRUST_PROXY` | Optional comma-separated trusted proxy IP addresses/CIDRs. Defaults to direct connections (forwarded headers ignored). Only use addresses/subnets exclusively controlled by your deployment and configure the proxy to sanitize forwarded headers. |
| `PORT` | Express listening port; defaults to `3000`. |

Generate a fresh JWT signing secret locally, for example:

```bash
node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"
```

Never commit the generated secret, database credentials or issued access tokens. Existing tokens issued before the new JWT claims were introduced must be replaced by logging in again. Existing passwords longer than 72 UTF-8 bytes require a reset before using the new login validation; no reset endpoint is implemented yet.

### 4. Initialize the schema

```bash
npm run migrate
```

The migration runner applies the three SQL files in `src/db/migrations/` in filename order. Use it against a fresh database. Do not run `src/db/init.sql` as an alternative to these migrations; it is an earlier schema and does not create the required session tables. Re-running the migrations can fail because the index statements do not use `IF NOT EXISTS`.

### 5. Start the application

For development with automatic restart:

```bash
npm run dev
```

Or run directly without the watcher:

```bash
node src/app.js
```

Default local URL: `http://localhost:3000`. There is no `npm start` script. Use a local test environment; responses expose only a sanitized risk summary.

## API reference

Requests to registration and login use JSON bodies. Protected requests use the `Authorization: Bearer <token>` header. Keep the login and protected-request context consistent.

| Method | Endpoint | Request | Current behavior |
| --- | --- | --- | --- |
| POST | `/auth/register` | `username`, `email`, `password` | 201 with created user; 400 for invalid inputs, 409 for duplicate details, 429 when throttled; generic 500 on other errors. |
| POST | `/auth/login` | `email`, `password` | 200 with `token` and `sessionId`; 400 for malformed input, 401 for invalid credentials, 429 when throttled; generic 500 on other errors. |
| GET | `/health` | Bearer token | 200 for allow, 401 for challenge, 403 for block, 503 for validation DB errors. Returns only risk score, level and decision in `sifData` on allow. |
| POST | `/auth/logout` | Bearer token | 200 idempotent logout; 401 for missing or invalid token; 500 on database error. |

Unknown routes return 404. Login allows 20 requests per source IP per 15-minute window; registration allows 10. Limits are process-local, bounded, and return 429 with Retry-After when exceeded (503 when the limiter is at capacity).

## Manual security testing with Postman

The repository includes Postman workspace metadata (`.postman/resources.yaml`) and an empty globals file (`postman/globals/workspace.globals.yaml`), but no committed request collection or automated Postman tests. Create a local collection and environment:

1. Set `baseUrl` to `http://localhost:3000` and create an empty, local-only `token` variable.
2. Send `POST {{baseUrl}}/auth/register` with **Body → raw → JSON**:

   ```json
   {
     "username": "demo_user",
     "email": "demo@example.test",
     "password": "replace-with-long-local-test-password"
   }
   ```

   Replace the placeholder password and use a fresh username/email if needed.

3. Send `POST {{baseUrl}}/auth/login` with:

   ```json
   {
     "email": "demo@example.test",
     "password": "replace-with-long-local-test-password"
   }
   ```

4. Copy the returned `token` into your local Postman environment. Send `GET {{baseUrl}}/health` with **Authorization → Bearer Token → `{{token}}`**.
5. Set a consistent User-Agent and Accept-Language on login and health requests (e.g. `SIF-Local-Test` and `en-US`), and start with the same client/network context. Use the following scenarios on your own local instance.

| Scenario | Expected behavior from source |
| --- | --- |
| Valid token and unchanged context | 200; score 0, decision `allow`. |
| Missing token | 403; `no_token`, critical. |
| Invalid or expired token | 403; `invalid_token`, critical. |
| Valid token with changed client IP | 403; `ip_mismatch`, critical. |
| Valid token with changed User-Agent only | 401; `ua_mismatch`, high. |
| Valid token with changed Accept-Language only | 401; `device_mismatch`, high. |
| Invalid login credentials | 401. |
| Logout with a bearer token | 200; subsequent use of the logged-out token returns 403. |

Inspect the recorded decisions in your local database with `psql -h localhost -p 5432 -U YOUR_DB_USER -d sif_db`:

```sql
SELECT event_id, event_type, risk_score, risk_level, action_taken, timestamp
FROM session_events
ORDER BY event_id DESC
LIMIT 20;
```

These are manual test scenarios derived from the code. Run `npm test` for the Node.js built-in HTTP and middleware regression tests. They use a query-level database fake; SQL migrations and real PostgreSQL integration still need separate verification.

## Known limitations

The current implementation demonstrates the core middleware workflow. It is not suitable for production deployment without further security work.

- **Logout and revocation:** Logout revokes the matching active session; blocking or challenging a request does not automatically terminate the stored session.
- **Concurrency detection:** The validator checks distinct IP hashes for a token whose hash must be unique in `active_sessions`; that query cannot observe multiple context records for the same token under the current schema.
- **Context reliability:** IP and header values can change legitimately or be imitated. Forwarded addresses are ignored unless a deployment-specific proxy allowlist is configured. The composite context hash is not a cryptographic device identity.
- **Session lifecycle:** No refresh-token flow, expiry cleanup or `last_seen` update is implemented.
- **Operational controls:** There is no implemented MFA challenge flow, IP ban mechanism, geolocation rule, alerting, HTTPS listener, or tamper-evident audit storage. IP-only throttling is process-local and can be evaded by distributed clients; account-aware and shared throttling should be added for production. Duplicate registration returns a generic conflict but can still reveal account existence via its status. Audit insert failures are logged but do not stop enforcement.

## Future improvements

- Expand middleware coverage and implement risk-based session revocation.
- Introduce reliable multi-session/replay monitoring; expire and clean up stale sessions.
- Extend authentication controls with shared/account-aware throttling, and review password reset and policy migration.
- Implement step-up authentication, configurable risk rules and security alerts.
- Add repeatable integration tests against PostgreSQL, export a versioned Postman collection, and make migrations safely repeatable.
- Explore adaptive anomaly detection and integration with existing applications, as proposed in the research documentation.

## Contributors

Project team members listed in [the repository's project presentation](Documentation/Review%201/SIF.pptx):

- Smita Joshi
- Aryaman Chaudhary
- Upanshu Pandey

The repository metadata declares the ISC license in `package.json`; there is no standalone license file in the reviewed revision.
