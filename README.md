# Session Integrity Firewall (SIF)

**Context-aware session validation and risk-based access control for Express APIs.**

Session Integrity Firewall is a cybersecurity research prototype that adds a stateful session-validation layer to JWT-based authentication. It binds an issued token to request-context hashes at login, validates that context on subsequent protected requests, assigns a configurable, explainable risk score, and records the resulting access decision in PostgreSQL.

The current implementation includes an Express backend, protected demonstration endpoint and a browser-based security console. It is an application-layer research prototype, not a standalone network firewall or production-ready authentication service.

## Run locally with Docker

With Docker Compose v2 and Node.js 24+ installed:

```bash
node scripts/setup-compose.js
docker compose up -d --build --wait
```

Open **http://127.0.0.1:3000/dashboard/**. The stack creates a dedicated database, applies migrations, and runs the application with separate runtime credentials. The database is not exposed to the host. Follow the [deployment guide](docs/DEPLOYMENT.md) for operator provisioning, health checks, troubleshooting, security automation and safe shutdown. This is a local-only demonstration, not a production deployment.

## Problem statement

A valid bearer token can be replayed after it is stolen, even without the original user's password. Signature and expiry checks alone do not establish whether the request originates from the same context as the login.

SIF explores an additional application-layer control for detecting contextual changes associated with session hijacking and token replay. It combines signed JWTs with server-side session records rather than relying solely on the token. Context matching is a risk signal, not proof of identity.

## Implemented security mechanisms

- **Authentication:** User registration and email/password login; passwords are hashed using bcrypt (cost factor 10). Registration validates inputs and requires a minimum of 15 characters and a maximum of 72 UTF-8 bytes.
- **JWT issuance and verification:** HS256-signed bearer tokens with pinned issuer and audience, unique JWT IDs, and configurable expiry (default: one hour).
- **Session binding:** SHA-256 hashes of the JWT, IP address and User-Agent are persisted at login. A composite context hash is derived from IP, User-Agent and Accept-Language.
- **Request validation:** The protected route verifies the JWT, database expiry and corresponding active session/context hashes. A successful validation updates `last_seen` only while the session is still active and unexpired.
- **Risk evaluation:** Configurable, explainable context signals are combined without double-counting the composite device hash. Recent cross-IP token use is assessed using the latest observed IP hash and timestamp for that session.
- **Access enforcement:** Unchanged context is allowed; suspicious context is challenged with HTTP 401 or critically risky sessions are revoked and blocked with HTTP 403. Password reauthentication rotates an active token and binds the replacement to the new context; it is not MFA.
- **Audit logging and alerts:** Protected-request decisions include structured signal weights, policy, reason and revocation outcome in `session_events.metadata`. Authenticated contextual challenges and revocations create linked `security_alerts` records in the same SQL statement as the event. Logging is best effort for protected requests; successful reauthentication logs within the rotation transaction.
- **Session revocation:** Authenticated logout terminates only the matching token/user session.
- **Authentication throttling:** Process-local registration and login request limits.
- **Session lifecycle:** JWT expiration is stored in the session row; a background task and manual command mark expired sessions without deleting history.
- **Security console:** Same-origin monitoring UI with role-gated metrics, session lists, filtered security events, alert acknowledgement, authorized session termination and operator action history.
- **Database layer:** Parameterized PostgreSQL queries, a bounded connection pool, and transactional, checksum-tracked SQL migrations.
- **Deployment automation:** Local Docker Compose stack, separate migration/runtime database privileges, health probes and GitHub Actions test/security workflows.

### Risk and decision policy

The default policy in [riskEngine.js](src/modules/riskEngine.js) combines independent IP and User-Agent differences. Device hash differences count separately only when IP and UA match. Recent cross-IP reuse overlaps with the IP signal, so the final score is `min(100, max(sum of independent context weights, recent cross-IP weight))`. A verified, unchanged context scores zero; missing, invalid, expired or unknown sessions and database failures always deny independently of configuration.

| Signal / scenario | Default score | Outcome |
| --- | ---: | --- |
| Matching active session | 0 | Allow (200) |
| IP differs, no recent conflicting observation | 55 | Challenge (401) |
| User-Agent differs | 45 | Challenge (401) |
| Device hash differs with IP and UA unchanged | 45 | Challenge (401) |
| IP and User-Agent differ | 100 | Revoke session and block (403) |
| Same token observed from different IPs within 120 seconds | At least 95 | Revoke session and block (403) |
| Missing/invalid JWT or unavailable/expired session | 100 | Block (403) |
| Database validation error | 100 | Deny (503) |

Scores at or above the configured block threshold (default 90) revoke a matched active session when context is suspicious; any lower nonzero context risk challenges. These are heuristic risk weights, not calibrated probabilities or evidence of actual theft. A network switch can legitimately trigger a challenge or block. Requests from the same IP with identical headers can evade the context heuristic. Distinct tokens belonging to the same user are evaluated independently.

The validator serializes reads and writes of the token-bound session row using a PostgreSQL transaction and `SELECT ... FOR UPDATE`. The latest observed IP hash and observation time are updated for a valid bearer token, including challenged requests. Login itself does not count as a protected-request observation. Context scoring, conditional activity updates and critical revocation occur before the transaction commits. This detects recent sequential cross-IP use, not proof that requests ran simultaneously. Already-authorized in-flight operations are not cancelled.

### Password step-up

For an active session with a challenged context, send `POST /auth/reauthenticate` using the bearer token and JSON `{"password":"YOUR_PASSWORD"}`. The password is checked against the account that owns the token. A successful transaction terminates the old token, creates a replacement with fresh context and logs the rotation. A revoked or expired token cannot be renewed; sign in normally. This route is rate-limited and can also be used voluntarily for active tokens; it is password reauthentication, not a separate authentication factor or MFA.

## System architecture

The implemented system consists of modules within one Express process and a single PostgreSQL database. Only `GET /health` is currently wired to the full SIF pipeline.

```mermaid
flowchart TD
    C["API client"] --> A["Express server"]
    A -->|"GET /live"| LIVE["Public liveness only"]
    A -->|"POST /auth/register"| R["Register: bcrypt password hash"]
    A -->|"POST /auth/login"| L["Login: verify password and issue JWT"]
    R --> U[("users")]
    L --> U
    L --> B["Session binder: hash token and context"]
    B --> S[("active_sessions")]
    B -->|"JWT and session ID"| C
    A -->|"GET /health"| I["Request interceptor"]
    I --> V["Session validator"]
    S -.->|"Lock active, unexpired session"| V
    V -->|"Observe, update activity or revoke atomically"| S
    CLEAN["Periodic expiry cleanup"] --> S
    V --> K["Risk engine"]
    K --> D["Decision engine"]
    D --> G["Audit logger"]
    G --> E[("session_events")]
    G --> ALERT[("security_alerts")]
    G --> F{"Enforcement"}
    F -->|"Allow"| H["Protected health response: 200"]
    F -->|"Challenge"| Q["Verification required: 401"]
    F -->|"Block"| X["Access denied: 403 / DB unavailable: 503"]
    subgraph DB["PostgreSQL"]
        U
        S
        E
        ALERT
    end
```

The auth router verifies the bearer token on logout and terminates the matching active session. Revocation is idempotent and does not require the original context. The reauthentication endpoint verifies the account password and rotates the valid active session within one transaction.

### Data model

| Table | Purpose |
| --- | --- |
| `users` | Unique usernames and emails, bcrypt password hashes, creation timestamps. |
| `active_sessions` | User-linked UUID sessions, unique token hash, context hashes, timestamps (including expiry and end), latest observed IP hash/time, status. |
| `schema_migrations` | Applied migration filenames, checksums and timestamps. |
| `session_events` | Session/user references, risk scores, decisions, hashed context, signal/decision metadata and timestamps. |
| `security_alerts` | Linked contextual challenge/revocation events, severity, workflow status and acknowledgement attribution. |
| `admin_actions` | Operator and local CLI audit records for role changes, session termination and alert acknowledgement. |

## Technology stack

| Component | Technology |
| --- | --- |
| Runtime | Node.js (CommonJS) |
| Web framework | Express 5 |
| Database | PostgreSQL, `pg` |
| Authentication | `jsonwebtoken`, `bcryptjs` |
| Context hashing | Node.js built-in `crypto` (SHA-256) |
| Configuration | `dotenv` |
| Security console | Native HTML, CSS and JavaScript, served by Express |
| Development | Node.js watch mode, npm |
| Manual API testing | Postman |

## Project structure

```text
session-integrity-firewall/
├── .postman/
│   └── resources.yaml
├── config/
│   ├── .gitignore
│   └── .env.example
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
├── public/
│   ├── index.html
│   ├── styles.css
│   └── app.js
├── test/
│   ├── architecture.test.js
│   ├── dashboard.test.js
│   ├── postgres.integration.test.js
│   ├── risk.test.js
│   └── security.test.js
├── src/
│   ├── app.js
│   ├── server.js
│   ├── config/
│   │   └── index.js
│   ├── db/
│   │   ├── connection.js
│   │   ├── expireSessions.js
│   │   ├── init.sql
│   │   ├── migrate.js
│   │   ├── setRole.js
│   │   ├── transaction.js
│   │   └── migrations/
│   │       ├── 001_create_users.sql
│   │       ├── 002_create_active_sessions.sql
│   │       ├── 003_create_session_events.sql
│   │       ├── 004_session_lifecycle.sql
│   │       ├── 005_risk_observations_alerts.sql
│   │       └── 006_dashboard_access.sql
│   ├── modules/
│   │   ├── auditLogger.js
│   │   ├── decisionEngine.js
│   │   ├── enforcementLayer.js
│   │   ├── interceptor.js
│   │   ├── riskEngine.js
│   │   ├── sessionBinder.js
│   │   ├── sessionValidator.js
│   │   └── sifPipeline.js
│   ├── routes/
│   │   ├── auth.js
│   │   ├── dashboard.js
│   │   └── protected.js
│   ├── services/
│   │   ├── dashboard.js
│   │   ├── reauthentication.js
│   │   └── sessionLifecycle.js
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

The application factory in `src/app.js` mounts the auth and protected routers. The SIF pipeline is shared in `src/modules/sifPipeline.js`, and `src/server.js` owns listening, periodic expiry cleanup and graceful shutdown. The documents in [Documentation](Documentation/) describe the broader research vision and may differ from the implemented architecture.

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

Run npm commands from the repository root. The configuration file is resolved relative to the project directory, independent of the current working directory; explicitly set environment variables take precedence.

### 2. Prepare PostgreSQL

Start PostgreSQL using your local installation. With a role that can create databases, run:

```bash
createdb -h localhost -p 5432 -U YOUR_DB_USER sif_db
```

Replace `YOUR_DB_USER` with your actual PostgreSQL role. If the database already exists, back it up before applying the lifecycle migration. A fresh database is recommended for first-time local setup.

### 3. Configure environment variables

Copy the committed [configuration template](config/.env.example) to `config/.env` (ignored by Git). Replace all placeholders with your own local values:

```dotenv
DB_HOST=localhost
DB_PORT=5432
DB_USER=YOUR_DB_USER
DB_PASSWORD=YOUR_DB_PASSWORD
DB_NAME=sif_db
DB_POOL_MAX=10
DB_CONNECT_TIMEOUT_MS=5000
DB_STATEMENT_TIMEOUT_MS=30000
JWT_SECRET=REPLACE_WITH_RANDOM_SECRET_AT_LEAST_32_BYTES
JWT_EXPIRES_IN=1h
# TRUST_PROXY=192.0.2.10
PORT=3000
SESSION_CLEANUP_INTERVAL_MS=60000
```

| Variable | Description |
| --- | --- |
| `DB_HOST`, `DB_PORT` | PostgreSQL address and port. |
| `DB_USER`, `DB_PASSWORD` | Local database authentication. |
| `DB_NAME` | Required database used by the application and migration runner. |
| `DB_POOL_MAX` | Maximum connection pool size (default 10). |
| `DB_CONNECT_TIMEOUT_MS` | Connection acquisition timeout (default 5000). |
| `DB_STATEMENT_TIMEOUT_MS` | PostgreSQL statement timeout (default 30000). |
| `JWT_SECRET` | Required private signing secret of at least 32 bytes; use a strong, randomly generated value. |
| `JWT_EXPIRES_IN` | JWT lifetime; defaults to `1h`. Use a positive integer and unit (`s`, `m`, `h`, `d`), up to seven days. |
| `TRUST_PROXY` | Optional comma-separated trusted proxy IP addresses/CIDRs. Defaults to direct connections (forwarded headers ignored). Only use addresses/subnets exclusively controlled by your deployment and configure the proxy to sanitize forwarded headers. |
| `PORT` | Express listening port; defaults to `3000`. |
| `SESSION_CLEANUP_INTERVAL_MS` | Background expiry marking interval (default 60000). |
| `SIF_RISK_IP_WEIGHT` | IP difference weight (default 55). |
| `SIF_RISK_UA_WEIGHT` | User-Agent difference weight (default 45). |
| `SIF_RISK_DEVICE_WEIGHT` | Independent composite context difference weight (default 45). |
| `SIF_RISK_RECENT_CONTEXT_WEIGHT` | Recent cross-IP reuse weight (default 95). |
| `SIF_RISK_BLOCK_THRESHOLD` | Critical block/revocation threshold (default 90). |
| `SIF_CONTEXT_WINDOW_SECONDS` | Recent cross-IP observation window (default 120, range 1–3600). |

Weights and the block threshold must be integers from 1 to 100. Changing them does not permit unverified sessions to bypass authentication.

Generate a fresh JWT signing secret locally, for example:

```bash
node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"
```

Never commit the generated secret, database credentials or issued access tokens. Existing tokens issued before the new JWT claims were introduced must be replaced by logging in again. Existing passwords longer than 72 UTF-8 bytes require a reset before using the new login validation; no reset endpoint is implemented yet.

### 4. Initialize the schema

```bash
npm run migrate
```

The migration runner uses one PostgreSQL connection and transaction, takes a transaction-scoped advisory lock, and records each applied filename and SHA-256 checksum in `schema_migrations`. Subsequent runs skip recorded files and reject missing or modified recorded migrations. Do not run `src/db/init.sql`; it is retained as historical reference.

**Upgrade note:** The first tracked migration run can replay the original table/index creation scripts. Migration 004 adds lifecycle fields, widens the original `users` column limits, and terminates existing active sessions because their original JWT expiration is not recoverable from stored hashes. Users must log in again when migration 004 is newly applied. Migration 005 adds latest observation fields and an alert table without invalidating sessions. Migration 006 adds role defaults, acknowledgement attribution and operator action audit history; existing users default to unprivileged `user`. Session and audit history is preserved. Stop the older application, back up the database, run the migration, then start the new server. This supports the original project schemas; arbitrary custom schemas are not guaranteed compatible. Do not edit a migration once recorded.

### 5. Start the application

For development with automatic restart:

```bash
npm run dev
```

Or run without the watcher:

```bash
npm start
```

Default local URL: `http://localhost:3000`. The server checks the lifecycle schema at startup; migrations must be run separately. It marks expired active sessions on startup and periodically thereafter. To run the same maintenance operation manually, use `npm run sessions:expire`. Expiry enforcement does not depend on the cleanup interval. Use a local test environment; responses expose only a sanitized risk summary.

## Security console

After applying migrations and starting the server, open **http://localhost:3000/dashboard/**.

1. Register a local account via `POST /auth/register` using the API example below.
2. On the trusted server, provision an existing account using the local database CLI:
   ```bash
   npm run user:role -- demo@example.test analyst
   # Or, for an account authorized to terminate sessions:
   npm run user:role -- demo@example.test admin
   ```
3. Sign in at the console with that account and its password. No default admin credentials are included.

| Role | Read monitoring data / operator activity | Acknowledge alerts | Terminate another session |
| --- | --- | --- | --- |
| user (default) | No | No | No |
| analyst | Yes | Yes | No |
| admin | Yes | Yes | Yes |

Public registration cannot assign a role; only operators with trusted database access can execute the role CLI. Roles are queried from the database for each console API request instead of trusted from client-side state or JWT claims. Mutations recheck the actor's active session and role inside a transaction and record an action in `admin_actions`. A dashboard admin must use sign out to revoke their own token. The UI keeps the bearer token in memory; reload requires sign-in again. It makes same-origin requests and uses no external frontend dependencies.

### Dashboard API

All endpoints below are under `/api/dashboard` and require a valid session through the SIF pipeline plus the indicated role.

| Endpoint | Role | Purpose |
| --- | --- | --- |
| GET /me | analyst/admin | Current operator identity and role |
| GET /summary | analyst/admin | Active sessions, open alerts, last 24h protected decision totals and 7 calendar-day trend |
| GET /sessions?status=active | analyst/admin | Session list, no tokens or context hashes |
| GET /events?risk=high&action=challenge | analyst/admin | Filtered security decisions and structured signal explanations |
| GET /alerts?status=open | analyst/admin | Alert queue and acknowledgement state |
| GET /actions | analyst/admin | Role and operator action audit history |
| POST /sessions/:id/terminate | admin | Atomically terminate another active session |
| POST /alerts/:id/acknowledge | analyst/admin | Atomically acknowledge an open alert |

List endpoints paginate by `offset` (25 records per page, bounded at 10000). The overview counts only protected `api_access` decisions, not the dashboard's own refresh requests. Event browsing includes reauthentication and dashboard role denials. Charts use the database calendar and stored event timestamps. Refresh is manual; alerts are persisted, not externally delivered.

## API reference

Requests to registration and login use JSON bodies. Protected requests use the `Authorization: Bearer <token>` header. Keep the login and protected-request context consistent.

| Method | Endpoint | Request | Current behavior |
| --- | --- | --- | --- |
| GET | `/live` | None | 200; process liveness only, not a database or authentication check. |
| GET | `/ready` | None | 200 if required database schema is reachable; otherwise 503 with generic status. |
| POST | `/auth/register` | `username`, `email`, `password` | 201 with created user; 400 for invalid inputs, 409 for duplicate details, 429 when throttled; generic 500 on other errors. |
| POST | `/auth/login` | `email`, `password` | 200 with `token` and `sessionId`; 400 for malformed input, 401 for invalid credentials, 429 when throttled; generic 500 on other errors. |
| GET | `/health` | Bearer token | 200 for allow, 401 for challenge, 403 for block, 503 for validation DB errors. Returns only risk score, level and decision in `sifData` on allow. |
| POST | `/auth/reauthenticate` | Active bearer token, JSON password | 200 with replacement token/sessionId; 400 invalid input, 401 failed verification, 429 throttled. |
| POST | `/auth/logout` | Bearer token | 200 idempotent logout; 401 for missing or invalid token; 500 on database error. |

Unknown routes return 404. Login allows 20 requests per source IP per 15-minute window; registration and reauthentication each allow 10. Limits are process-local, bounded, and return 429 with Retry-After when exceeded (503 when the limiter is at capacity).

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
| Valid token with changed client IP, no recent conflicting observation | 401; `ip_mismatch`, high. |
| Valid token observed recently from another IP | 403; `concurrent_session`, critical; matching session blocked. |
| Valid token with changed User-Agent only | 401; `ua_mismatch`, high. |
| Valid token with changed Accept-Language only | 401; `device_mismatch`, high. |
| Invalid login credentials | 401. |
| Password reauthentication with active challenged token | 200; fresh token bound to new context; old token denied. |
| Logout with a bearer token | 200; subsequent use of the logged-out token returns 403. |

Inspect the recorded decisions in your local database with `psql -h localhost -p 5432 -U YOUR_DB_USER -d sif_db`:

```sql
SELECT event_id, event_type, risk_score, risk_level, action_taken, metadata, timestamp
FROM session_events
ORDER BY event_id DESC
LIMIT 20;

SELECT a.alert_id, a.severity, a.status, e.event_type, e.metadata
FROM security_alerts a JOIN session_events e ON e.event_id = a.event_id
ORDER BY a.created_at DESC LIMIT 20;
```

These are manual test scenarios derived from the code. Run `npm test` for the Node.js built-in HTTP and middleware regression tests. The HTTP and migration-runner tests use a query-level database fake. Real PostgreSQL integration tests are opt-in: create a disposable database with a name ending in `_test`, configure its credentials, and run `SIF_TEST_POSTGRES=1 npm test` (PowerShell: `$env:SIF_TEST_POSTGRES="1"; npm test`). It creates and removes randomly named schemas inside the test database. These two integration tests are skipped by default; both passed in the Phase 6 validation run (44 total tests passed). See [validation evidence](docs/VALIDATION.md) for the live Chromium test, dependency audit, secret scan, reproducible benchmark and limitations, and [threat model](docs/THREAT_MODEL.md) for the STRIDE review.

## Known limitations

The current implementation demonstrates the core middleware workflow. It is not suitable for production deployment without further security work.

- **Logout and revocation:** Logout and critical context risk revoke only the matching active session. A challenge keeps the session active for password reauthentication; full login is required after blocking.
- **Context reuse detection:** Rapid cross-IP reuse is a heuristic, not proof of simultaneous access or identity. Legitimate changes can trigger revocation; matching IP/header replays may pass. No cryptographic proof-of-possession or calibrated detection accuracy measurement is implemented.
- **Context reliability:** IP and header values can change legitimately or be imitated. Forwarded addresses are ignored unless a deployment-specific proxy allowlist is configured. The composite context hash is not a cryptographic device identity.
- **Session lifecycle:** No refresh-token flow or history retention/deletion policy is implemented. Expiration marks rows without deleting them. Already-authorized in-flight operations are not cancelled by logout. Database connectivity uses local settings; production TLS and least-privilege deployment are still needed.
- **Operational controls:** There is no MFA, IP ban mechanism, geolocation rule, alert notification delivery, HTTPS listener, or tamper-evident audit storage. Alerts are stored in PostgreSQL and can be acknowledged from the role-gated dashboard; external notification delivery remains future work. IP-only throttling is process-local and can be evaded by distributed clients; account-aware and shared throttling should be added for production. Duplicate registration returns a generic conflict but can still reveal account existence via its status. Audit insert failures are logged but do not stop enforcement.

## Future improvements

- Expand integration coverage beyond the validated local PostgreSQL and Chromium smoke tests; add cross-browser and accessibility checks.
- Evaluate heuristic false positives and define a session/event retention policy.
- Extend authentication controls with shared/account-aware throttling, and review password reset and policy migration.
- Consider MFA or cryptographic token binding, alert notification delivery and policy calibration.
- Extend PostgreSQL integration tests and export a versioned Postman collection.
- Explore adaptive anomaly detection and integration with existing applications, as proposed in the research documentation.

## Contributors

Project team members listed in [the repository's project presentation](Documentation/Review%201/SIF.pptx):

- Smita Joshi
- Aryaman Chaudhary
- Upanshu Pandey

The repository metadata declares the ISC license in `package.json`; there is no standalone license file in the reviewed revision.
