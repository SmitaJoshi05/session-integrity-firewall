# Session Integrity Firewall (SIF)

**Context-aware JWT session validation and explainable risk-based access control.**

[![CI and security](https://github.com/SmitaJoshi05/session-integrity-firewall/actions/workflows/ci.yml/badge.svg)](https://github.com/SmitaJoshi05/session-integrity-firewall/actions/workflows/ci.yml)
[![CodeQL](https://github.com/SmitaJoshi05/session-integrity-firewall/actions/workflows/codeql.yml/badge.svg)](https://github.com/SmitaJoshi05/session-integrity-firewall/actions/workflows/codeql.yml)
![Node.js 24](https://img.shields.io/badge/Node.js-24-339933?logo=nodedotjs&logoColor=white)
![PostgreSQL 17](https://img.shields.io/badge/PostgreSQL-17-4169E1?logo=postgresql&logoColor=white)
![Docker Compose](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)

SIF is a cybersecurity research prototype that adds stateful session checks to JWT authentication. A stolen bearer token may remain usable even when its signature and expiry are valid. SIF evaluates request-context changes against a server-side session record, challenges suspicious requests, revokes high-risk sessions and records decisions for operator review.

**Scope:** Application-layer security middleware with an integrated security console, designed for local demonstrations. It is not a network firewall, an identity provider or a production-certified security product.

## Security console

![Actual SIF dashboard showing synthetic session activity, risk distribution and security events](docs/screenshots/overview.png)

*Actual application screenshot: synthetic accounts and events generated through the local HTTP API, not mock metrics.*

[Security events](docs/screenshots/events.png) · [Alert queue](docs/screenshots/alerts.png) · [Mobile view](docs/screenshots/mobile.png)

## What it demonstrates

| Capability | Implementation |
| --- | --- |
| Stateful token validation | HS256 JWT with pinned claims; SHA-256 token hash, server-side expiry and revocation |
| Context-aware access | IP, User-Agent and composite context hashes; configurable, explainable scores |
| Risk-based decisions | Allow matching context, challenge changed context, revoke critically risky sessions |
| Session rotation | Verify the account password, terminate the old token and issue a fresh token atomically |
| Security operations | Role-gated dashboard, alerts, session termination and operator audit history |
| Database integrity | Parameterized queries, transaction locks, checksum-tracked migrations |
| DevSecOps | Non-root Docker deployment, separated database roles, CI, CodeQL, dependency and image scans |

## Architecture

```mermaid
flowchart LR
    Client["API client / operator"] --> Express["Express API"]
    Express --> Auth["Register / login / reauthenticate / logout"]
    Auth --> DB[("PostgreSQL: users and sessions")]
    Express --> Gate["SIF pipeline"]
    Gate --> Validate["Verify JWT and lock session"]
    Validate <--> DB
    Validate --> Score["Score and decide under row lock"]
    Score --> Update["Commit observation / revoke if critical"]
    Update --> DB
    Update --> Audit["Record event / alert"]
    Audit --> Decide{"Enforce decision"}
    Decide -->|Allow| Protected["Protected handler"]
    Protected --> Health["GET /health"]
    Protected --> Console["Role-gated monitoring APIs"]
    Decide -->|Challenge| Verify["Password verification"]
    Verify --> Auth
    Decide -->|Block| Deny["Deny request"]
    Audit --> DB
    Console --> DB
```

The pipeline protects `GET /health` and the dashboard APIs. Public `/live` and `/ready` provide separate process and database probes. See the [technical reference](docs/TECHNICAL_REFERENCE.md) for module layout, schema, scoring and API contracts.

## Quick start

Prerequisites: Git, Node.js 24+, Docker Engine/Desktop and Docker Compose v2.

```bash
git clone https://github.com/SmitaJoshi05/session-integrity-firewall.git
cd session-integrity-firewall
node scripts/setup-compose.js
docker compose up -d --build --wait
```

Open **http://127.0.0.1:3000/dashboard/**.

1. Register your operator account with a manual Postman request to `POST http://127.0.0.1:3000/auth/register`, using JSON (replace the password with your own private password of at least 15 characters):
   ```json
   {"username":"demo-operator","email":"demo@example.test","password":"REPLACE_WITH_YOUR_PRIVATE_PASSWORD"}
   ```
   The separate [Postman demo collection](postman/SIF.postman_collection.json) generates an ordinary user, not an operator.
2. Provision a trusted operator role for the account you registered:
   ```bash
   docker compose run --rm --no-deps migrate node src/db/setRole.js demo@example.test admin
   ```
3. Sign in using that account's own credentials. Ordinary users cannot access monitoring APIs; analysts can acknowledge alerts; administrators can also terminate other sessions.

The database is not published, passwords and signing keys are randomly generated locally, and no default administrator is seeded. See [deployment and troubleshooting](docs/DEPLOYMENT.md) for operations, port changes and safe shutdown. For a non-Docker installation see [manual setup](docs/TECHNICAL_REFERENCE.md#getting-started).

## Demonstrate the security workflow

Run the [Postman collection](postman/SIF.postman_collection.json) sequentially against a fresh local instance with default risk weights, or follow the [demonstration guide](docs/DEMO.md).

| Scenario | Expected decision |
| --- | --- |
| Valid session, unchanged context | Allow — HTTP 200, risk 0 |
| Changed User-Agent | Challenge — HTTP 401 |
| Successful password verification | Rotate token — HTTP 200 |
| Reuse old or revoked token | Block — HTTP 403 |
| Recent cross-IP reuse of same token (isolated integration test) | Revoke and block — HTTP 403 |
| Database unavailable | Deny — HTTP 503 |

## Validation and measurable results

| Evidence | Recorded result |
| --- | --- |
| Automated suite (with PostgreSQL opt-in) | 46 passed, 0 failed, 0 skipped |
| Postman local demo | 13 requests, 16 assertions passed |
| Browser smoke test | Real Chromium; login, alerts, termination, audit, logout and mobile layout |
| npm audit | 0 known vulnerabilities at the validation snapshot |
| Docker and image security | Deployment checks, runtime privileges, high/critical Grype gates |
| Local protected-route performance | p50 3.98 ms; p95 12.046 ms; 250 sequential requests, 0 HTTP errors |

The benchmark is a single loopback measurement, not a production capacity claim. Security scans are snapshots and do not prove an absence of vulnerabilities. See [validation evidence](docs/VALIDATION.md) and the [release review](docs/RELEASE_REVIEW.md).

```bash
npm ci
npm test
npm audit
npm run scan:secrets
```

For database-backed tests use a disposable database ending in `_test` and enable `SIF_TEST_POSTGRES=1` (see [validation instructions](docs/VALIDATION.md)).

## Technology stack

Node.js · Express 5 · PostgreSQL 17 · JWT · bcrypt · SHA-256 · HTML/CSS/JavaScript · Docker Compose · GitHub Actions · CodeQL · Grype · Playwright · Postman

## Documentation

- [Technical architecture, APIs and setup](docs/TECHNICAL_REFERENCE.md)
- [Deployment and DevSecOps](docs/DEPLOYMENT.md)
- [Threat model and residual risks](docs/THREAT_MODEL.md)
- [Test and benchmark evidence](docs/VALIDATION.md)
- [Security demonstration](docs/DEMO.md)
- [Release review and portfolio summary](docs/RELEASE_REVIEW.md)

## Limitations

Contextual risk is heuristic, not proof of identity: identical IP/header replay can pass, and legitimate changes can challenge or block a user. Reauthentication is password-based, not MFA. SIF has no production TLS listener, shared rate limiter, external alert delivery, tamper-evident logging or calibrated detection accuracy. Protected-request logging is best effort. The [threat model](docs/THREAT_MODEL.md) documents the remaining risks and production prerequisites.

## Contributors

Original project team: Smita Joshi, Aryaman Chaudhary and Upanshu Pandey (as listed in the [project presentation](Documentation/Review%201/SIF.pptx)). The original research materials are retained in [Documentation](Documentation/).

The package metadata declares ISC; see the [release review](docs/RELEASE_REVIEW.md) for license status.
