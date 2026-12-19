# Deployment and DevSecOps

This is a **local demonstration deployment**, not a public production service. Docker Compose runs the Express application, PostgreSQL, and a one-shot migration process. PostgreSQL is not published to the host; the application is published only to loopback. HTTP is appropriate only for this local demonstration.

## Quick start

Prerequisites: Docker Engine or Docker Desktop with a recent Docker Compose v2 plugin (including `up --wait`), and Node.js 24+ on the host for secret generation and smoke testing.

```sh
node scripts/setup-compose.js
docker compose config --quiet
docker compose up -d --build --wait --wait-timeout 180
docker compose ps -a
```

Open http://127.0.0.1:3000/dashboard/ and use the account registration instructions in the README. To provision an existing account, use the trusted migration-role CLI, not the app container:

```sh
docker compose run --rm --no-deps migrate node src/db/setRole.js demo@example.test admin
```

Use `analyst` instead of `admin` for read-only monitoring plus alert acknowledgement. No default user or credentials are seeded.

The script generates four independent random credentials in the ignored root `.env` with exclusive creation and restrictive file permissions where supported. Keep this file private and back it up with the database; it is separate from `config/.env` used by the manual installation. Never paste its contents or run unredacted `docker compose config` in CI logs. You can change `SIF_PORT` if port 3000 is unavailable; the internal app port remains 3000. Do not expose this deployment over the public internet.

## Deployment design

```mermaid
flowchart LR
    H["Local browser / API client"] -->|"127.0.0.1:3000"| A["App: non-root, read-only"]
    A -->|"Limited runtime role"| P[("PostgreSQL")]
    M["One-shot migration service"] -->|"Schema-owner role"| P
    P --> V[("Persistent volume")]
    M -. "Must succeed before app starts" .-> A
```

- **Image:** multi-stage build with lockfile-based production dependencies, only runtime files, non-root user and no npm install scripts. The runtime uses Node Alpine with OS package upgrades and removes global npm/Yarn tooling; PostgreSQL also uses an Alpine-derived image with available OS fixes applied during its build. Base image tags target supported version families and are intentionally mutable to receive patches; builds are not byte-for-byte reproducible.
- **App and migration containers:** read-only root filesystem, bounded no-exec temporary filesystem, dropped Linux capabilities, no-new-privileges, PID and memory limits, init process, and graceful shutdown allowance. The official PostgreSQL image retains its own initialization requirements; the same read-only/non-root overrides are not imposed on it.
- **Startup order:** database TCP health check → successful migration container → application. The app also independently verifies required schema on startup. Migrations are transactionally checksum-tracked.
- **Database access:** bootstrap account initializes the database; a non-superuser migrator owns it; a separate non-superuser runtime account has selected table and sequence privileges. The runtime cannot assign or update roles, delete rows from the event table, edit existing audit events, change the migration ledger or create schema objects. PostgreSQL requires UPDATE privilege on at least one column for user row locks, so runtime receives UPDATE(username) but not UPDATE(role). Runtime can read/write the records required by the application, and can create audit records; this is not a tamper-proof audit system.
- **Health:** `GET /live` is process-only. `GET /ready` returns 200 when the required schema is reachable and 503 with a generic body if not; it is separate from the JWT-protected `GET /health`. Compose monitors readiness. An unhealthy status alone does not automatically restart a running container.
- **Credentials:** local Compose injects environment variables; host administrators and users with Docker access can inspect them. Do not treat them as production-grade secrets management.

## Verify the deployment

```sh
curl -fsS http://127.0.0.1:3000/live
curl -fsS http://127.0.0.1:3000/ready
docker compose exec -T app node - < deploy/check-runtime.js
```

For a **disposable demonstration only**, the following creates synthetic accounts and audit records, verifies login, context challenge, rotation, privilege checks, acknowledgement, termination and logout. It does not remove the accounts afterward.

```sh
node scripts/deployment-smoke.js
```

If using a custom host port, set the same SIF_PORT in your shell before executing the smoke script.

## Operations

```sh
# Inspect sanitized service logs:
docker compose logs app migrate
# Shut down and keep the database volume:
docker compose down
# Start again:
docker compose up -d --wait
```

Back up the database before updating. On a planned maintenance window, stop the app, pull the new source, rebuild, run the migration service and start the stack again. Do not perform a migration from an untrusted branch. A changed migration filename/checksum causes the migration runner to fail rather than overwriting history. Do not manually edit applied migration SQL.

The PostgreSQL init script runs only against a **new** volume. Changing the root .env passwords alone does not rotate credentials in an existing volume. For an existing stack, coordinate database role password updates and JWT key rotation with a trusted administrator; changing the signing secret invalidates existing tokens. If initialization fails, inspect logs and repair the local database. Do not destroy real data to fix startup.

**Destructive cleanup, only for an intentionally disposable demonstration:** `docker compose down -v` permanently removes the Compose-managed database volume, including users, sessions and logs. Keep the private .env if you intend to reuse the same configuration.

## GitHub Actions and dependency monitoring

The [CI workflow](../.github/workflows/ci.yml) is configured for pushes, pull requests, manual runs and a weekly schedule:

1. Install locked dependencies, check JavaScript syntax, run the full test suite with a PostgreSQL service, run browser smoke tests, scan reachable Git text history for credential patterns and gate npm audit at high/critical severity.
2. Generate isolated CI credentials, build and start Compose, verify non-root execution and runtime database privileges, exercise the API through the actual deployment and check migration idempotence.
3. Scan both app and PostgreSQL images using Anchore/Grype, failing on high or critical findings (including unfixed findings). Findings are not automatically suppressed; assess and remediate them before release.
4. Clean up CI containers and volumes on all outcomes.

The [CodeQL workflow](../.github/workflows/codeql.yml) configures JavaScript/TypeScript static analysis, with the security-events permission restricted to that workflow. On repositories where CodeQL default setup is already enabled, use only one setup mode; an owner may need to disable default setup before using advanced configuration. The [Dependabot configuration](../.github/dependabot.yml) requests weekly updates for npm, Dockerfile bases and GitHub Actions (including the PostgreSQL Dockerfile). Dependabot version updates begin when its configuration is present on the default branch. Top-level Actions are pinned to full Git commit SHAs; transitive tools and base images can still change.

These workflows validate build/deployment locally on disposable hosted runners. They do not deploy to a public host, publish an image, or grant a cloud account access. Require passing checks before merging once the first runs confirm the workflows and repository settings. A dependency scan is limited by its advisory database and scope.

## Production prerequisites

Use TLS, managed secrets, a protected database with backups and restore exercises, more granular database permissions and audited role provisioning, centralized rate limiting, network policies and reliable audit storage before exposing the service publicly. See [threat model](THREAT_MODEL.md).

## Phase 7 validation snapshot — 19 December 2026

- 45 automated tests passed (zero failures or skips), including both live PostgreSQL integration cases.
- Real PostgreSQL 17.12: applied the bootstrap SQL, ran the deployment migrations twice (the second was a no-op), verified runtime privileges, started the real Node server with runtime credentials, and passed the deployment smoke script against loopback. The bootstrap SQL was executed directly in the isolated database because the Docker image and psql command were unavailable.
- The local generated-config script created a mode-0600 ignored .env and refused to overwrite it. Test credentials were removed from the working directory.
- YAML parsed successfully, shell and JavaScript syntax checks passed, and the local secret-pattern scan found zero matches within working text and reachable local original history; not a comprehensive history audit.
- Docker/Compose, a Docker daemon and container vulnerability scanner are not installed in the local execution environment. Actual image builds, Compose startup, image scans and hosted CodeQL results require the GitHub runner. Workflow definitions are not evidence of successful hosted runs. The initial hosted Docker deployment and CodeQL/HTTP jobs passed, but its Debian app image failed Grype due to high and critical inherited OS and bundled npm tar findings. The base images were switched to Alpine and bundled package managers removed; both image scans remain mandatory, including when the first scanner fails. The revised app image passed Grype; the raw PostgreSQL Alpine image had fixable BusyBox findings. A separate PostgreSQL Dockerfile applies available Alpine updates before scanning the built database image. Use a fresh disposable volume for this demo; switching PostgreSQL OS families on an existing database requires a supported dump/restore plan and collation review.
