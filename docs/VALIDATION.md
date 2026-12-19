# Phase 6 — testing and security validation

Validation snapshot: 19 December 2026. Local isolated Linux environment, Node.js 24.24.0, PostgreSQL 17.12, Chromium 158.0.8127.0. All test data was synthetic; no production data was used.

## Latest review (Phase 8)

19 December 2026: 46 automated tests passed with live PostgreSQL enabled, zero failures or skips. The actual Chromium smoke test passed again. A separate Newman execution of the checked-in Postman v2.1 collection against an isolated PostgreSQL-backed HTTP fixture passed all 13 requests and 16 assertions. Four dashboard screenshots were captured from actual synthetic HTTP traffic. See [release review](RELEASE_REVIEW.md) for scope and hosted run evidence.

## Phase 6 automated tests

**44 passed, 0 failed, 0 skipped** with PostgreSQL opt-in enabled. Without the opt-in, the two database integration cases are skipped.

| Area | Evidence |
| --- | --- |
| Authentication and JWT | Registration, password limits, duplicate/error handling, unique signed tokens, pinned claims and expiry, rate limits |
| Session validation | Matching and changed context, corrupted token, expired/revoked session, fail-closed database outage, concurrent cross-IP reuse |
| Reauthentication | Incorrect password denied, successful rotation, old token invalid, replacement context accepted |
| Authorization | No public role assignment, ordinary users denied dashboard access, analysts cannot terminate, administrator termination, immediate denial after downgrade |
| Database | Fresh/legacy migration, idempotent migration, event history, lifecycle constraints, real transaction locks and alert/action persistence |
| Browser | Real Chromium login, metrics, active-session filter, alert acknowledgement, termination, operator activity, logout, empty browser storage, 390px viewport with no document-wide horizontal overflow; no uncaught page errors |

Run:
```sh
npm ci
npm test
# Configure DB_HOST, DB_PORT, DB_USER, DB_PASSWORD and DB_NAME.
# Use a dedicated disposable database ending in _test.
SIF_TEST_POSTGRES=1 npm test
```

Both live tests create isolated random schemas and drop their own schemas afterward. The browser smoke test requires Python Playwright and Chromium (not runtime application dependencies):
```sh
python -m pip install playwright
python -m playwright install chromium
python scripts/browser-smoke.py
```
Use the same disposable database configuration. Optionally set CHROME_BIN to an installed Chromium executable and SIF_SCREENSHOT_DIR to save screenshots locally. The fixture generates temporary credentials, seeds synthetic events, binds only on loopback and cleans up on exit. It is not an application deployment script.

## Dependency and secret checks

| npm audit severity | Before | After |
| --- | ---: | ---: |
| Critical | 1 | 0 |
| High | 3 | 0 |
| Moderate | 4 | 0 |
| Low | 0 | 0 |
| Total vulnerable package entries | 8 | 0 |

The initial audit flagged proxy-addr, body-parser, path-to-regexp, brace-expansion, qs, semver, minimatch and nodemon. We removed nodemon in favor of Node's built-in watch mode, ran npm audit fix without forcing a major update, and reran the audit against the resulting lockfile. These are audit package entries, not eight independently verified exploitable defects in SIF.

```sh
npm audit
npm run scan:secrets
```

The lightweight scanner found no matching credential patterns in the working source and reachable local Git history (seven original commits); binary Office documents, ignored local configuration, other refs and remote-only commit history were not searched. This is a supplementary pattern scan, not a comprehensive credential or entropy audit. It reports locations/categories without values. Neither this scan nor a clean npm audit proves absence of vulnerabilities.

## Local performance baseline

Loopback HTTP, sequential requests (concurrency 1), 25 warm-up requests per route, then 250 measured requests per route. The protected route executes JWT verification, real row locking, risk evaluation and event persistence. PostgreSQL and application were on the same host.

| Route | p50 (ms) | p95 (ms) | p99 (ms) | Requests/s | HTTP errors |
| --- | ---: | ---: | ---: | ---: | ---: |
| GET /live | 0.758 | 2.671 | 5.295 | 914.3 | 0 |
| GET /health | 3.980 | 12.046 | 19.877 | 198.5 | 0 |

Reproduce with `npm run benchmark -- --postgres` against a disposable *_test database. Running `npm run benchmark` without the flag uses a query-level fake and excludes database costs. These results are a single local baseline, not load capacity, detection accuracy, internet latency or a production performance guarantee.

## Scope limits

No comprehensive penetration test, distributed load test, cross-browser/accessibility audit, full remote-history secret inspection, or independent security certification was conducted. The [threat model](THREAT_MODEL.md) describes residual risks and production prerequisites.
