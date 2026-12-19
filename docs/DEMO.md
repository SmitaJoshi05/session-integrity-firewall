# Local security demonstration

Use only a disposable SIF installation under your control, with default risk weights. All accounts and traffic in this guide are synthetic.

## Reproduce the API decisions

1. Start the local stack using [deployment instructions](DEPLOYMENT.md).
2. Import [SIF.postman_collection.json](../postman/SIF.postman_collection.json) as a Postman v2.1 collection.
3. Run **the entire collection in order**, using the collection runner. The default baseUrl is http://127.0.0.1:3000; change only the local port if needed.
4. The runner generates a unique synthetic username/password, issues a bearer token, and uses local run variables to retain the two tokens. Never export or share a run with bearer tokens or credentials. No secrets or issued tokens are committed.
5. Review the assertions. The demo intentionally creates test accounts, sessions and audit records; it does not delete them.

| Request sequence | Demonstrated result |
| --- | --- |
| Liveness and readiness | 200 / 200 |
| Registration and login | 201 / 200 |
| Unchanged context | 200; score zero |
| Ordinary user accesses dashboard | 403 |
| User-Agent changes | 401 |
| Password step-up | 200; replacement token |
| Old token | 403 |
| New token in new context | 200 |
| Logout | 200 |
| Logged-out token and missing token | 403 / 403 |

The collection can also be run with the v2.1-compatible Newman CLI in a separate tooling environment. It is not an application dependency:

```sh
newman run postman/SIF.postman_collection.json --bail
```

The collection is for a clean local demo; rapid repeated runs can hit intentional rate limits. Context and risk policy may differ in customized installations.

## Review the security console

Register an operator account of your choice using the API, then provision it with the trusted database CLI (see [Deployment](DEPLOYMENT.md)). Acknowledgement marks an alert reviewed; it does not restore a revoked session. An administrator can terminate other active sessions. A normal user cannot perform these actions.

1. Sign in to the dashboard at http://127.0.0.1:3000/dashboard/.
2. Review the overview, security event filters, alert severity and session state.
3. Acknowledge an alert and verify its status changes.
4. Terminate another active synthetic session; subsequent use of its token must be denied.
5. Review operator activity and sign out.

The [live PostgreSQL integration test](../test/live-http.integration.test.js) separately covers rapid cross-IP reuse with a controlled, explicitly trusted loopback proxy and verifies revocation, not mere status-code changes. Do not change proxy trust on a public deployment to reproduce this test.

## Capture screenshots

The committed [screenshots](screenshots/) were captured using actual local Chromium and PostgreSQL with synthetic HTTP fixture traffic. To regenerate them, use the disposable database setup documented in [Validation](VALIDATION.md), then run:

```sh
python scripts/capture-portfolio.py
```

The script creates and drops its own randomly named schema; no production data is read. The charts show the generated session events and alerts, not real-world threat statistics.
