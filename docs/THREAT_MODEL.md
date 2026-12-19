# SIF threat model

## Scope and security objectives

SIF is a single-process, local research prototype protecting its demonstration endpoint and a role-gated operator console. It aims to deny invalid or revoked tokens, detect suspicious context changes, rotate challenged sessions after password verification, and retain security decisions for review. It does not guarantee that a context match identifies the original user.

**Assets:** passwords and password hashes, JWT signing material, bearer tokens, session and context hashes, identity/role records, audit events, alert state and operator action history.

**Trust boundaries:** untrusted clients → Express HTTP API; trusted proxies (only when explicitly configured) → request IP resolution; application → PostgreSQL; privileged local CLI → role provisioning. The browser console communicates with its own origin and keeps tokens in memory. The database, host, signing key and local administrator are trusted.

## STRIDE review

| Threat | Implemented mitigation | Residual risk |
| --- | --- | --- |
| Spoofing | Pinned JWT algorithm, expiry, issuer/audience; per-token server-side state; bcrypt; trusted proxy allowlist | Same IP/header replay can pass; context is not proof of possession; stolen password remains usable |
| Tampering | Signed JWTs, parameterized queries, transactions and row locks, checksum-tracked migrations | A compromised database administrator or host can change records; no external integrity ledger |
| Repudiation | Linked events/alerts and operator action records | Protected-request audit is best effort; logs are not tamper-evident |
| Information disclosure | Hashed tokens/context, sanitized errors, role checks, memory-only console token | Context hashes may be guessable; account existence can be inferred; no production TLS or retention policy |
| Denial of service | Bounded pool and process-local login/registration throttling; fail-closed database errors | Stolen token can induce revocation; legitimate network changes may block access; distributed request flooding and DB exhaustion remain possible |
| Elevation of privilege | Public registration assigns user role; dashboard checks current role on each request; administrator-only termination | Host/CLI or database compromise can grant arbitrary roles; no MFA or privileged-role approval workflow |

## Security validation and next steps

See [validation evidence](VALIDATION.md) for tested cases and scope. Prioritize TLS and least-privilege database access, secret rotation, centralized rate limiting, MFA or proof-of-possession, reliable audit export, retention and false-positive calibration before production usage. Reassess this model when ports, proxy topology, middleware coverage, authentication methods or storage change.
