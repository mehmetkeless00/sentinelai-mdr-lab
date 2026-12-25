# Security

This is an educational project. It was checked during development and by the automated checks
below. It has **not** had an independent audit or a penetration test. Do not send real logs to it.

## Controls

| Area | Control | Where |
|---|---|---|
| Passwords | Argon2id; same work for unknown users; 12 characters or more | `security/passwords.py` |
| Sessions | Random token, only its hash is stored; `HttpOnly`, `SameSite=Strict`, `Secure` outside the demo; ends at sign-out or deactivation | `security/sessions.py` |
| Roles | viewer, analyst, admin, checked by the server on every route | `api/deps.py` |
| CSRF | State-changing requests with a cookie need an allowed `Origin` | `main.py` |
| Rate limits | Sign-in per account and per address, ingestion, analysis | `security/ratelimit.py` |
| Uploads | 10 MB, 20,000 records, nesting depth, record size, known formats only; the file is never stored or executed | `ingestion/readers.py` |
| SQL | Bound parameters only; wildcards are escaped in searches | `repositories/` |
| Rules | Strict schema, fixed operators, no `eval`, no user regular expressions | `detection/schema.py` |
| Browser | Content Security Policy with a nonce, no framing, no sniffing; React escapes log text | `frontend/src/proxy.ts` |
| CSV export | Cells that start with `=`, `+`, `-` or `@` are made harmless | `services/reports.py` |
| Logs of the app | Values that look like secrets are masked; request bodies are not logged | `security/masking.py` |
| Audit | Every change has an actor; the table refuses updates and deletes | migration, `services/audit.py` |
| Metrics | Prometheus data has no login and lives outside `/api`, so the web proxy cannot serve it | `api/operations.py` |
| Containers | Not root, read-only file system, no capabilities, memory limits, database on an internal network | `docker-compose.yml` |
| Demo accounts | Exist only with `SENTINEL_ENV=demo`; passwords are random per setup; production refuses to start with them | `config.py` |

## Problems found and fixed during development

- The block for internal metrics could be bypassed with `%70rometheus`. The endpoint moved out of
  the proxied path instead of adding more patterns. A browser test covers it.
- `%20OR` in a URL was not decoded before matching, so SQL injection probes were missed.
- A NUL character in a search caused an error 503. It is now a normal input error.
- A database commit happened after the response was sent, so a client could see success for a change
  that failed. The commit now comes first.

## Automated checks

| Check | Last local result (25 December 2026) |
|---|---|
| gitleaks, full history | No leaks |
| pip-audit | No known vulnerabilities |
| pnpm audit | No known vulnerabilities |
| ruff with security rules, mypy | Pass |
| Trivy, Dockerfiles | No high or critical findings |
| Trivy, web image | One high finding in BusyBox (CVE-2026-124747), fixed by updating the packages; none left |
| Trivy, API image | No finding with an available fix. 89 high or critical entries (33 different CVEs) in Debian system packages have no fix yet |

CI is written but has not run on GitHub yet, because the repository was not pushed.

## Known limits

- The API image contains the unfixed Debian findings listed above, mostly in Kerberos and SQLite
  libraries. Whether the application can reach the affected code was not analysed. A smaller base
  image would remove many of them.
- **Rate limits are kept in memory**, per process. Several API processes would each count alone.
- Limits per account let someone slow down sign-in for a known user by failing on purpose.
- There is no multi-factor sign-in, password reset or single sign-on.
- Audit rows are protected from the application, not from a database superuser.
- There is no TLS in the Compose file. Put a reverse proxy in front before any other machine can
  reach it.
- Styles allow `unsafe-inline`, because the chart library sets inline styles.
- Raw log records are stored as received. Secrets inside logs are masked only in the application log
  and in prompts, not in the database.
- There is one organisation. Tenants are not separated.
