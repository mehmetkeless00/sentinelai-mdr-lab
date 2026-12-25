# Deployment

## Local, without Docker

Needs Python 3.12, [uv](https://docs.astral.sh/uv/), Node.js 22, pnpm 12 and PostgreSQL 16 programs.

```bash
make setup   # dependencies, .env with random demo passwords
make dev     # database, demo data, API on 8000, interface on 3000
```

The database lives in `.local/pg` on port 5544. Other PostgreSQL servers are not touched.
`make db-stop` stops it.

## Local, with Docker Compose

```bash
make up      # builds and starts everything on http://localhost:3000
make down    # stops it, data stays in the volume
```

| Service | Memory limit | Notes |
|---|---:|---|
| `db` | 256 MB | Internal network only, no published port |
| `migrate` | 384 MB | Runs once: schema, reference data, demo data |
| `api` | 384 MB | API and worker thread |
| `web` | 256 MB | The only published port, bound to 127.0.0.1 |

`docker compose down -v` also deletes the database volume.

### Measured

Checked on 25 December 2026 in a separate Colima machine with 2 GB of memory on an Apple M1. The
stack started from empty volumes, the main scenario was run in the browser, and the data was still
there after `down` and `up`.

| Service | After start and use | During a 20,000 event upload | Limit |
|---|---:|---:|---:|
| `db` | 60 MB | 105 MB | 256 MB |
| `api` | 158 MB | 182 MB | 384 MB |
| `web` | 49 MB | 53 MB | 256 MB |

Images: API 314 MB, web 289 MB, PostgreSQL 426 MB. A second start takes about 20 seconds. The first
build took 17 minutes, mostly for downloads over a slow connection.

`make up` uses the active Docker context. With a separate Colima machine:

```bash
colima start --profile sentinel --activate=false
DOCKER_CONTEXT=colima-sentinel make up
colima stop --profile sentinel
```

## If this should run on a server

Nothing was deployed. These steps are a guide, not a tested procedure.

1. Set `SENTINEL_ENV=production`. Demo passwords must be empty. The API refuses to start otherwise.
2. Set `SENTINEL_COOKIE_SECURE=true` and `SENTINEL_ALLOWED_ORIGINS` to the public HTTPS address.
3. Put a reverse proxy with TLS in front of `web`. Do not publish `api` or `db`.
4. Create the first administrator:
   `docker compose run --rm api python -m app.cli create-admin <name>`.
5. Back up the database and test the restore.
6. Scrape `/internal/metrics` from inside the network only.
7. Keep one API container. The rate limiter and the worker expect that.

Cheapest options: one small ARM virtual machine with Compose, or managed containers with a managed
PostgreSQL. Check current prices first. Kubernetes manifests were left out on purpose: one replica
of three containers gains nothing from them.

## Before real logs

This lab is not ready for that. At least these are missing: an independent security review, single
sign-on with a second factor, retention and deletion rules, encryption at rest, separation of
customers, alerting on the platform itself, and load tests with real volumes.
