# Deployment

## Build

### Local binary

```bash
make build
# → bin/api
Static linux/amd64 binary
bash
make build-linux
# → bin/api-linux-amd64
Container image
bash
make docker-build
# → go-auth-template:<version>

make docker-build-tag IMAGE=ghcr.io/you/go-auth-template:1.0.0
The Dockerfile is multi-stage:

golang:1.24-alpine builder — compiles a static CGO_ENABLED=0 binary with
-trimpath and -ldflags="-s -w" plus version metadata.

alpine:3.20 runtime — installs ca-certificates, wget, tzdata; creates
a non-root user (uid 10001); adds a HEALTHCHECK against /health.

Image size is typically 25–40 MB.

Local stack (dev)
bash
make docker-up     # db + migrate + api via docker-compose.yml
make docker-logs
make docker-down
docker-compose.yml:

db — Postgres 16 with a healthcheck

migrate — one-shot service that applies migrations/ then exits

api — waits for db healthy + migrate completed successfully

Production stack
bash
cp .env.example .env.prod   # then edit
docker build --build-arg VERSION=v1.0.0 \
             --build-arg COMMIT=$(git rev-parse --short HEAD) \
             -t ghcr.io/you/go-auth-template:1.0.0 .
docker compose -f docker-compose.prod.yml up -d
docker-compose.prod.yml:

No Postgres port published (private network only)

restart: unless-stopped on db and api

Uses API_IMAGE env var (default go-auth-template:latest)

Migrations run as a one-shot before api starts

APP_ENV=production and APP_DEBUG=false enforced

Never commit .env.prod.

Environment variables (production minimum)
env
APP_ENV=production
APP_DEBUG=false
APP_PORT=8080

DB_HOST=db
DB_PORT=5432
DB_USER=...
DB_PASSWORD=...
DB_NAME=...
DB_SSLMODE=require

JWT_SECRET=<≥ 32 random chars>
JWT_ISSUER=your-app
JWT_AUDIENCE=your-app-clients

CORS_ORIGINS=https://app.example.com
Generate a strong JWT secret:

bash
openssl rand -base64 48
APP_ENV=production additionally enforces JWT_SECRET length ≥ 32 at startup.

Migrations
Migrations are not run by the app. Run them as a deploy step:

bash
migrate -path migrations -database "$DATABASE_URL" up
In the compose files this is a one-shot migrate service. In Kubernetes use an
init container or a Job; in a PaaS use a release command.

Health and readiness
GET /health — liveness

GET /ready — readiness

The container's HEALTHCHECK calls /health every 30 seconds.

Graceful shutdown
cmd/api/main.go uses signal.NotifyContext for SIGINT/SIGTERM and
http.Server.Shutdown with a 10-second timeout. The container will receive
SIGTERM from docker stop and drain cleanly.

Releases
Pushing a tag matching v*.*.* triggers .github/workflows/release.yml,
which:

Runs go vet and unit tests.

Builds a static linux/amd64 binary and attaches it to the GitHub Release.

Builds and pushes a container image to GitHub Container Registry
(ghcr.io/<owner>/<repo>) with semver tags (1.0.0, 1.0, sha-…).

Creates a GitHub Release with auto-generated notes.

To cut a release:

bash
git tag v1.0.0
git push origin v1.0.0
Pre-release checklist
Run:

bash
make release-check
This checks formatting, go vet, build, full test suite, and govulncheck.

Manual checklist before tagging:

□ APP_ENV=production, APP_DEBUG=false in prod env
□ DB_SSLMODE=require (or verify-full)
□ JWT_SECRET ≥ 32 random chars
□ CORS_ORIGINS set to your real origins (never *)
□ .env / .env.prod not committed; secrets from a secret manager
□ HTTPS terminated at a proxy or load balancer (HSTS is set automatically
over TLS)
□ Database user has only SELECT/INSERT/UPDATE/DELETE on the app DB
(migrations may use a separate role)
□ Backups configured
□ Rate-limit store swapped for Redis if you run more than one instance
□ govulncheck clean in CI
Reverse proxy notes
The template trusts chi's RealIP middleware, which reads X-Forwarded-For
/ X-Real-IP. Only trust these headers when your proxy sets them (or strips
client-supplied values). If you don't terminate TLS at a proxy, run TLS
in-process or restrict the network path.

Scaling notes
The rate-limit store is in-memory by default. For more than one instance,
implement middleware.RateLimitStore backed by Redis (interface is in
internal/middleware/rate_limit.go).

Access tokens are stateless; any instance can validate them.

Sessions live in Postgres, so multiple instances share session state.

pgx connection pool is configured for 25 open / 25 idle; tune per instance
and account for Postgres's max_connections.