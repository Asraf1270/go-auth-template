# Deployment

## Container image

Build:

```bash
docker build -t go-auth-template:latest .
Run:

bash
docker run --rm -p 8080:8080 --env-file .env go-auth-template:latest
The image is a multi-stage build (Go builder → Alpine runtime), runs as a
non-root user, and includes a HEALTHCHECK against /health.

Database migrations
Migrations are not run automatically by the app. Run them as a deploy step:

bash
migrate -path migrations \
  -database "$DATABASE_URL" up
In Kubernetes, use an init container or a Job. In Compose, a one-shot service.

Environment variables
Production requires at minimum:

env
APP_ENV=production
APP_DEBUG=false
APP_PORT=8080

DB_HOST=...
DB_PORT=5432
DB_USER=...
DB_PASSWORD=...
DB_NAME=...
DB_SSLMODE=require

JWT_SECRET=<32+ random characters>
JWT_ISSUER=your-app
JWT_AUDIENCE=your-app-clients

CORS_ORIGINS=https://app.example.com
Generate a strong secret:

bash
openssl rand -base64 48
Health and readiness
GET /health — liveness

GET /ready — readiness

Graceful shutdown
main.go listens for SIGINT/SIGTERM, then calls http.Server.Shutdown with a
10-second timeout.

Security checklist before production
□ APP_ENV=production, APP_DEBUG=false
□ DB_SSLMODE=require (or verify-full)
□ JWT_SECRET ≥ 32 random chars (startup validation enforces this)
□ CORS_ORIGINS set to your real origins (never *)
□ .env not committed; secrets from a secret manager
□ HTTPS terminated at a proxy or load balancer (HSTS is set automatically
over TLS)
□ Database user has only SELECT/INSERT/UPDATE/DELETE on the app DB
(migrations can use a separate role)
□ Backups configured
□ Rate-limit store swapped for Redis if you run more than one instance
□ govulncheck clean in CI
□ Logs shipped to a central store
Reverse proxy notes
The template trusts chi's RealIP middleware, which reads
X-Forwarded-For / X-Real-IP. Only trust these headers when your proxy sets
them (or strips client-supplied values). If you don't terminate TLS at a proxy,
either run TLS in-process (HTTPS server) or restrict the network path.