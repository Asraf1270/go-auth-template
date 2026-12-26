# Migration Guide

## Tool
golang-migrate CLI with the PostgreSQL driver.

## Naming
`{version}_{description}.{direction}.sql`
Example: `000001_create_users_table.up.sql`

## Commands

```bash
# Apply all pending migrations
make migrate-up

# Revert one migration
make migrate-down

# Revert all (destructive)
migrate -path migrations -database "postgres://goauth:goauth@localhost:5432/go_auth?sslmode=disable" down -all

# Create a new migration pair
migrate create -ext sql -dir migrations -seq my_new_migration
Rules
Every up migration has a matching down migration.

Use IF NOT EXISTS / IF EXISTS for idempotency.

Wrap DDL in BEGIN; ... COMMIT; when multiple statements must be atomic.

Never edit an applied migration; create a new one instead.
