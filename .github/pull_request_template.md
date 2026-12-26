## Summary

<!-- 1–3 sentences describing what this PR does and why. -->

## Changes

- [ ] Added/updated code
- [ ] Added/updated tests
- [ ] Added/updated docs (`docs/`, `openapi.yaml`, `README.md`)
- [ ] Added a migration (if DB schema changed)

## Which phase / milestone?

<!-- e.g. Phase 5 — Account Security -->

## Test plan

<!-- How did you test this? Include commands and expected outcomes. -->

```bash
go test ./... -count=1
```

Checklist
□ go fmt ./... and go vet ./... pass
□ Unit + integration + e2e tests pass
□ No new warnings from govulncheck ./...
□ Docs updated (or N/A)
□ No secrets or credentials committed
□ Migration is reversible (if applicable)
□ Backward-compatible or breaking change documented in CHANGELOG.md
Breaking changes
<!-- If this changes behavior or the API, describe it and update CHANGELOG.md -->