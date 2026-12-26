# Release Process

## Versioning

[Semantic Versioning](https://semver.org/):

- `v1.0.0` — first stable release
- `v1.1.0` — backward-compatible feature
- `v1.1.1` — bug fix
- `v2.0.0` — breaking change

## Steps

1. Ensure `main` is green on CI.
2. Run locally:

   ```bash
   make release-check
Update CHANGELOG.md (if present) with the changes since the last tag.

Tag:

bash
git checkout main
git pull
git tag -a v1.0.0 -m "v1.0.0"
git push origin v1.0.0
Watch the Release workflow on GitHub Actions:

builds the static binary

pushes ghcr.io/<owner>/<repo>:1.0.0 (and :1.0, :sha-…)

creates the GitHub Release

Verify:

bash
docker pull ghcr.io/<owner>/<repo>:1.0.0
docker run --rm -p 8080:8080 --env-file .env.prod ghcr.io/<owner>/<repo>:1.0.0
curl http://localhost:8080/health
If the workflow fails
Check the Actions log for the failing step.

Fix the issue on main.

Delete the tag locally and remotely, then re-tag after the fix:

bash
git tag -d v1.0.0
git push origin :refs/tags/v1.0.0
Then re-tag once fixed.

Rollback
Delete the broken GitHub Release (optional).

Re-deploy the previous image tag (ghcr.io/<owner>/<repo>:<previous>).

If a migration needs to be reverted, run migrate down 1 against the DB
(only if safe — verify against your data).