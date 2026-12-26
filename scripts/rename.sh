#!/usr/bin/env bash
#
# Rename this template for a new project.
#
# Usage:
#   ./scripts/rename.sh <new-name> [<new-org>]
#
# Examples:
#   ./scripts/rename.sh openshelf             # module github.com/<you>/openshelf
#   ./scripts/rename.sh openshelf myorg       # module github.com/myorg/openshelf
#   ./scripts/rename.sh openshelf github.com/myorg   # full module path as-is
#
# What it changes:
#   - go.mod module path
#   - every Go import path under cmd/, internal/, tests/
#   - APP_NAME default in internal/config/config.go
#   - README title and references to the old module path
#   - .env.example APP_NAME
#
# What it does NOT change:
#   - git history
#   - LICENSE copyright (edit manually)
#   - Docker image name in Makefile (you can pass APP_NAME=... to make)
#
set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "usage: $0 <new-name> [<new-org-or-full-module-path>]" >&2
  exit 1
fi

NEW_NAME="$1"
ARG2="${2:-}"

# Resolve current module path from go.mod
OLD_MODULE=$(grep -E '^module ' go.mod | awk '{print $2}')
if [[ -z "${OLD_MODULE}" ]]; then
  echo "error: could not read module path from go.mod" >&2
  exit 1
fi

# Determine new module path
if [[ -z "${ARG2}" ]]; then
  # Keep the same org (the segment before the last slash), replace repo name.
  ORG_PART=$(dirname "${OLD_MODULE}")
  NEW_MODULE="${ORG_PART}/${NEW_NAME}"
elif [[ "${ARG2}" == *"/"* ]]; then
  # Looks like a full module path (e.g., github.com/org/name)
  NEW_MODULE="${ARG2}"
  NEW_NAME=$(basename "${NEW_MODULE}")
else
  # Treat as an org
  NEW_MODULE="github.com/${ARG2}/${NEW_NAME}"
fi

if [[ "${OLD_MODULE}" == "${NEW_MODULE}" ]]; then
  echo "module path is already ${NEW_MODULE}; nothing to do."
  exit 0
fi

echo "Renaming module:"
echo "  old: ${OLD_MODULE}"
echo "  new: ${NEW_MODULE}"
echo "  name: ${NEW_NAME}"
echo

read -r -p "Continue? [y/N] " CONFIRM
if [[ ! "${CONFIRM}" =~ ^[Yy]$ ]]; then
  echo "aborted."
  exit 1
fi

# ---- Replace module path in all Go files ----
echo "Replacing Go imports..."
grep -rl "${OLD_MODULE}" --include='*.go' . | while read -r f; do
  sed -i "s|${OLD_MODULE}|${NEW_MODULE}|g" "$f"
done

# ---- Replace module path in go.mod ----
sed -i "s|^module .*|module ${NEW_MODULE}|" go.mod

# ---- Replace module path in docs / configs / yaml ----
echo "Replacing references in docs and configs..."
grep -rl "${OLD_MODULE}" \
  --include='*.md' \
  --include='*.yaml' \
  --include='*.yml' \
  --include='*.env.example' \
  . 2>/dev/null | while read -r f; do
  sed -i "s|${OLD_MODULE}|${NEW_MODULE}|g" "$f"
done

# ---- Update APP_NAME default in config.go ----
if [[ -f internal/config/config.go ]]; then
  sed -i "s|getEnv(\"APP_NAME\", \"[^\"]*\")|getEnv(\"APP_NAME\", \"${NEW_NAME}\")|" \
    internal/config/config.go
fi

# ---- Update .env.example APP_NAME ----
if [[ -f .env.example ]]; then
  sed -i "s|^APP_NAME=.*|APP_NAME=${NEW_NAME}|" .env.example
fi

# ---- Update README top heading ----
if [[ -f README.md ]]; then
  # Replace the first H1 line ("# Go Auth Starter Template") with the new name.
  # Use a small awk so we only touch the first heading.
  awk -v name="${NEW_NAME}" '
    BEGIN { done=0 }
    /^# / && !done {
      print "# " name
      done=1
      next
    }
    { print }
  ' README.md > README.md.tmp && mv README.md.tmp README.md
fi

echo
echo "Done. Next steps:"
echo "  1. go mod tidy"
echo "  2. go build ./..."
echo "  3. Test: go test ./internal/... -count=1"
echo "  4. Update LICENSE copyright and README description"
echo "  5. Commit: git add . && git commit -m 'chore: rename for ${NEW_NAME}'"