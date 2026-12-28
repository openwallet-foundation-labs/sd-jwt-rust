#!/usr/bin/env bash
# Prints the changelog section for a release tag, such as v0.8.0.
# Fails unless the tag, Cargo.toml and a dated section in CHANGELOG.md agree.
set -euo pipefail

tag=${1:?usage: release-notes.sh <tag>}

version=$(cargo metadata --no-deps --format-version 1 | jq -r '.packages[0].version')
if [ "$tag" != "v$version" ]; then
  echo "Tag $tag does not match version $version in Cargo.toml" >&2
  exit 1
fi

notes=$(awk -v heading="## [$version] - " '
  index($0, "## [") == 1 {
    date = substr($0, length(heading) + 1)
    found = index($0, heading) == 1 && date ~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]$/
    next
  }
  found
' CHANGELOG.md)
if [ -z "$notes" ]; then
  echo "CHANGELOG.md has no section '## [$version] - YYYY-MM-DD' with a date" >&2
  exit 1
fi
printf '%s\n' "$notes"
