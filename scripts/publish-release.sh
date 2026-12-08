#!/bin/sh
# Publish a GitHub Release atomically without ever overwriting an already-published release.
#
# Usage:
#   publish-release.sh <tag> <asset1> [<asset2> ...]
set -eu

if [ "$#" -lt 2 ]; then
  echo "Usage: publish-release.sh <tag> <asset> [<asset> ...]" >&2
  exit 2
fi

tag=$1
shift

is_prerelease=0
case "$tag" in
  *-*) is_prerelease=1 ;;
esac

err_file=$(mktemp "${TMPDIR:-/tmp}/publish-release.XXXXXX")
trap 'rm -f "$err_file"' EXIT

status=0
is_draft=$(gh release view "$tag" --json isDraft --jq '.isDraft' 2>"$err_file") || status=$?

if [ "$status" -eq 0 ]; then
  case "$is_draft" in
    false)
      echo "::error::Release ${tag} is already published; refusing to overwrite published release assets." >&2
      exit 1
      ;;
    true)
      echo "::notice::Draft release ${tag} already exists; updating draft assets and publishing."
      gh release upload "$tag" "$@" --clobber
      if [ "$is_prerelease" -eq 1 ]; then
        gh release edit "$tag" --draft=false --prerelease
      else
        gh release edit "$tag" --draft=false --prerelease=false
      fi
      ;;
    *)
      echo "::error::Unexpected isDraft value '${is_draft}' for existing release ${tag}." >&2
      exit 1
      ;;
  esac
else
  if ! grep -qi 'release not found' "$err_file"; then
    cat "$err_file" >&2
    echo "::error::Failed to inspect release ${tag}; refusing to create or overwrite." >&2
    exit 1
  fi
  release_notes="River CLI ${tag}. Verify release archives with SHA256SUMS and GitHub build provenance attestations."
  if [ "$is_prerelease" -eq 1 ]; then
    gh release create "$tag" "$@" \
      --draft \
      --prerelease \
      --verify-tag \
      --title "River CLI ${tag}" \
      --notes "$release_notes"
    gh release edit "$tag" --draft=false --prerelease
  else
    gh release create "$tag" "$@" \
      --draft \
      --verify-tag \
      --title "River CLI ${tag}" \
      --notes "$release_notes"
    gh release edit "$tag" --draft=false
  fi
fi
