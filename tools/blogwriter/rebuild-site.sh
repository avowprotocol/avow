#!/bin/bash
# Rebuild avowprotocol.dev with the automatic posts and swap it into place, only if the site check passes.
#   tools/blogwriter/rebuild-site.sh <repo-dir> <auto-posts-dir> <target-dir>
# Example (server): rebuild-site.sh /srv/avow/app /var/lib/avow-blog/posts /srv/avow/site
# Environment passed to the build as usual: AVOW_SITE_URL, AVOW_API_BASE, AVOW_NOINDEX. No secrets are needed.
set -euo pipefail
[ $# -eq 3 ] || { echo "usage: $0 <repo-dir> <auto-posts-dir> <target-dir>" >&2; exit 2; }
REPO=$(cd "$1" && pwd)
POSTS=$(mkdir -p "$2" && cd "$2" && pwd)
TARGET=$3
[ -f "$REPO/apps/website/scripts/build.mjs" ] || { echo "no website in $REPO" >&2; exit 2; }
[ -f "$REPO/spec/avow-core-0.3.md" ] || ls "$REPO"/spec/avow-core-*.md >/dev/null 2>&1 || { echo "no spec in $REPO" >&2; exit 2; }

WORK=$(mktemp -d "${TMPDIR:-/tmp}/avow-site-XXXXXX")
trap 'rm -rf "$WORK"' EXIT
# The build reads apps/website and ../../spec, and writes apps/website/dist: build a copy, not the checkout.
mkdir -p "$WORK/apps"
cp -R "$REPO/apps/website" "$WORK/apps/website"
rm -rf "$WORK/apps/website/dist" "$WORK/apps/website/node_modules"
cp -R "$REPO/spec" "$WORK/spec"

cd "$WORK/apps/website"
if ! AVOW_BLOG_EXTRA_DIR="$POSTS" node scripts/build.mjs || ! node scripts/check.mjs; then
  echo "site build or check FAILED: $TARGET left unchanged" >&2
  exit 1
fi

# Swap: copy next to the target, then two renames (the gap is a few microseconds).
PARENT=$(dirname "$TARGET")
NEW="$PARENT/.$(basename "$TARGET").new.$$"
OLD="$PARENT/.$(basename "$TARGET").old.$$"
rm -rf "$NEW"
cp -R "$WORK/apps/website/dist" "$NEW"
chmod -R a+rX "$NEW"
if [ -e "$TARGET" ]; then mv "$TARGET" "$OLD"; fi
mv "$NEW" "$TARGET"
rm -rf "$OLD"
echo "site rebuilt into $TARGET with $(ls "$POSTS"/*.md 2>/dev/null | wc -l | tr -d ' ') automatic post(s)"
