#!/bin/sh
# Re-render the social card and touch icon with headless Chrome (optional; outputs are committed).
set -e
cd "$(dirname "$0")"
CHROME="${CHROME:-/Applications/Google Chrome.app/Contents/MacOS/Google Chrome}"
"$CHROME" --headless=new --disable-gpu --hide-scrollbars --window-size=1200,630 --screenshot="$PWD/../../public/og.png" "file://$PWD/og.html"
"$CHROME" --headless=new --disable-gpu --hide-scrollbars --window-size=180,180 --screenshot="$PWD/../../public/apple-touch-icon.png" "file://$PWD/icon.html"
