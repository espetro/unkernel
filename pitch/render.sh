#!/bin/sh
# Render the pitch documents to PDF.
#
#   pitch/render.sh [OUTDIR]
#
# Needs pandoc and a Chrome or Chromium binary. No npm dependency, no network.
# The output is a print layout: A4, two columns for prose, one column for the
# code-heavy documents, with every number set in monospace by the Markdown
# itself rather than by the stylesheet.
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
out=${1:-"$root/pitch/pdf"}
css="$root/pitch/print.css"

pandoc_bin=""
if command -v mise >/dev/null 2>&1; then
  pandoc_bin="mise x pandoc@3.14 -- pandoc"
elif command -v pandoc >/dev/null 2>&1; then
  pandoc_bin="pandoc"
else
  echo "pandoc not found (install it, or install mise and the pandoc@3.14 version)" >&2
  exit 1
fi

chrome=""
for candidate in \
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
  "/Applications/Chromium.app/Contents/MacOS/Chromium" \
  "$(command -v chromium 2>/dev/null || true)" \
  "$(command -v google-chrome 2>/dev/null || true)"
do
  if [ -n "$candidate" ] && [ -x "$candidate" ]; then chrome="$candidate"; break; fi
done
if [ -z "$chrome" ]; then
  echo "no Chrome or Chromium binary found" >&2
  exit 1
fi

mkdir -p "$out"

for doc in ONE-PAGER PITCH-DECK APPENDIX SANDBOX-ROUTER-SPEC; do
  src="$root/$doc.md"
  [ -f "$src" ] || continue
  # the prose documents print in two columns, the deck and the spec in one
  case "$doc" in
    ONE-PAGER | APPENDIX) css="$root/pitch/print.css" ;;
    *) css="$root/pitch/print-wide.css" ;;
  esac
  html="$out/$doc.html"
  pdf="$out/$doc.pdf"
  # shellcheck disable=SC2086
  $pandoc_bin "$src" -s -t html5 --metadata title="$doc" -H "$css" -o "$html"
  "$chrome" --headless --disable-gpu --no-pdf-header-footer \
    --print-to-pdf="$pdf" "file://$html" >/dev/null 2>&1 || true
  pages=$(python3 - "$pdf" <<'PY'
import re, sys
data = open(sys.argv[1], "rb").read()
print(len(re.findall(rb"/Type\s*/Page[^s]", data)))
PY
)
  echo "$doc: $pdf ($pages pages)"
done
