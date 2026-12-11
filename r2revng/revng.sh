#!/bin/sh
set -eu

work=$(mktemp -d)
trap 'rm -rf "$work"' 0
trap 'exit 1' HUP INT TERM
cat > "$work/input"
/revng/revng quick artifact emit-tagless-c-as-single-file "$work/input" "$@"
