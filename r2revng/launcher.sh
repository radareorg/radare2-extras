#!/bin/sh
set -eu

run_container() {
	command -v docker >/dev/null || { echo "revng: Docker is required" >&2; return 1; }
	entrypoint=$1
	shift
	# Keep stdin available for revng commands such as ptml. A TTY would
	# merge stderr into stdout and corrupt artifacts captured by radare2.
	docker run --rm --pull=never -i --platform linux/amd64 \
		--user "$(id -u):$(id -g)" -e HOME=/tmp \
		-v "$(pwd -P):/work" -w /work --entrypoint "$entrypoint" revng/revng "$@"
}

native=
if [ "$(uname -s):$(uname -m)" = Linux:x86_64 ]; then
	native="$(CDPATH= cd -- "$(dirname -- "$0")/../lib" && pwd -P)/revng/revng"
	if [ ! -x "$native" ]; then
		echo "revng: native distribution is missing. Run r2pm -i revng." >&2
		exit 1
	fi
fi

if [ "$#" -eq 0 ]; then
	set -- --help
fi

if [ "$1" != --r2-decompile ]; then
	if [ -n "$native" ]; then
		exec "$native" "$@"
	fi
	run_container /revng/revng "$@"
	exit
fi

input=$2
offset=$3
case "$input" in
	/*) ;;
	*) input="./$input" ;;
esac
if [ ! -f "$input" ]; then
	echo "revng: decompilation requires a local binary file" >&2
	exit 1
fi

# Give each decompilation a private project and expose only its input to Docker.
work=$(mktemp -d "${TMPDIR:-/tmp}/r2pm-revng.XXXXXXXX")
trap 'rm -rf "$work"' 0
trap 'exit 1' HUP INT TERM
cp "$input" "$work/input"
cd "$work"

workflow=$(cat <<'EOF'
set -eu
revng=$1
offset=$2
export XDG_CACHE_HOME="$PWD/cache"
if [ "$offset" = all ]; then
	exec "$revng" quick artifact emit-tagless-c-as-single-file input
fi

"$revng" project init input >/dev/null
# Translate the on-disk offset through rev.ng's own segments. Its load
# address can differ from radare2's, for example when the user rebases.
key=$("${revng%/*}/root/bin/python3" - "$offset" <<'PY'
import sys

import yaml

offset = int(sys.argv[1], 16)
with open("revng.yml", encoding="utf-8") as model_file:
    model = yaml.safe_load(model_file)

addresses = set()
for segment in model.get("Segments", []):
    start = segment.get("StartOffset", 0)
    if segment.get("IsExecutable") and start <= offset < start + segment.get("FileSize", 0):
        base = int(segment["StartAddress"].split(":", 1)[0], 16)
        addresses.add(base + offset - start)

entries = [
    function["Entry"] for function in model.get("Functions", [])
    if int(function["Entry"].split(":", 1)[0], 16) in addresses
]
if len(entries) != 1:
    sys.exit(f"revng: expected one recovered function at file offset {offset:#x}, found {len(entries)}")
print(f"/function/{entries[0]}")
PY
)
exec "$revng" project artifact emit-tagless-c "$key"
EOF
)
if [ -n "$native" ]; then
	sh -c "$workflow" revng "$native" "$offset"
else
	run_container /bin/sh -c "$workflow" revng /revng/revng "$offset"
fi
