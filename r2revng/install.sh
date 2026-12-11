#!/bin/sh
set -eu

fail() {
	echo "revng: $*" >&2
	exit 1
}

support=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
mkdir -p "${R2PM_BINDIR}" "${R2PM_LIBDIR}" || exit 1
stage=$(mktemp -d "${R2PM_LIBDIR}/.revng.XXXXXXXX") || exit 1
trap 'rm -rf "$stage"' 0
trap 'exit 1' HUP INT TERM

case "${R2PM_TRIPLET}" in
linux-x86-64)
	dist="${R2PM_LIBDIR}/revng"
	legacy="${R2PM_GITDIR}/revng-distribution"
	if ! "$dist/revng" quick artifact emit-tagless-c-as-single-file --help >/dev/null 2>&1; then
		if "$legacy/revng" quick artifact emit-tagless-c-as-single-file --help >/dev/null 2>&1; then
			ln -s "$legacy" "$stage/revng" || exit 1
		else
			case "${R2PM_OFFLINE:-0}" in
			1|true|yes) fail "The rev.ng distribution is unavailable offline" ;;
			esac
			curl -fsSL -o "$stage/install.sh" https://rev.ng/downloads/revng-distributable/master/install.sh || exit 1
			(cd "$stage" && bash ./install.sh) || exit 1
			"$stage/revng/revng" quick artifact emit-tagless-c-as-single-file --help >/dev/null || exit 1
		fi
		rm -rf "$dist" || exit 1
		mv "$stage/revng" "$dist" || exit 1
	fi
	;;
darwin-*|linux-*)
	command -v docker >/dev/null || fail "rev.ng requires Docker on this host"
	docker info --format '{{.OSType}}' >/dev/null || fail "Start Docker before installing rev.ng"
	if ! docker image inspect --format '{{.Os}}/{{.Architecture}}' revng/revng 2>/dev/null | grep -qx linux/amd64; then
		case "${R2PM_OFFLINE:-0}" in
		1|true|yes) fail "The revng/revng linux/amd64 image is unavailable offline" ;;
		esac
		docker pull --platform linux/amd64 revng/revng || exit 1
	fi
	docker run --rm --pull=never --platform linux/amd64 --entrypoint /revng/revng \
		revng/revng quick artifact emit-tagless-c-as-single-file --help >/dev/null || exit 1
	;;
*) fail "Unsupported rev.ng host: ${R2PM_TRIPLET}" ;;
esac

install -m 755 "$support/launcher.sh" "$stage/launcher" || exit 1
mv -f "$stage/launcher" "${R2PM_BINDIR}/revng"
