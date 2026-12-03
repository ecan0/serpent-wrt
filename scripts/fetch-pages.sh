#!/bin/sh
# SPDX-License-Identifier: GPL-2.0
#
# Downloads the packages that the live feed already publishes into <site>.
# The next Pages deployment replaces the whole site, so the packages must be
# in the tree before mkrepo.sh runs. mkrepo.sh rebuilds the indexes from the
# packages in the tree.
#
# Each channel and architecture directory lists its packages in SHA256SUMS.
# A 404 for SHA256SUMS means that the directory does not exist yet (the first
# release). It counts as empty. Any other HTTP error fails the script.
#
# Usage: fetch-pages.sh <site>
#
# Environment:
#   SERPENT_PAGES_URL   feed base URL (default: https://ecan0.github.io/serpent-wrt).
#   SERPENT_APK_ARCHES  architectures to fetch
#                       (default: x86_64 aarch64_cortex-a53 aarch64_generic).
set -eu
umask 022

die() {
	echo "fetch-pages: $*" >&2
	exit 1
}

[ "$#" -eq 1 ] || die "usage: fetch-pages.sh <site>"
site=$1
BASE=${SERPENT_PAGES_URL:-https://ecan0.github.io/serpent-wrt}
ARCHES=${SERPENT_APK_ARCHES:-"x86_64 aarch64_cortex-a53 aarch64_generic"}
REL=25.12

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

for channel in testing stable; do
	for arch in $ARCHES; do
		rel=apk/$REL/$channel/$arch
		code=$(curl -sS -o "$tmp/SHA256SUMS" -w '%{http_code}' "$BASE/$rel/SHA256SUMS") ||
			die "cannot fetch $rel/SHA256SUMS"
		case $code in
			200) ;;
			404)
				echo "fetch-pages: $rel is not published yet"
				continue
				;;
			*) die "HTTP $code for $rel/SHA256SUMS" ;;
		esac

		dest=$site/$rel
		mkdir -p "$dest"
		while read -r hash name; do
			case $name in
				*.apk) ;;
				*) die "unexpected entry in $rel/SHA256SUMS: $name" ;;
			esac
			case $name in
				*[!A-Za-z0-9._+-]*) die "unexpected file name in $rel/SHA256SUMS: $name" ;;
			esac
			curl -fsS -o "$dest/$name" "$BASE/$rel/$name" || die "download failed: $rel/$name"
			got=$(sha256sum "$dest/$name")
			[ "${got%% *}" = "$hash" ] || die "hash mismatch: $rel/$name"
			echo "fetch-pages: kept $rel/$name"
		done < "$tmp/SHA256SUMS"
	done
done
