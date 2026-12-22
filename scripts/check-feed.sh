#!/bin/sh
# SPDX-License-Identifier: GPL-2.0
#
# Checks that the package feed has every package of every GitHub release. A
# Pages deployment replaces the whole site, so a feed tree made from an old
# copy of the feed would remove a version that is already published.
#
# Usage: check-feed.sh <site>
#   site   a feed tree (a directory), or the base URL of the live feed.
#
# Environment:
#   GH_REPO             owner/name of the repository (required). gh also needs GH_TOKEN.
#   SERPENT_APK_ARCHES  architectures that hold the noarch packages
#                       (default: x86_64 aarch64_cortex-a53 aarch64_generic).
#   CHECK_TRIES         tries for each URL, 10 s apart (default: 12).
set -eu

[ "$#" -eq 1 ] || { echo "usage: check-feed.sh <site>" >&2; exit 1; }
site=${1%/}
ARCHES=${SERPENT_APK_ARCHES:-"x86_64 aarch64_cortex-a53 aarch64_generic"}
TRIES=${CHECK_TRIES:-12}
REL=25.12

# present reports whether the feed has the file $1.
present() {
	case $site in
		http://* | https://*) ;;
		*)
			[ -f "$site/$1" ]
			return
			;;
	esac
	try=1
	until curl -fsS -o /dev/null --head "$site/$1" 2> /dev/null; do
		[ "$try" -lt "$TRIES" ] || return 1
		try=$((try + 1))
		sleep 10
	done
}

list=$(mktemp)
trap 'rm -f "$list"' EXIT
# shellcheck disable=SC2016 # $tag is a jq variable
gh api "repos/$GH_REPO/releases" --paginate --jq \
	'.[] | select(.draft | not) | .tag_name as $tag | .assets[].name | select(endswith(".apk")) | "\($tag) \(.)"' > "$list"
[ -s "$list" ] || { echo "check-feed: no release packages found in $GH_REPO" >&2; exit 1; }

missing=0
checked=0
while read -r tag asset; do
	case $tag in
		*-* | v0.*) channel=testing ;;
		*) channel=stable ;;
	esac
	# A release asset is <name>-<version>-r<n>.<arch>.apk. The feed has no arch in the name.
	base=${asset%.apk}
	arch=${base##*.}
	name=${base%.*}.apk
	[ "$arch" = noarch ] && dirs=$ARCHES || dirs=$arch
	for dir in $dirs; do
		checked=$((checked + 1))
		present "apk/$REL/$channel/$dir/$name" && continue
		echo "check-feed: missing: $channel/$dir/$name ($tag)" >&2
		missing=$((missing + 1))
	done
done < "$list"
[ "$missing" -eq 0 ] || { echo "check-feed: $missing of $checked packages are missing from $site" >&2; exit 1; }
echo "check-feed: all $checked packages are in $site"
