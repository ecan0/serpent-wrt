#!/bin/sh
# SPDX-License-Identifier: GPL-2.0
#
# Signs the release packages and merges them into the feed tree. Then it
# rebuilds and signs the apk v3 index of every channel and architecture in
# the tree. The feed layout:
#
#   <site>/serpent-wrt.pem
#   <site>/index.html
#   <site>/apk/25.12/<channel>/<apk-arch>/packages.adb
#   <site>/apk/25.12/<channel>/<apk-arch>/SHA256SUMS
#   <site>/apk/25.12/<channel>/<apk-arch>/*.apk
#
# noarch packages go into every architecture directory. Packages that the
# tree already has stay (see fetch-pages.sh). A package that the tree has
# with another hash is an error. A published version does not change.
#
# Usage: mkrepo.sh <channel> <apk-dir> <site>
#   channel   testing or stable.
#   apk-dir   <apk-arch>/*.apk and noarch/*.apk from mkpkg.sh. Signed in place.
#   site      the feed tree. Created if missing.
#
# Environment:
#   APK                           apk-tools 3 binary (default: apk).
#   SERPENT_APK_SIGNING_KEY_FILE  PEM private key, ECDSA P-256 (required).
#                                 Its public half must match
#                                 openwrt/keys/serpent-wrt.pem.
#   SERPENT_APK_TEST_PUBKEY       TEST ONLY. A public key to check the signing
#                                 key against instead of
#                                 openwrt/keys/serpent-wrt.pem. Never set it
#                                 in CI or for a release.
#   SERPENT_PAGES_URL             feed base URL for index.html
#                                 (default: https://ecan0.github.io/serpent-wrt).
#   SRC                           repository root (default: the parent of this
#                                 script's directory).
set -eu
umask 022

die() {
	echo "mkrepo: $*" >&2
	exit 1
}

[ "$#" -eq 3 ] || die "usage: mkrepo.sh <channel> <apk-dir> <site>"
channel=$1
apkdir=$2
site=$3
case $channel in
	testing | stable) ;;
	*) die "channel must be testing or stable" ;;
esac
[ -d "$apkdir" ] || die "no such directory: $apkdir"

APK=${APK:-apk}
SRC=${SRC:-$(cd "$(dirname "$0")/.." && pwd)}
BASE=${SERPENT_PAGES_URL:-https://ecan0.github.io/serpent-wrt}
REL=25.12

# The signing key must be the private half of the committed public key.
key=${SERPENT_APK_SIGNING_KEY_FILE:-}
if [ -z "$key" ] || [ ! -r "$key" ]; then
	die "SERPENT_APK_SIGNING_KEY_FILE is not a readable file"
fi
key=$(cd "$(dirname "$key")" && pwd)/$(basename "$key")

ref=$SRC/openwrt/keys/serpent-wrt.pem
if [ -n "${SERPENT_APK_TEST_PUBKEY:-}" ]; then
	ref=$SERPENT_APK_TEST_PUBKEY
	echo "mkrepo: TEST MODE: checking the signing key against $ref" >&2
fi
[ -r "$ref" ] || die "public key not readable: $ref"

# Only the public half is compared. The private key is never printed.
signing_pub=$(openssl pkey -in "$key" -pubout) || die "cannot read the signing key"
ref_pub=$(openssl pkey -pubin -in "$ref" -pubout) || die "cannot read $ref"
[ "$signing_pub" = "$ref_pub" ] || die "the signing key does not match $ref"
unset signing_pub ref_pub

work=$(cd "$(mktemp -d)" && pwd)
trap 'rm -rf "$work"' EXIT
mkdir "$work/keys"
cp "$ref" "$work/keys/serpent-wrt.pem"

# Sign each new package in place, then check the signature. adbsign can
# exit 0 after it reports an error, so verify is the real check.
signed=0
for dir in "$apkdir"/*/; do
	[ -d "$dir" ] || continue
	for pkg in "$dir"*.apk; do
		[ -f "$pkg" ] || die "no .apk files in $dir"
		"$APK" --allow-untrusted adbsign --sign-key "$key" "$pkg" || die "signing failed: $pkg"
		"$APK" --keys-dir "$work/keys" verify "$pkg" || die "signature check failed: $pkg"
		signed=$((signed + 1))
	done
done

# place copies a package into the tree. A package that the tree already has
# must have the same hash.
place() {
	src=$1
	dst=$2
	if [ -e "$dst" ]; then
		[ "$(sha256sum "$src" | cut -d' ' -f1)" = "$(sha256sum "$dst" | cut -d' ' -f1)" ] ||
			die "$(basename "$dst") is already published with a different hash"
		return 0
	fi
	cp "$src" "$dst"
}

feed=$site/apk/$REL/$channel
mkdir -p "$feed"
for dir in "$apkdir"/*/; do
	arch=$(basename "$dir")
	[ "$arch" = noarch ] && continue
	mkdir -p "$feed/$arch"
	for pkg in "$dir"*.apk; do
		place "$pkg" "$feed/$arch/$(basename "$pkg")"
	done
done
if [ -d "$apkdir/noarch" ]; then
	for archdir in "$feed"/*/; do
		for pkg in "$apkdir"/noarch/*.apk; do
			place "$pkg" "$archdir$(basename "$pkg")"
		done
	done
fi

# Rebuild the signed index and the checksum list of every channel and
# architecture. mkndx verifies each package against the signing key.
for chandir in "$site/apk/$REL"/*/; do
	for archdir in "$chandir"*/; do
		set -- "$archdir"*.apk
		[ -f "$1" ] || continue
		(
			cd "$archdir"
			"$APK" --keys-dir "$work/keys" mkndx --sign-key "$key" --output packages.adb ./*.apk
			sha256sum -- ./*.apk | sed 's#  \./#  #' > SHA256SUMS
		)
	done
done

cp "$ref" "$site/serpent-wrt.pem"
sed "s#@BASE@#$BASE#g" > "$site/index.html" <<'HTML'
<!doctype html>
<meta charset="utf-8">
<title>serpent apk feed</title>
<h1>serpent apk feed</h1>
<p>Signed apk v3 packages for OpenWrt 25.12. The public key is
<a href="serpent-wrt.pem">serpent-wrt.pem</a>. The <code>stable</code> channel
has releases. The <code>testing</code> channel has pre-releases.</p>
<h2>Add the feed to a router</h2>
<pre>
wget -O /etc/apk/keys/serpent-wrt.pem @BASE@/serpent-wrt.pem
echo "@BASE@/apk/25.12/stable/$(apk --print-arch)/packages.adb" &gt; /etc/apk/repositories.d/customfeeds.list
apk update
apk add luci-app-serpent
</pre>
HTML

echo "mkrepo: signed $signed packages; feed tree: $site"
