#!/bin/sh
# SPDX-License-Identifier: GPL-2.0
#
# Builds the apk v3 packages of a release: serpent (one per architecture) and
# luci-app-serpent (noarch, when luci-app-serpent/ exists). The packages come
# from the static binaries in out/ and from openwrt/files/. The packages are
# not signed. mkrepo.sh signs them.
#
# Usage: mkpkg.sh <version> <outdir> <apk-arch>...
#   version    apk version without the release, for example 0.3.0 or
#              0.3.0_git42. The package release is r1.
#   outdir     receives <apk-arch>/serpent-<version>-r1.apk and
#              noarch/luci-app-serpent-<version>-r1.apk.
#   apk-arch   x86_64, aarch64_cortex-a53, or aarch64_generic.
#
# Environment:
#   APK    apk-tools 3 binary (default: apk). The OpenWrt SDK image ships it
#          at /builder/staging_dir/host/bin/apk.
#   SRC    repository root (default: the parent of this script's directory).
#   BIN    directory with serpent-amd64 and serpent-arm64 (default: $SRC/out).
set -eu
umask 022

die() {
	echo "mkpkg: $*" >&2
	exit 1
}

[ "$#" -ge 3 ] || die "usage: mkpkg.sh <version> <outdir> <apk-arch>..."
version=$1
outdir=$2
shift 2

case $version in
	'' | *[!A-Za-z0-9._]*) die "invalid version: $version" ;;
esac

APK=${APK:-apk}
SRC=${SRC:-$(cd "$(dirname "$0")/.." && pwd)}
BIN=${BIN:-$SRC/out}
RELEASE=1
URL=https://github.com/ecan0/serpent-wrt
LICENSE=GPL-2.0
SCRIPTS=$SRC/openwrt/install/serpent

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# make_apk builds one package.
# Arguments: name, apk arch, depends, description, data dir, output file,
# install script dir (empty for no scripts).
make_apk() {
	name=$1
	arch=$2
	deps=$3
	desc=$4
	data=$5
	out=$6
	scripts=$7

	set -- --xattrs=no \
		--info "name:$name" \
		--info "version:$version-r$RELEASE" \
		--info "arch:$arch" \
		--info "license:$LICENSE" \
		--info "url:$URL" \
		--info "description:$desc" \
		--info "depends:$deps"
	if [ -n "$scripts" ]; then
		for type in post-install post-upgrade pre-deinstall post-deinstall; do
			[ -f "$scripts/$type" ] || die "missing install script: $scripts/$type"
			set -- "$@" --script "$type:$scripts/$type"
		done
	fi
	mkdir -p "$(dirname "$out")"
	"$APK" mkpkg "$@" --files "$data" --output "$out"
	echo "mkpkg: wrote $out"
}

# write_list writes lib/apk/packages/<name>.list, the list of installed
# files. OpenWrt's apk recipe ships the same file. Call it before the
# conffile metadata, so that the list does not name it.
write_list() {
	data=$1
	name=$2
	mkdir -p "$data/lib/apk/packages"
	(cd "$data" && find . -type f ! -path "./lib/apk/packages/$name.list" | sed 's#^\.##' | sort) > "$data/lib/apk/packages/$name.list"
}

# write_conffiles writes the conffile metadata in the layout of OpenWrt's
# apk recipe: <name>.conffiles lists the files, and <name>.conffiles_static
# lists their sha256 at build time.
# Arguments: data dir, name, conffile path...
write_conffiles() {
	data=$1
	name=$2
	shift 2
	meta=$data/lib/apk/packages
	: > "$meta/$name.conffiles"
	: > "$meta/$name.conffiles_static"
	for f in "$@"; do
		printf '%s\n' "$f" >> "$meta/$name.conffiles"
		printf '%s %s\n' "$f" "$(sha256sum "$data$f" | cut -d' ' -f1)" >> "$meta/$name.conffiles_static"
	done
}

build_serpent() {
	arch=$1
	goarch=$2
	bin=$BIN/serpent-$goarch
	[ -f "$bin" ] || die "missing $bin (run make build first)"

	data=$tmp/$arch/serpent
	mkdir -p "$data"
	cp -R "$SRC/openwrt/files/." "$data/"
	mkdir -p "$data/usr/sbin"
	cp "$bin" "$data/usr/sbin/serpent"
	chmod 0755 "$data/usr/sbin/serpent"
	find "$data" -type d -exec chmod 0755 {} +
	write_list "$data" serpent
	write_conffiles "$data" serpent /etc/config/serpent

	make_apk serpent "$arch" "ca-bundle rpcd-mod-ucode ucode-mod-fs ucode-mod-uci ucode-mod-socket" \
		"serpent is a detect-only eBPF sensor. It attaches a TCX ingress program to the router interfaces and writes NDJSON events to /tmp/serpent/events.json. It does not block traffic." \
		"$data" "$outdir/$arch/serpent-$version-r$RELEASE.apk" "$SCRIPTS"
}

build_luci() {
	src=$SRC/luci-app-serpent
	[ -d "$src" ] || return 0

	data=$tmp/noarch/luci-app-serpent
	mkdir -p "$data"
	if [ -d "$src/htdocs" ]; then
		mkdir -p "$data/www"
		cp -R "$src/htdocs/." "$data/www/"
	fi
	if [ -d "$src/root" ]; then
		cp -R "$src/root/." "$data/"
	fi
	[ -d "$data/www" ] || [ -d "$src/root" ] || die "luci-app-serpent has neither htdocs/ nor root/"
	find "$data" -type d -exec chmod 0755 {} +

	make_apk luci-app-serpent noarch "serpent=$version-r$RELEASE luci-base" \
		"LuCI web interface for serpent" \
		"$data" "$outdir/noarch/luci-app-serpent-$version-r$RELEASE.apk" ""
}

for arch in "$@"; do
	case $arch in
		x86_64) goarch=amd64 ;;
		aarch64_cortex-a53 | aarch64_generic) goarch=arm64 ;;
		*) die "unsupported apk arch: $arch" ;;
	esac
	build_serpent "$arch" "$goarch"
done
build_luci
