#!/bin/sh
# SPDX-License-Identifier: GPL-2.0
# Builds the serpent apk in an OpenWrt SDK container. The top-level Makefile
# runs this script with /feed (the staged recipe) and /out (the result) mounted.
set -eu

: "${SERPENT_VERSION:?SERPENT_VERSION must be set}"

cd /builder
make defconfig >/dev/null
cp -R /feed/serpent package/serpent
make package/serpent/compile V=s SERPENT_VERSION="$SERPENT_VERSION"

found=0
for apk in bin/packages/*/*/serpent-*.apk; do
	arch=$(echo "$apk" | cut -d/ -f3)
	cp "$apk" "/out/$(basename "$apk" .apk).$arch.apk"
	found=1
done
[ "$found" -eq 1 ] || { echo "no serpent .apk was built" >&2; exit 1; }
