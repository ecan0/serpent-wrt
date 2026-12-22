#!/bin/sh
# SPDX-License-Identifier: GPL-2.0
#
# Checks that the committed eBPF object and Go bindings match bpf/*.c. It runs
# in the image of `make bpf-check`, which has the clang version of the
# committed object. The order of the BTF type names can differ between two
# builds, so the instructions are compared and not the bytes of the object.
#
# Usage: check-bpf.sh <source-dir>
set -eu

[ "$#" -eq 1 ] || { echo "usage: check-bpf.sh <source-dir>" >&2; exit 1; }
apk add --no-cache clang llvm linux-headers libbpf-dev > /dev/null

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/src"
cp -R "$1/bpf" "$1/internal" "$1/go.mod" "$1/go.sum" "$work/src/"
cd "$work/src"
go generate ./internal/bpf

# The first lines of the output name the file.
disassemble() {
	llvm-objdump -dr --no-show-raw-insn - < "$1" > "$2"
	grep -q '<serpent_ingress>:' "$2" || { echo "check-bpf: no program in $1" >&2; exit 1; }
}
disassemble "$1/internal/bpf/serpent_bpfel.o" "$work/committed"
disassemble internal/bpf/serpent_bpfel.o "$work/built"

ok=1
diff -u "$1/internal/bpf/serpent_bpfel.go" internal/bpf/serpent_bpfel.go || ok=0
diff -u "$work/committed" "$work/built" > "$work/diff" || { head -40 "$work/diff"; ok=0; }
[ "$ok" = 1 ] || { echo "check-bpf: internal/bpf is not current; run 'make generate' and commit the result" >&2; exit 1; }
echo "check-bpf: the committed object and bindings are current"
