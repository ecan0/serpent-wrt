// SPDX-License-Identifier: GPL-2.0

// Package bpf holds the compiled TCX ingress program and its Go bindings.
// Regenerate with `make generate` after a change in ../../bpf.
package bpf

//go:generate go tool bpf2go -tags linux -target bpfel -type event -type parse_diag -type src_key -type tuple_key -type lpm_v4_key -type lpm_v6_key serpent ../../bpf/serpent.c -- -I../../bpf -O2 -g -Wall -Werror
