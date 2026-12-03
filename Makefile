# SPDX-License-Identifier: GPL-2.0

GO       ?= go
VERSION  ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS  := -s -w -X main.version=$(VERSION)
OUT      := out

# Static binary size budget in bytes for each package architecture.
# v0.1.0 measured 8,974,496 (amd64) and 8,323,232 (arm64). Raise a budget
# only with a reason in the commit message.
SIZE_BUDGET_amd64 := 10000000
SIZE_BUDGET_arm64 := 9300000

# apk version for the package. v0.3.0 -> 0.3.0. Other commits get the last
# tag plus the commit count: v0.3.0 with 42 commits -> 0.3.0_git42.
APK_VERSION ?= $(shell if t=$$(git describe --tags --exact-match --match 'v[0-9]*' 2>/dev/null); then echo "$${t#v}"; else t=$$(git describe --tags --abbrev=0 --match 'v[0-9]*' 2>/dev/null) || t=v0.0.0; echo "$${t#v}_git$$(git rev-list --count HEAD)"; fi)
# OpenWrt SDK release and targets for `make package` (SDK tag = target-release).
OPENWRT_RELEASE ?= 25.12.6
PKG_TARGETS     ?= x86-64
PKG_DIR         := $(abspath $(OUT))/pkg

.PHONY: all generate build size test test-bpf test-t2 lint cross package clean

all: lint test build

## generate: rebuild internal/bpf from bpf/*.c (needs clang and llvm-strip)
generate:
	$(GO) generate ./internal/bpf

## build: static binaries for the package architectures
build: $(OUT)/serpent-amd64 $(OUT)/serpent-arm64

$(OUT)/serpent-%: FORCE
	@mkdir -p $(OUT)
	CGO_ENABLED=0 GOOS=linux GOARCH=$* $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o $@ ./cmd/serpent

## size: fail when a binary is larger than its budget
size: build
	@for arch in amd64 arm64; do \
		size=$$(stat -c %s $(OUT)/serpent-$$arch); \
		budget=$$(case $$arch in amd64) echo $(SIZE_BUDGET_amd64);; arm64) echo $(SIZE_BUDGET_arm64);; esac); \
		echo "serpent-$$arch: $$size bytes (budget $$budget)"; \
		[ $$size -le $$budget ] || { echo "serpent-$$arch is over its size budget"; exit 1; }; \
	done

## cross: build check for the tier 2 architectures (no package)
cross:
	CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 $(GO) build -o /dev/null ./cmd/serpent
	CGO_ENABLED=0 GOOS=linux GOARCH=mipsle GOMIPS=softfloat $(GO) build -o /dev/null ./cmd/serpent
	CGO_ENABLED=0 GOOS=linux GOARCH=386 $(GO) build -o /dev/null ./cmd/serpent

## package: OpenWrt apk packages for PKG_TARGETS (SDK in podman; writes out/*.apk)
package: build
	@set -eu; \
	for t in $(PKG_TARGETS); do \
		case $$t in \
			x86-64) goarch=amd64;; \
			aarch64_cortex-a53|aarch64_generic) goarch=arm64;; \
			*) echo "unsupported package target: $$t" >&2; exit 1;; \
		esac; \
		stage=$(PKG_DIR)/$$t; \
		rm -rf $$stage; mkdir -p $$stage/src/serpent $$stage/out; \
		cp -R openwrt/Makefile openwrt/files $$stage/src/serpent/; \
		cp $(OUT)/serpent-$$goarch $$stage/src/serpent/serpent; \
		cp openwrt/sdk-build.sh $$stage/src/; \
		podman run --rm --userns=keep-id:uid=1000,gid=1000 \
			-e SERPENT_VERSION=$(APK_VERSION) \
			-v $$stage/src:/feed:ro,Z -v $$stage/out:/out:Z \
			ghcr.io/openwrt/sdk:$$t-$(OPENWRT_RELEASE) sh /feed/sdk-build.sh; \
		cp $$stage/out/*.apk $(OUT)/; \
	done; \
	ls -l $(OUT)/*.apk

## test: T0 unit tests (tests that need root skip)
test:
	$(GO) test -race ./...

## test-bpf: T1 eBPF program tests and attach tests (runs the tests as root)
test-bpf:
	$(GO) test -exec sudo -count=1 ./internal/bpf ./internal/sensor ./internal/selftest

## test-t2: daemon scenarios in network namespaces (runs as root; needs ip and nft)
test-t2:
	CGO_ENABLED=0 $(GO) build -o out/serpent-t2 ./cmd/serpent
	$(GO) test -c -tags t2 -o out/t2.test ./test/t2
	sudo SERPENT_BIN=$(CURDIR)/out/serpent-t2 out/t2.test -test.v -test.count=1

## lint: formatting, vet, golangci-lint, and shellcheck
lint:
	@test -z "$$(gofmt -l .)" || { gofmt -l .; exit 1; }
	$(GO) vet ./...
	golangci-lint run ./...
	shellcheck -s sh openwrt/files/etc/init.d/serpent

clean:
	rm -rf $(OUT)

FORCE:
