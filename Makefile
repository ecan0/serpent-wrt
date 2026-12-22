# SPDX-License-Identifier: GPL-2.0

GO       ?= go
VERSION  ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS  := -s -w -X main.version=$(VERSION)
# Leave HTTP/2 out of net/http. serpent uses HTTP/1.1 only. This saves about
# 0.5 MB, and the whole binary stays resident in RSS.
GOTAGS   := nethttpomithttp2
OUT      := out

# Static binary size budget in bytes for each package architecture.
# Go 1.26.9 with GOTAGS measured 8,356,002 (amd64) and 7,733,410 (arm64).
# Raise a budget only with a reason in the commit message.
SIZE_BUDGET_amd64 := 8700000
SIZE_BUDGET_arm64 := 8200000

# apk version for the package. v0.3.0 -> 0.3.0. Other commits get the last
# tag plus the commit count: v0.3.0 with 42 commits -> 0.3.0_git42. apk has
# no '-' in a version, so a pre-release tag v0.3.0-rc1 gives 0.3.0_rc1.
APK_VERSION ?= $(shell if t=$$(git describe --tags --exact-match --match 'v[0-9]*' 2>/dev/null); then echo "$${t#v}"; else t=$$(git describe --tags --abbrev=0 --match 'v[0-9]*' 2>/dev/null) || t=v0.0.0; echo "$${t#v}_git$$(git rev-list --count HEAD)"; fi | tr - _)
# OpenWrt SDK release. The SDK image ships apk-tools 3 (`make package`) and
# the SDK build system (`make package-sdk`).
OPENWRT_RELEASE ?= 25.12.6
# The digest selects the image. Change it together with OPENWRT_RELEASE.
SDK_IMAGE       ?= ghcr.io/openwrt/sdk:x86-64-$(OPENWRT_RELEASE)@sha256:a17d6436f7add9207513b6edd0370f5a1aeeceeedf3c9080de8909112892f261
# Plain OpenWrt rootfs image. `make test-rpcd` installs ucode and its modules in it.
OPENWRT_ROOTFS  ?= docker.io/openwrt/rootfs:x86-64-$(OPENWRT_RELEASE)@sha256:14401c04218c2e0da0448f099710ada2460636a92395f353351cc616cf3f67af
# Alpine 3.22 has clang 20, the version that builds the committed eBPF object.
BPF_IMAGE       ?= docker.io/library/golang:1.26-alpine3.22@sha256:727cfc3c40be55cd1bc9a4a059406b28a059857e3be752aa9d09531e12c20c56
PODMAN          ?= podman
APK_BIN         := /builder/staging_dir/host/bin/apk
# apk architectures of the release packages. Each one needs its binary:
# x86_64 uses serpent-amd64, the aarch64 architectures use serpent-arm64.
PKG_ARCHES      ?= x86_64 aarch64_cortex-a53 aarch64_generic
APK_DIR         ?= $(abspath $(OUT))/packages
# SDK recipe targets for `make package-sdk`.
PKG_TARGETS     ?= x86-64
PKG_DIR         := $(abspath $(OUT))/pkg
# Feed channel for `make repo`: testing or stable.
CHANNEL         ?= testing
PAGES_DIR       ?= $(abspath $(OUT))/pages

.PHONY: all generate bpf-check sdk-image build size test test-bpf test-rpcd test-t2 pot pot-check lint cross package package-sdk apk-packages repo clean

all: lint test build

## generate: rebuild internal/bpf from bpf/*.c (needs clang and llvm-strip)
generate:
	$(GO) generate ./internal/bpf

## bpf-check: fail when the committed eBPF object or bindings do not match bpf/*.c (needs podman)
bpf-check:
	$(PODMAN) run --rm --security-opt label=disable -v $(CURDIR):/src:ro $(BPF_IMAGE) sh /src/scripts/check-bpf.sh /src

## sdk-image: print the OpenWrt SDK image reference
sdk-image:
	@echo '$(SDK_IMAGE)'

## build: static binaries for the package architectures
build: $(OUT)/serpent-amd64 $(OUT)/serpent-arm64

$(OUT)/serpent-%: FORCE
	@mkdir -p $(OUT)
	CGO_ENABLED=0 GOOS=linux GOARCH=$* $(GO) build -trimpath -tags '$(GOTAGS)' -ldflags '$(LDFLAGS)' -o $@ ./cmd/serpent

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

## package: release apk packages for PKG_ARCHES (builds the binaries first; unsigned)
package: build
	$(MAKE) apk-packages

## apk-packages: release apk packages from out/serpent-* (no build; mkpkg.sh in the SDK image)
apk-packages:
	rm -rf $(APK_DIR)
	mkdir -p $(APK_DIR)
	podman run --rm --user 0:0 --security-opt label=disable \
		-e APK=$(APK_BIN) \
		-v $(CURDIR):/src:ro \
		-v $(APK_DIR):/out \
		$(SDK_IMAGE) \
		sh /src/scripts/mkpkg.sh $(APK_VERSION) /out $(PKG_ARCHES)
	find $(APK_DIR) -name '*.apk' | sort

## repo: sign the packages in APK_DIR and rebuild the feed in PAGES_DIR (needs SERPENT_APK_SIGNING_KEY_FILE)
repo:
	@test -n "$(SERPENT_APK_SIGNING_KEY_FILE)" || { echo "repo: set SERPENT_APK_SIGNING_KEY_FILE to the private key file" >&2; exit 1; }
	mkdir -p $(PAGES_DIR)
	podman run --rm --user 0:0 --security-opt label=disable \
		-e APK=$(APK_BIN) \
		-e SERPENT_APK_SIGNING_KEY_FILE=/run/secrets/apk-signing-key \
		$(if $(SERPENT_APK_TEST_PUBKEY),-e SERPENT_APK_TEST_PUBKEY=/run/secrets/apk-test-pubkey -v $(abspath $(SERPENT_APK_TEST_PUBKEY)):/run/secrets/apk-test-pubkey:ro) \
		-v $(abspath $(SERPENT_APK_SIGNING_KEY_FILE)):/run/secrets/apk-signing-key:ro \
		-v $(CURDIR):/src:ro \
		-v $(APK_DIR):/out \
		-v $(PAGES_DIR):/site \
		$(SDK_IMAGE) \
		sh /src/scripts/mkrepo.sh $(CHANNEL) /out /site

## package-sdk: OpenWrt SDK recipe build for PKG_TARGETS (not the release path; writes out/*.apk)
package-sdk: build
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
	$(GO) test -race -shuffle=on -tags '$(GOTAGS)' ./...

## test-bpf: T1 eBPF program tests and attach tests (runs the tests as root)
test-bpf:
	$(GO) test -exec "sudo -n" -count=1 ./internal/bpf ./internal/sensor ./internal/selftest

## test-rpcd: rpcd ucode plugin tests, run in an OpenWrt rootfs container (needs podman)
test-rpcd:
	CGO_ENABLED=0 $(GO) test -c -o out/rpcd.test ./test/rpcd
	$(PODMAN) run --rm --user 0:0 --security-opt label=disable --entrypoint sh \
		-v $(CURDIR):/w:ro -w /w/test/rpcd $(OPENWRT_ROOTFS) \
		-c 'apk update >/dev/null && apk add ucode ucode-mod-fs ucode-mod-uci ucode-mod-socket >/dev/null && /w/out/rpcd.test -test.v -test.count=1'

## test-t2: daemon scenarios in network namespaces (runs as root; needs ip and nft)
test-t2:
	CGO_ENABLED=0 $(GO) build -tags '$(GOTAGS)' -o out/serpent-t2 ./cmd/serpent
	$(GO) test -c -tags t2 -o out/t2.test ./test/t2
	sudo -n env SERPENT_BIN=$(CURDIR)/out/serpent-t2 out/t2.test -test.v -test.count=1

## lint: formatting, vet, golangci-lint, and shellcheck
## pot: rewrite the LuCI translation template from the JS and menu files
pot:
	python3 scripts/mkpot.py

## pot-check: fail when the translation template is out of date
pot-check:
	python3 scripts/mkpot.py --check

lint:
	@test -z "$$(gofmt -l .)" || { gofmt -l .; exit 1; }
	$(GO) vet ./...
	golangci-lint run ./...
	shellcheck -s sh openwrt/files/etc/init.d/serpent
	$(MAKE) pot-check

clean:
	rm -rf $(OUT)

FORCE:
