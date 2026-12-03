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

.PHONY: all generate build size test test-bpf test-t2 lint cross clean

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

## test: T0 unit tests (tests that need root skip)
test:
	$(GO) test -race ./...

## test-bpf: T1 eBPF program tests and attach tests (runs the tests as root)
test-bpf:
	$(GO) test -exec sudo -count=1 ./internal/bpf ./internal/sensor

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
