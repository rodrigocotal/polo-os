# PoloOS build and verification entry points.
#
#   make build    static polod and polo (and the test helpers) for linux/amd64 and linux/arm64
#   make test     unit tests (no root needed)
#   make check    build, then every test, then one summary line per acceptance criterion (needs root)
#   make demo     the scripted end-to-end story with a readable transcript (needs root)
#   make rootfs   download and verify the pinned Ubuntu 24.04 base root filesystem
#
# Everything runs on Linux. On another system, use the dev container in .devcontainer/.

SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c

GO ?= go
ARCHES := amd64 arm64
HOSTARCH := $(shell $(GO) env GOARCH)
BIN := bin
ROOTFS_CACHE := .cache/rootfs
MICROVM_CACHE ?= .cache/microvm

export CGO_ENABLED := 0

.PHONY: build test check demo rootfs microvm vet fmt clean

build:
	@for arch in $(ARCHES); do \
		echo "build linux/$$arch"; \
		GOOS=linux GOARCH=$$arch $(GO) build -trimpath -ldflags='-s -w' -o $(BIN)/linux-$$arch/ ./cmd/...; \
	done

vet:
	$(GO) vet ./...

fmt:
	@out="$$(gofmt -l .)"; if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

test:
	$(GO) test -count=1 ./internal/... ./cmd/... ./tools/...

rootfs:
	$(GO) run ./tools/fetchrootfs -arch $(HOSTARCH) -dir $(ROOTFS_CACHE)

# The pinned hypervisor and guest kernel of microVM mode (POLO_ISOLATION=microvm).
microvm:
	$(GO) run ./tools/fetchrootfs -arch $(HOSTARCH) -microvm $(MICROVM_CACHE)

# check must run as root: the acceptance tests create namespaces, overlay mounts and
# network interfaces. Nothing is skipped when root is missing; the run fails instead.
check: fmt build rootfs
	@if [ "$$(id -u)" != "0" ]; then echo "make check needs root (use the dev container, or: sudo -E env PATH=\$$PATH make check)"; exit 1; fi
	@echo "platform: $$(uname -sm), kernel $$(uname -r), $$($(GO) version)"
	$(GO) run ./tools/checksummary -- \
		$(GO) test -count=1 -json -timeout 30m ./...

demo: build rootfs
	@if [ "$$(id -u)" != "0" ]; then echo "make demo needs root (use the dev container, or: sudo -E env PATH=\$$PATH make demo)"; exit 1; fi
	$(GO) run ./cmd/demo -bin $(BIN)/linux-$(HOSTARCH) -rootfs $(ROOTFS_CACHE)

clean:
	rm -rf $(BIN)
