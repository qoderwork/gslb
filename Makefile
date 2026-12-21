# gslb development tasks.
#
# On Windows with MinGW-w64, a bare `go test -race` fails to start with
# 0xC0000139 (STATUS_ENTRYPOINT_NOT_FOUND). Linking libsynchronization.a
# routes those imports through the api-ms-win-core-synch-l1-2-0 API set.
# Linux (the deployment target) needs none of this.
#
# Gate set follows go-infra: cheap structural checks first, race last.

GO ?= go
PKG := ./...

RACE_ENV :=
ifeq ($(OS),Windows_NT)
RACE_ENV := CGO_CFLAGS="-O2 -g" CGO_LDFLAGS="-lsynchronization"
endif

GOLANGCI_VERSION := v2.15.0
GOVULNCHECK_VERSION := v1.10.0

# Build provenance injected via -ldflags. Falls back to dev/none/unknown
# outside a git checkout so a bare `go build` still works.
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
BUILD_DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.buildDate=$(BUILD_DATE)

.PHONY: all ci fmt vet lint deps vuln test test-race build check help

all: ci

## ci: full gate before commit/merge
ci: fmt vet deps lint test-race build
	@echo "== ci passed =="

fmt:
	@echo "== gofmt =="
	@test -z "$$(gofmt -l .)" || { echo "gofmt needed on:"; gofmt -l .; exit 1; }

vet:
	@echo "== go vet =="
	$(GO) vet $(PKG)

lint:
	@echo "== golangci-lint $(GOLANGCI_VERSION) =="
	$(GO) run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_VERSION) run $(PKG)

deps:
	@echo "== go mod tidy check =="
	@before=$$(cat go.mod go.sum 2>/dev/null | md5sum 2>/dev/null || cat go.mod go.sum 2>/dev/null | md5); \
	$(GO) mod tidy; \
	after=$$(cat go.mod go.sum 2>/dev/null | md5sum 2>/dev/null || cat go.mod go.sum 2>/dev/null | md5); \
	if [ "$$before" != "$$after" ]; then \
		echo "go.mod/go.sum were not tidy; commit the result."; \
		exit 1; \
	fi

test:
	@echo "== go test =="
	$(GO) test $(PKG) -count=1

test-race:
	@echo "== go test -race =="
	$(RACE_ENV) $(GO) test -race $(PKG) -count=1 -timeout 240s

## bind-integration: real BIND9 TSIG/RFC2136 integration test (needs Docker)
bind-integration:
	@echo "== real BIND integration =="
	bash scripts/realbind-ci.sh

## soak: chaos + repeated-cycle soak (in-process DNS faults, no Docker)
soak:
	@echo "== chaos/soak =="
	bash scripts/soak-ci.sh $(SOAK_CYCLES)

## vuln: call-chain-aware vulnerability scan
vuln:
	@echo "== govulncheck $(GOVULNCHECK_VERSION) =="
	$(GO) run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) $(PKG)

build:
	@echo "== go build =="
	@mkdir -p bin
	$(GO) build -trimpath -ldflags="$(LDFLAGS)" -o bin/gslb ./cmd/gslb

check: ci

help:
	@grep -E '^## ' $(MAKEFILE_LIST) | sed 's/## //'
