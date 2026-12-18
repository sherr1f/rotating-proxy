# go-proxy -- build / test / run.
#
# `test`, `race`, `lint`, `cover` and `check` need only a Go toolchain.
# `docker-build`, `reproducible`, `up`, `down` and `ca` need Docker.

SHELL       := /bin/sh
BIN         := bin/proxy
PKG         := ./cmd/proxy
IMAGE       := go-proxy:local
CONFIG      := config/config.yaml
COVERPROFILE:= coverage.out
DOMAINS     := httpbin.test api.test facebook.test instagram.test claude.test aljazeera.test

# Stamped into the binary. Falls back to "dev" outside a git checkout.
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

# GOTOOLCHAIN=local: never download a different toolchain (spec §13.1).
# GOFLAGS=-mod=readonly: the build fails rather than silently editing go.mod.
GOENV   := GOTOOLCHAIN=local GOFLAGS=-mod=readonly
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: all build test race lint cover check verify tidy docker-build reproducible \
        up down restart logs ps clean hosts secret ca help

all: build

help:
	@echo "Targets:"
	@echo "  build         compile $(BIN) with the release flags"
	@echo "  test          go test ./...                (no Docker)"
	@echo "  race          go test -race ./...          (no Docker)"
	@echo "  lint          gofmt -l (must be empty) + go vet ./..."
	@echo "  cover         coverage profile + per-function summary"
	@echo "  check         lint + test + race  (the §13.1 gate)"
	@echo "  verify        go mod verify"
	@echo "  tidy          go mod tidy -diff (go.mod/go.sum are up to date)"
	@echo "  docker-build  build the pinned, reproducible container image"
	@echo "  reproducible  build twice and compare the binary hash (§16.14)"
	@echo "  up / down     docker compose up -d --build / down"
	@echo "  logs / ps     follow logs / show service state"
	@echo "  hosts         print the /etc/hosts lines you need"
	@echo "  secret        print a fresh PROXY_SHARED_SECRET"
	@echo "  ca            export Caddy's internal root CA to caddy-root.crt"
	@echo "  clean         remove build and coverage artefacts"

# --------------------------------------------------------------------- go ---

build:
	mkdir -p $(dir $(BIN))
	CGO_ENABLED=0 $(GOENV) go build \
		-trimpath \
		-buildvcs=false \
		-ldflags="$(LDFLAGS)" \
		-o $(BIN) $(PKG)
	@echo "built $(BIN) (version $(VERSION))"

test:
	$(GOENV) go test ./...

race:
	$(GOENV) go test -race ./...

# gofmt -l prints the files that need formatting; a non-empty list is a failure.
lint:
	@out="$$(gofmt -l . )"; \
	if [ -n "$$out" ]; then \
		echo "gofmt: these files need formatting:"; \
		echo "$$out"; \
		exit 1; \
	fi; \
	echo "gofmt: clean"
	$(GOENV) go vet ./...

cover:
	$(GOENV) go test -coverprofile=$(COVERPROFILE) -covermode=atomic ./...
	$(GOENV) go tool cover -func=$(COVERPROFILE) | tail -n 40
	@echo "html report: go tool cover -html=$(COVERPROFILE)"

# The §13.1 pre-merge gate. No third-party linters -- the dependency rule in §2
# allows exactly one module (gopkg.in/yaml.v3) and nothing else.
check: lint verify tidy test race

# Checksum-verifies every module in the build list against go.sum.
verify:
	$(GOENV) go mod verify

# Fails if `go mod tidy` would change go.mod or go.sum -- i.e. if a dependency
# was added, dropped or mis-marked `// indirect` without the files being updated.
# -mod=readonly would block the check itself, so GOENV is overridden here.
tidy:
	GOTOOLCHAIN=local go mod tidy -diff

# ----------------------------------------------------------------- docker ---

docker-build:
	docker build --build-arg VERSION=$(VERSION) -t $(IMAGE) .

# Acceptance criterion 14: two builds of the same commit produce the same binary.
# -trimpath + -buildvcs=false + CGO_ENABLED=0 + a digest-pinned toolchain is what
# makes this hold. Uses `docker cp` because the image has no shell to run sha256 in.
reproducible:
	docker build --build-arg VERSION=$(VERSION) -t $(IMAGE)-r1 .
	docker build --no-cache --build-arg VERSION=$(VERSION) -t $(IMAGE)-r2 .
	@set -e; \
	tmp="$$(mktemp -d)"; \
	for t in r1 r2; do \
		cid="$$(docker create $(IMAGE)-$$t)"; \
		docker cp "$$cid:/proxy" "$$tmp/proxy.$$t" >/dev/null; \
		docker rm "$$cid" >/dev/null; \
	done; \
	h1="$$(sha256sum "$$tmp/proxy.r1" | cut -d" " -f1)"; \
	h2="$$(sha256sum "$$tmp/proxy.r2" | cut -d" " -f1)"; \
	echo "build 1: $$h1"; \
	echo "build 2: $$h2"; \
	rm -rf "$$tmp"; \
	if [ "$$h1" = "$$h2" ]; then echo "REPRODUCIBLE"; else echo "NOT REPRODUCIBLE"; exit 1; fi

up:
	@test -f .env || { echo "no .env -- cp .env.example .env and fill it in (make secret)"; exit 1; }
	docker compose up -d --build
	@echo "caddy is on :80/:443; go-proxy is NOT published. Try: curl -k https://httpbin.test/get"

down:
	docker compose down

restart: down up

logs:
	docker compose logs -f

ps:
	docker compose ps

# Export Caddy's internal CA root so a browser/curl can trust the .test certs.
ca:
	docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt ./caddy-root.crt
	@echo "wrote caddy-root.crt -- import it into your browser/OS trust store,"
	@echo "or use: curl --cacert caddy-root.crt https://httpbin.test/get"

# ------------------------------------------------------------------ misc ---

hosts:
	@echo '# Add these to /etc/hosts (sudo required):'
	@for d in $(DOMAINS); do echo "127.0.0.1 $$d"; done
	@for d in $(DOMAINS); do echo "::1       $$d"; done
	@echo '#'
	@echo '# Apply in one step:   make hosts | grep -v "^#" | sudo tee -a /etc/hosts'
	@echo '# Or run dnsmasq with: address=/test/127.0.0.1'

secret:
	@openssl rand -hex 32

clean:
	rm -rf bin $(COVERPROFILE) caddy-root.crt
