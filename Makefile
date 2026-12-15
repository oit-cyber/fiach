GO ?= go
FUZZTIME ?= 60s

# The vendored tree is the build input, so a build never fetches a module.
export GOFLAGS = -mod=vendor

.PHONY: all build test race lint fmt fuzz check release-test release release-check sign actions-test

all: check

build:
	$(GO) build ./...

# Both test runs go through tools/skipgate, so a skipped safety test fails
# the run as a failed one does. The recipe's own test runs first.
test:
	scripts/test-gate-test.sh
	GO=$(GO) scripts/test.sh

race:
	$(GO) test -race -count=1 ./...

lint:
	$(GO) vet ./...
	golangci-lint run ./...
	golangci-lint run --build-tags fiach_auto ./...

# Fails when any file needs formatting, so CI cannot pass on unformatted code.
fmt:
	@out=$$(gofmt -s -l $$(find . -name '*.go' -not -path './vendor/*')); if [ -n "$$out" ]; then echo "gofmt -s needed:"; echo "$$out"; exit 1; fi

# Runs every Fuzz target for FUZZTIME each. go test accepts one -fuzz
# pattern per package, so the targets are listed and run one at a time.
fuzz:
	@set -e; for pkg in $$($(GO) list ./...); do \
	  for f in $$($(GO) test -list '^Fuzz' $$pkg | grep '^Fuzz' || true); do \
	    echo "== $$pkg $$f"; $(GO) test -run '^$$' -fuzz "^$$f$$" -fuzztime $(FUZZTIME) $$pkg; \
	  done; \
	done

check: fmt build lint test release-test

# VERSION is a tag at HEAD, RULES a YARA rule file, VR_CACHE a folder outside
# the repo with the pinned Velociraptor binaries. Make passes these to the
# scripts through the environment. CVELIST_DIR is a clean cvelistV5 git checkout.
release:
	scripts/release.sh

release-test:
	scripts/release-test.sh

# Runs the action artifacts with the real pinned Velociraptor binary. Needs
# VR_CACHE; not in check, because CI has no binary.
actions-test:
	scripts/actions-test.sh

release-check:
	scripts/release-check.sh

# RELEASE_KEY names the release public key file. The 1Password agent signs.
sign:
	@test -n "$$RELEASE_KEY" || { echo "make sign: set RELEASE_KEY to the release public key file" >&2; exit 1; }
	@test -n "$$VERSION" || { echo "make sign: set VERSION" >&2; exit 1; }
	scripts/release.sh sign-kit "dist/fiach-kit-$$VERSION" "$$RELEASE_KEY"
