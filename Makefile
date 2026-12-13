GO ?= go
FUZZTIME ?= 60s

.PHONY: all build test race lint fmt fuzz check

all: check

build:
	$(GO) build ./...

test:
	$(GO) test -count=1 ./...
	FIACH_EXPECT_AUTO=1 $(GO) test -count=1 -tags fiach_auto ./internal/policy/ ./cmd/fiach/

race:
	$(GO) test -race -count=1 ./...

lint:
	$(GO) vet ./...
	golangci-lint run ./...

# Fails when any file needs formatting, so CI cannot pass on unformatted code.
fmt:
	@out=$$(gofmt -s -l .); if [ -n "$$out" ]; then echo "gofmt -s needed:"; echo "$$out"; exit 1; fi

# Runs every Fuzz target for FUZZTIME each. go test accepts one -fuzz
# pattern per package, so the targets are listed and run one at a time.
fuzz:
	@set -e; for pkg in $$($(GO) list ./...); do \
	  for f in $$($(GO) test -list '^Fuzz' $$pkg | grep '^Fuzz' || true); do \
	    echo "== $$pkg $$f"; $(GO) test -run '^$$' -fuzz "^$$f$$" -fuzztime $(FUZZTIME) $$pkg; \
	  done; \
	done

check: fmt build lint test
